package shadowquic

import (
	"context"
	"crypto/x509"
	"math"
	"runtime"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
	"github.com/sagernet/sing-quic"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	utls "github.com/metacubex/utls"
)

type ClientOptions struct {
	Context       context.Context
	FEC           *FECOptions
	Dialer        N.Dialer
	ServerAddress M.Socksaddr
	// HopInterval enables local UDP port changes when positive. Each
	// interval is sampled uniformly from [HopInterval, HopInterval+HopIntervalJitter].
	HopInterval                 time.Duration
	HopIntervalJitter           time.Duration
	Username                    string
	Password                    string
	ServerName                  string
	ALPN                        []string
	UDPStream                   bool
	ZeroRTTHandshake            bool
	CongestionControl           string
	Brutal                      *BrutalOptions
	EnableMTUBlackHoleDetection bool
	MinPacketSize               uint16
	MTUBlackHoleThreshold       uint32
	QUICOptions                 qtls.QUICOptions
	RootCAs                     *x509.CertPool
	Logger                      logger.Logger
}

type Client struct {
	clientBase
	dialer            N.Dialer
	serverAddr        M.Socksaddr
	hopInterval       time.Duration
	hopIntervalJitter time.Duration
	tlsConfig         *utls.Config
	quicConfig        *quic.Config
	fec               *fecSettings
	congestionControl controllerFactory
	udpStream         bool
	zeroRTTHandshake  bool
	logger            logger.Logger
}

func NewClient(options ClientOptions) (*Client, error) {
	if options.HopInterval < 0 || options.HopIntervalJitter < 0 ||
		options.HopInterval > math.MaxInt64-options.HopIntervalJitter {
		return nil, E.New("invalid port hopping interval or jitter")
	}
	congestionControl, err := congestionFactory(options.Context, options.CongestionControl, options.Brutal)
	if err != nil {
		return nil, err
	}
	alpn := options.ALPN
	if len(alpn) == 0 {
		alpn = []string{http3.NextProtoH3}
	}
	serverName := options.ServerName
	if serverName == "" && options.ServerAddress.IsDomain() {
		serverName = options.ServerAddress.Fqdn
	}

	tlsConfig := &utls.Config{
		ServerName: serverName,
		NextProtos: alpn,
		RootCAs:    options.RootCAs,
		MinVersion: utls.VersionTLS13,
		JLSConfig: &utls.JLSConfig{
			Enable: true,
			User: utls.JLSUser{
				Username: options.Username,
				Password: options.Password,
			},
		},
	}
	if options.ZeroRTTHandshake {
		tlsConfig.ClientSessionCache = utls.NewLRUClientSessionCache(64)
	}

	quicConfig := &quic.Config{
		EnableMTUBlackHoleDetection: options.EnableMTUBlackHoleDetection,
		MinPacketSize:               options.MinPacketSize,
		MTUBlackHoleThreshold:       options.MTUBlackHoleThreshold,
		DisablePathMTUDiscovery:     !(runtime.GOOS == "windows" || runtime.GOOS == "linux" || runtime.GOOS == "android" || runtime.GOOS == "darwin"),
		EnableDatagrams:             true,
		MaxIncomingUniStreams:       1 << 60,
	}
	qtls.ApplyQUICOptions(quicConfig, options.QUICOptions)
	congestionControl = configureShadowCongestion(quicConfig, options.CongestionControl, congestionControl)
	fec, err := configureFEC(quicConfig, options.FEC, true)
	if err != nil {
		return nil, err
	}
	if quicConfig.DisablePathMTUDiscovery {
		quicConfig.EnableMTUBlackHoleDetection = false
	}

	client := &Client{
		dialer:            options.Dialer,
		hopInterval:       options.HopInterval,
		hopIntervalJitter: options.HopIntervalJitter,
		serverAddr:        options.ServerAddress,
		tlsConfig:         tlsConfig,
		fec:               fec,
		quicConfig:        quicConfig,
		congestionControl: congestionControl,
		udpStream:         options.UDPStream,
		zeroRTTHandshake:  options.ZeroRTTHandshake,
		logger:            options.Logger,
	}
	client.clientBase = clientBase{
		ctx:        options.Context,
		offerNewFn: client.offerNew,
	}
	return client, nil
}

func (c *Client) offerNew(ctx context.Context) (*clientSession, error) {
	udpConn, err := c.dialer.DialContext(ctx, N.NetworkUDP, c.serverAddr)
	if err != nil {
		return nil, err
	}
	var hopping *hoppingConn
	if c.hopInterval > 0 {
		hopping = newHoppingConn(udpConn)
		udpConn = hopping
	}
	wrappedConn := withSyscallConn(udpConn)
	var quicConn *quic.Conn
	if c.zeroRTTHandshake {
		quicConn, err = quic.DialEarlyConnUTLS(ctx, wrappedConn, c.tlsConfig, c.quicConfig)
	} else {
		quicConn, err = quic.DialConnUTLS(ctx, wrappedConn, c.tlsConfig, c.quicConfig)
	}
	if err != nil {
		_ = udpConn.Close()
		return nil, E.Cause(qtls.WrapError(err), "open connection")
	}

	if !c.zeroRTTHandshake {
		state, ok := quicConn.UTLSConnectionState()
		if !ok || state.JLS.Status != utls.JLSAuthenticated {
			_ = quicConn.CloseWithError(0, "")
			_ = udpConn.Close()
			return nil, ErrJLSAuthFailed
		}
	}

	c.congestionControl.install(quicConn)
	if c.fec != nil && c.fec.tx.initial {
		startAdaptiveFEC(quicConn, c.fec.tx.params)
	}
	session := newClientSession(c.ctx, quicConn, udpConn, c.udpStream, &c.closeIdle, c.logger)

	if c.zeroRTTHandshake {
		go func() {
			select {
			case <-quicConn.HandshakeComplete():
				state, loaded := quicConn.UTLSConnectionState()
				if !loaded || state.JLS.Status != utls.JLSAuthenticated {
					session.closeWithError(ErrJLSAuthFailed)
					return
				}
				if err := c.fec.negotiate(quicConn.Context(), quicConn); err != nil {
					session.closeWithError(err)
					return
				}
				if hopping != nil {
					c.hopLoop(quicConn.Context(), hopping)
				}
			case <-quicConn.Context().Done():
			}
		}()
	} else if err := c.fec.negotiate(ctx, quicConn); err != nil {
		session.closeWithError(err)
		return nil, err
	}

	if hopping != nil && !c.zeroRTTHandshake {
		go c.hopLoop(quicConn.Context(), hopping)
	}
	return session, nil
}

// ConnectionState returns the active session's QUIC state and FEC counters.
func (c *Client) ConnectionState() (quic.ConnectionState, quic.ShadowQUICFECStats, bool) {
	c.connAccess.Lock()
	session := c.session
	c.connAccess.Unlock()
	if session == nil || !session.active() {
		return quic.ConnectionState{}, quic.ShadowQUICFECStats{}, false
	}
	return session.quicConn.ConnectionState(), session.quicConn.ShadowQUICFECStats(), true
}
