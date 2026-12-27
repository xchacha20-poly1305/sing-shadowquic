package shadowquic

import (
	"context"
	"crypto/tls"
	"runtime"
	"slices"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-quic"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	aTLS "github.com/sagernet/sing/common/tls"
)

// SunnyExtraPath uses the main dialer unless Dialer is set, e.g. to bind
// a specific local address or network interface.
type SunnyExtraPath struct {
	ServerAddress M.Socksaddr
	Dialer        N.Dialer
}

type SunnyClientOptions struct {
	ExtraPaths []SunnyExtraPath
	// MaxPaths counts the primary path. Zero infers the count from ExtraPaths.
	MaxPaths          uint32
	Context           context.Context
	Dialer            N.Dialer
	ServerAddress     M.Socksaddr
	TLSConfig         aTLS.Config
	Username          string
	Password          string
	UDPStream         bool
	ZeroRTTHandshake  bool
	CongestionControl string
	Brutal            *BrutalOptions
	QUICOptions       qtls.QUICOptions
	// MinPacketSize is the per-path MTU floor. Zero uses SunnyQUIC’s 1290-byte default.
	MinPacketSize uint16
	Logger        logger.Logger
}

type SunnyClient struct {
	clientBase
	extraPaths       []SunnyExtraPath
	dialer           N.Dialer
	serverAddr       M.Socksaddr
	tlsConfig        aTLS.Config
	quicConfig       *quic.Config
	authHash         [64]byte
	udpStream        bool
	zeroRTTHandshake bool
	logger           logger.Logger
}

func NewSunnyClient(options SunnyClientOptions) (*SunnyClient, error) {
	if options.TLSConfig == nil {
		return nil, E.New("missing TLS config")
	}
	cc, err := congestionFactory(options.Context, options.CongestionControl, options.Brutal)
	if err != nil {
		return nil, err
	}

	tlsConfig := options.TLSConfig
	if options.ZeroRTTHandshake {
		tlsConfig = tlsConfig.Clone()
		if stdCfg, sErr := tlsConfig.STDConfig(); sErr == nil && stdCfg != nil && stdCfg.ClientSessionCache == nil {
			stdCfg.ClientSessionCache = tls.NewLRUClientSessionCache(64)
		}
	}

	maxPaths := options.MaxPaths
	if maxPaths == 0 && len(options.ExtraPaths) > 0 {
		maxPaths = uint32(len(options.ExtraPaths) + 1)
	}
	if maxPaths > 16 {
		return nil, E.New("SunnyQUIC supports up to 16 paths")
	}
	paths := options.ExtraPaths
	if maxPaths > 0 && len(paths) >= int(maxPaths) {
		paths = paths[:maxPaths-1]
	}
	quicConfig := &quic.Config{
		MaxPaths:                maxPaths,
		DisablePathMTUDiscovery: !(runtime.GOOS == "windows" || runtime.GOOS == "linux" || runtime.GOOS == "android" || runtime.GOOS == "darwin"),
		EnableDatagrams:         true,
		MaxIncomingUniStreams:   1 << 60,
	}
	qtls.ApplyQUICOptions(quicConfig, options.QUICOptions)
	configureSunnyPaths(quicConfig, cc, options.MinPacketSize)

	client := &SunnyClient{
		extraPaths:       slices.Clone(paths),
		dialer:           options.Dialer,
		serverAddr:       options.ServerAddress,
		tlsConfig:        tlsConfig,
		quicConfig:       quicConfig,
		authHash:         SunnyAuthHash(options.Username, options.Password),
		udpStream:        options.UDPStream,
		zeroRTTHandshake: options.ZeroRTTHandshake,
		logger:           options.Logger,
	}
	client.clientBase = clientBase{
		ctx:        options.Context,
		offerNewFn: client.offerNew,
	}
	return client, nil
}

func (c *SunnyClient) offerNew(ctx context.Context) (*clientSession, error) {
	udpConn, err := c.dialer.DialContext(ctx, N.NetworkUDP, c.serverAddr)
	if err != nil {
		return nil, err
	}
	var quicConn *quic.Conn
	if c.zeroRTTHandshake {
		quicConn, err = qtls.DialEarly(ctx, udpConn, c.tlsConfig, c.quicConfig, nil)
	} else {
		quicConn, err = qtls.Dial(ctx, udpConn, c.tlsConfig, c.quicConfig, nil)
	}
	if err != nil {
		_ = udpConn.Close()
		return nil, E.Cause(err, "open connection")
	}
	session := newClientSession(c.ctx, quicConn, udpConn, c.udpStream, &c.closeIdle, c.logger)

	go func() {
		if aErr := c.sendAuthenticate(quicConn); aErr != nil {
			session.closeWithError(aErr)
			return
		}
		for _, path := range c.extraPaths {
			dialer := path.Dialer
			if dialer == nil {
				dialer = c.dialer
			}
			addr := path.ServerAddress
			if !addr.IsValid() {
				addr = c.serverAddr
			}
			socket, err := dialer.DialContext(session.ctx, N.NetworkUDP, addr)
			if err == nil {
				err = quicConn.OpenExtraPath(session.ctx, withSyscallConn(socket))
			}
			if session.ctx.Err() != nil {
				return
			}
			if err != nil {
				c.logger.Warn("open SunnyQUIC path to ", addr, ": ", err)
			}
		}
	}()

	return session, nil
}

func (c *SunnyClient) sendAuthenticate(quicConn *quic.Conn) error {
	authStream, err := quicConn.OpenStream()
	if err != nil {
		return E.Cause(err, "open authenticate stream")
	}
	var payload [1 + 64]byte
	payload[0] = CmdAuthenticate
	copy(payload[1:], c.authHash[:])
	_, err = authStream.Write(payload[:])
	closeErr := authStream.Close()
	if err != nil {
		return E.Cause(qtls.WrapError(err), "write authenticate")
	}
	return qtls.WrapError(closeErr)
}
