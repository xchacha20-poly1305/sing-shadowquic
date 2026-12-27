package shadowquic

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"runtime"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
	"github.com/sagernet/sing-quic"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/auth"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	N "github.com/sagernet/sing/common/network"

	utls "github.com/metacubex/utls"
)

type ServiceOptions struct {
	Context                     context.Context
	FEC                         *FECOptions
	Logger                      logger.Logger
	ServerName                  string
	ALPN                        []string
	Certificates                []utls.Certificate
	JLSUpstream                 string
	JLSUpstreamRateLimit        uint64
	JLSUpstreamIdleTimeout      time.Duration
	JLSUpstreamDialer           N.Dialer
	EnableMTUBlackHoleDetection bool
	MinPacketSize               uint16
	MTUBlackHoleThreshold       uint32
	QUICOptions                 qtls.QUICOptions
	CongestionControl           string
	Brutal                      *BrutalOptions
	ZeroRTTHandshake            bool
	UDPTimeout                  time.Duration
	Handler                     ServiceHandler
}

type jlsUserSnapshot[U comparable] struct {
	userMap   map[string]U
	tlsConfig *utls.Config
}

type Service[U comparable] struct {
	ctx                    context.Context
	logger                 logger.Logger
	serverName             string
	baseTLSConfig          *utls.Config
	rootTLSConfig          *utls.Config
	quicConfig             *quic.Config
	fec                    *fecSettings
	congestionControl      controllerFactory
	zeroRTTHandshake       bool
	udpTimeout             time.Duration
	jlsUpstream            string
	jlsUpstreamRateLimit   uint64
	jlsUpstreamIdleTimeout time.Duration
	jlsUpstreamDialer      N.Dialer
	handler                ServiceHandler

	snapshot common.TypedValue[jlsUserSnapshot[U]]

	transport    *quic.Transport
	quicListener io.Closer
	fallback     *jlsFallbackManager
}

func NewService[U comparable](options ServiceOptions) (*Service[U], error) {
	if options.Handler == nil {
		return nil, E.New("missing service handler")
	}
	congestionControl, err := congestionFactory(options.Context, options.CongestionControl, options.Brutal)
	if err != nil {
		return nil, err
	}
	alpn := options.ALPN
	if len(alpn) == 0 {
		alpn = []string{http3.NextProtoH3}
	}
	certs := options.Certificates
	if len(certs) == 0 {
		cert, err := generateSelfSignedUTLSCert()
		if err != nil {
			return nil, E.Cause(err, "generate self-signed certificate")
		}
		certs = []utls.Certificate{cert}
	}

	// Pin a single random session ticket key on baseTLSConfig so that every
	// cloned *utls.Config produced by UpdateUsers shares the same ticket
	// encryption key and 0-RTT/1-RTT session resumption survives reloads.
	var ticketKey [32]byte
	_, _ = rand.Read(ticketKey[:])

	baseTLSConfig := &utls.Config{
		Certificates: certs,
		NextProtos:   alpn,
		MinVersion:   utls.VersionTLS13,
	}
	baseTLSConfig.SetSessionTicketKeys([][32]byte{ticketKey})

	quicConfig := &quic.Config{
		EnableMTUBlackHoleDetection: options.EnableMTUBlackHoleDetection,
		MinPacketSize:               options.MinPacketSize,
		MTUBlackHoleThreshold:       options.MTUBlackHoleThreshold,
		DisablePathMTUDiscovery:     !(runtime.GOOS == "windows" || runtime.GOOS == "linux" || runtime.GOOS == "android" || runtime.GOOS == "darwin"),
		EnableDatagrams:             true,
		Allow0RTT:                   options.ZeroRTTHandshake,
		MaxIncomingStreams:          1 << 60,
		MaxIncomingUniStreams:       1 << 60,
		DisablePathManager:          true,
	}
	qtls.ApplyQUICOptions(quicConfig, options.QUICOptions)
	congestionControl = configureShadowCongestion(quicConfig, options.CongestionControl, congestionControl)
	fec, err := configureFEC(quicConfig, options.FEC, false)
	if err != nil {
		return nil, err
	}
	if quicConfig.DisablePathMTUDiscovery {
		quicConfig.EnableMTUBlackHoleDetection = false
	}

	s := &Service[U]{
		ctx:                    options.Context,
		logger:                 options.Logger,
		serverName:             options.ServerName,
		baseTLSConfig:          baseTLSConfig,
		fec:                    fec,
		quicConfig:             quicConfig,
		congestionControl:      congestionControl,
		zeroRTTHandshake:       options.ZeroRTTHandshake,
		udpTimeout:             options.UDPTimeout,
		jlsUpstream:            options.JLSUpstream,
		jlsUpstreamRateLimit:   options.JLSUpstreamRateLimit,
		jlsUpstreamIdleTimeout: options.JLSUpstreamIdleTimeout,
		jlsUpstreamDialer:      options.JLSUpstreamDialer,
		handler:                options.Handler,
	}

	s.UpdateUsers(nil, nil, nil)

	s.rootTLSConfig = baseTLSConfig.Clone()
	s.rootTLSConfig.GetConfigForClient = func(*utls.ClientHelloInfo) (*utls.Config, error) {
		return s.snapshot.Load().tlsConfig, nil
	}
	return s, nil
}

func (s *Service[U]) UpdateUsers(users []U, usernames []string, passwords []string) {
	userMap := make(map[string]U, len(users))
	jlsUsers := make([]utls.JLSUser, 0, len(users))
	for i := range users {
		userMap[usernames[i]] = users[i]
		jlsUsers = append(jlsUsers, utls.JLSUser{
			Username: usernames[i],
			Password: passwords[i],
		})
	}
	cfg := s.baseTLSConfig.Clone()
	cfg.JLSConfig = &utls.JLSConfig{
		Enable:     true,
		Users:      jlsUsers,
		ServerName: s.serverName,
	}
	s.snapshot.Store(jlsUserSnapshot[U]{
		userMap:   userMap,
		tlsConfig: cfg,
	})
}

func (s *Service[U]) Start(conn net.PacketConn) error {
	transport := &quic.Transport{Conn: withSyscallPacketConn(conn)}
	transport.SetSingleUse(true)

	fallback := newJLSFallbackManager(
		s.ctx,
		transport,
		s.jlsUpstream,
		s.jlsUpstreamRateLimit,
		s.jlsUpstreamIdleTimeout,
		s.jlsUpstreamDialer,
		s.logger,
	)
	if s.jlsUpstream != "" {
		transport.PacketInterceptor = fallback.InterceptPacket
	}

	quicConfig := s.quicConfig.Clone()
	quicConfig.HandshakeFallbackHandler = fallback.HandleHandshakeFallback

	if s.zeroRTTHandshake {
		listener, err := transport.ListenEarlyUTLS(s.rootTLSConfig, quicConfig)
		if err != nil {
			_ = fallback.Close()
			return qtls.WrapError(err)
		}
		s.transport = transport
		s.quicListener = listener
		s.fallback = fallback
		go s.acceptLoop(listener.Accept)
	} else {
		listener, err := transport.ListenUTLS(s.rootTLSConfig, quicConfig)
		if err != nil {
			_ = fallback.Close()
			return qtls.WrapError(err)
		}
		s.transport = transport
		s.quicListener = listener
		s.fallback = fallback
		go s.acceptLoop(listener.Accept)
	}
	return nil
}

func (s *Service[U]) acceptLoop(accept func(context.Context) (*quic.Conn, error)) {
	for {
		connection, err := accept(s.ctx)
		if err != nil {
			if E.IsClosedOrCanceled(err) || errors.Is(err, quic.ErrServerClosed) {
				s.logger.Debug(E.Cause(err, "listener closed"))
			} else {
				s.logger.Error(E.Cause(err, "listener closed"))
			}
			return
		}
		go s.handleConnection(connection)
	}
}

func (s *Service[U]) handleConnection(connection *quic.Conn) {
	state, loaded := connection.UTLSConnectionState()
	if !loaded || state.JLS.Status != utls.JLSAuthenticated {
		_ = connection.CloseWithError(0, "")
		return
	}
	snap := s.snapshot.Load()
	user, loaded := snap.userMap[state.JLS.User]
	if !loaded {
		_ = connection.CloseWithError(0, "")
		return
	}
	s.congestionControl.install(connection)
	if s.fec != nil && s.fec.tx.initial {
		startAdaptiveFEC(connection, s.fec.tx.params)
	}
	session := newServerSession(serverSessionOptions{
		fec:        s.fec,
		ctx:        s.ctx,
		quicConn:   connection,
		handler:    s.handler,
		logger:     s.logger,
		udpTimeout: s.udpTimeout,
		authedCtx:  auth.ContextWithUser(s.ctx, user),
	})
	session.run()
}

func (s *Service[U]) Close() error {
	return common.Close(
		s.quicListener,
		s.fallback,
		s.transport,
	)
}
