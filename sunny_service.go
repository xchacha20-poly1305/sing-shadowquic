package shadowquic

import (
	"context"
	"errors"
	"io"
	"net"
	"runtime"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-quic"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/auth"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	aTLS "github.com/sagernet/sing/common/tls"
)

type SunnyServiceOptions struct {
	MaxPaths    uint32
	Context     context.Context
	Logger      logger.Logger
	TLSConfig   aTLS.ServerConfig
	QUICOptions qtls.QUICOptions
	// MinPacketSize is the per-path MTU floor. Zero uses SunnyQUIC’s 1290-byte default.
	MinPacketSize     uint16
	CongestionControl string
	Brutal            *BrutalOptions
	AuthTimeout       time.Duration
	ZeroRTTHandshake  bool
	UDPTimeout        time.Duration
	Handler           ServiceHandler
}

type SunnyService[U comparable] struct {
	ctx              context.Context
	logger           logger.Logger
	tlsConfig        aTLS.ServerConfig
	quicConfig       *quic.Config
	authTimeout      time.Duration
	zeroRTTHandshake bool
	udpTimeout       time.Duration
	handler          ServiceHandler

	userMap map[[64]byte]U

	quicListener io.Closer
}

func NewSunnyService[U comparable](options SunnyServiceOptions) (*SunnyService[U], error) {
	if options.TLSConfig == nil {
		return nil, E.New("missing TLS config")
	}
	if options.Handler == nil {
		return nil, E.New("missing service handler")
	}
	if options.AuthTimeout <= 0 {
		options.AuthTimeout = defaultSunnyAuthTimeout
	}
	cc, err := congestionFactory(options.Context, options.CongestionControl, options.Brutal)
	if err != nil {
		return nil, err
	}

	quicConfig := &quic.Config{
		MaxPaths:                options.MaxPaths,
		DisablePathMTUDiscovery: !(runtime.GOOS == "windows" || runtime.GOOS == "linux" || runtime.GOOS == "android" || runtime.GOOS == "darwin"),
		EnableDatagrams:         true,
		Allow0RTT:               options.ZeroRTTHandshake,
		MaxIncomingStreams:      1 << 60,
		MaxIncomingUniStreams:   1 << 60,
		DisablePathManager:      true,
	}
	qtls.ApplyQUICOptions(quicConfig, options.QUICOptions)
	configureSunnyPaths(quicConfig, cc, options.MinPacketSize)

	s := &SunnyService[U]{
		ctx:              options.Context,
		logger:           options.Logger,
		tlsConfig:        options.TLSConfig,
		quicConfig:       quicConfig,
		authTimeout:      options.AuthTimeout,
		zeroRTTHandshake: options.ZeroRTTHandshake,
		udpTimeout:       options.UDPTimeout,
		handler:          options.Handler,
	}
	s.UpdateUsers(nil, nil, nil)
	return s, nil
}

func (s *SunnyService[U]) UpdateUsers(users []U, usernames []string, passwords []string) {
	userMap := make(map[[64]byte]U, len(users))
	for i := range users {
		userMap[SunnyAuthHash(usernames[i], passwords[i])] = users[i]
	}
	s.userMap = userMap
}

func (s *SunnyService[U]) Start(conn net.PacketConn) error {
	if s.zeroRTTHandshake {
		listener, err := qtls.ListenEarly(conn, s.tlsConfig, s.quicConfig, qtls.ListenOptions{})
		if err != nil {
			return err
		}
		s.quicListener = listener
		go s.acceptLoop(listener.Accept)
	} else {
		listener, err := qtls.Listen(conn, s.tlsConfig, s.quicConfig, qtls.ListenOptions{})
		if err != nil {
			return err
		}
		s.quicListener = listener
		go s.acceptLoop(listener.Accept)
	}
	return nil
}

func (s *SunnyService[U]) acceptLoop(accept func(context.Context) (*quic.Conn, error)) {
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

func (s *SunnyService[U]) handleConnection(connection *quic.Conn) {
	session := newServerSession(serverSessionOptions{
		ctx:              s.ctx,
		quicConn:         connection,
		handler:          s.handler,
		logger:           s.logger,
		udpTimeout:       s.udpTimeout,
		authTimeout:      s.authTimeout,
		requireSunnyAuth: true,
		lookupSunnyUser:  s.lookupUser,
	})
	session.run()
}

func (s *SunnyService[U]) lookupUser(hash [64]byte) (context.Context, bool) {
	user, loaded := s.userMap[hash]
	if !loaded {
		return nil, false
	}
	return auth.ContextWithUser(s.ctx, user), true
}

func (s *SunnyService[U]) Close() error {
	return common.Close(s.quicListener)
}
