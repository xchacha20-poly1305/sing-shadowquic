package shadowquic

import (
	"context"
	"crypto/tls"
	"net"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	aTLS "github.com/sagernet/sing/common/tls"

	"github.com/stretchr/testify/require"
)

type testSTDConfig struct {
	cfg              *tls.Config
	handshakeTimeout time.Duration
}

func (c *testSTDConfig) ServerName() string {
	return c.cfg.ServerName
}

func (c *testSTDConfig) SetServerName(serverName string) {
	c.cfg.ServerName = serverName
}

func (c *testSTDConfig) NextProtos() []string {
	return c.cfg.NextProtos
}

func (c *testSTDConfig) SetNextProtos(nextProto []string) {
	c.cfg.NextProtos = nextProto
}

func (c *testSTDConfig) HandshakeTimeout() time.Duration {
	return c.handshakeTimeout
}

func (c *testSTDConfig) SetHandshakeTimeout(timeout time.Duration) {
	c.handshakeTimeout = timeout
}

func (c *testSTDConfig) STDConfig() (*aTLS.STDConfig, error) {
	return c.cfg, nil
}

func (c *testSTDConfig) Client(conn net.Conn) (aTLS.Conn, error) {
	return tls.Client(conn, c.cfg), nil
}

func (c *testSTDConfig) Server(conn net.Conn) (aTLS.Conn, error) {
	return tls.Server(conn, c.cfg), nil
}

func (c *testSTDConfig) Start() error {
	return nil
}

func (c *testSTDConfig) Close() error {
	return nil
}

func (c *testSTDConfig) Clone() aTLS.Config {
	return &testSTDConfig{
		cfg:              c.cfg.Clone(),
		handshakeTimeout: c.handshakeTimeout,
	}
}

func newSunnyTestTLSConfigs(t *testing.T) (aTLS.ServerConfig, aTLS.Config) {
	t.Helper()
	cert, pool := generateTestStdCert(t, "sunny.example")
	serverCfg := &testSTDConfig{
		cfg: &tls.Config{
			Certificates: []tls.Certificate{cert},
			NextProtos:   []string{"h3"},
			MinVersion:   tls.VersionTLS13,
		},
	}
	clientCfg := &testSTDConfig{
		cfg: &tls.Config{
			ServerName: "sunny.example",
			RootCAs:    pool,
			NextProtos: []string{"h3"},
			MinVersion: tls.VersionTLS13,
		},
	}
	return serverCfg, clientCfg
}

func TestSunnyQUIC1RTT_TCPAndUDP(t *testing.T) {
	serverTLS, clientTLS := newSunnyTestTLSConfigs(t)
	handler := &echoServiceHandler{}
	service, err := NewSunnyService[string](SunnyServiceOptions{
		Context:   t.Context(),
		Logger:    logger.NOP(),
		TLSConfig: serverTLS,
		Handler:   handler,
	})
	require.NoError(t, err)
	service.UpdateUsers([]string{"alice"}, []string{"sunny-user"}, []string{"sunny-pass"})

	udpConn := startLocalUDP(t)
	if err := service.Start(udpConn); err != nil {
		_ = udpConn.Close()
		require.NoError(t, err)
	}
	defer service.Close()

	serverAddr := M.SocksaddrFromNet(udpConn.LocalAddr()).Unwrap()

	for _, udpStream := range []bool{false, true} {
		name := "datagram"
		if udpStream {
			name = "unistream"
		}
		t.Run(name, func(t *testing.T) {
			client, err := NewSunnyClient(SunnyClientOptions{
				Context:       t.Context(),
				Dialer:        N.SystemDialer,
				Logger:        logger.NOP(),
				ServerAddress: serverAddr,
				TLSConfig:     clientTLS.Clone(),
				Username:      "sunny-user",
				Password:      "sunny-pass",
				UDPStream:     udpStream,
			})
			require.NoError(t, err)
			defer client.CloseWithError(nil)

			assertTCPEcho(t, client, M.ParseSocksaddrHostPort("echo.sunny", 8080), []byte("hello sunnyquic 1rtt"))
			require.Equal(t, "alice", handler.lastTCPUser())

			assertUDPEcho(t, client)
			require.Equal(t, "alice", handler.lastUDPUser())
		})
	}
}

func TestSunnyQUIC0RTT(t *testing.T) {
	serverTLS, clientTLS := newSunnyTestTLSConfigs(t)
	handler := &echoServiceHandler{}
	service, err := NewSunnyService[string](SunnyServiceOptions{
		Context:          t.Context(),
		Logger:           logger.NOP(),
		TLSConfig:        serverTLS,
		ZeroRTTHandshake: true,
		Handler:          handler,
	})
	require.NoError(t, err)
	service.UpdateUsers([]string{"alice"}, []string{"u0"}, []string{"p0"})

	udpConn := startLocalUDP(t)
	if err := service.Start(udpConn); err != nil {
		_ = udpConn.Close()
		require.NoError(t, err)
	}
	defer service.Close()

	client, err := NewSunnyClient(SunnyClientOptions{
		Context:          t.Context(),
		Dialer:           N.SystemDialer,
		Logger:           logger.NOP(),
		ServerAddress:    M.SocksaddrFromNet(udpConn.LocalAddr()).Unwrap(),
		TLSConfig:        clientTLS,
		Username:         "u0",
		Password:         "p0",
		ZeroRTTHandshake: true,
	})
	require.NoError(t, err)
	defer client.CloseWithError(nil)

	assertTCPEcho(t, client, M.ParseSocksaddrHostPort("echo.sunny", 80), []byte("sunny-first"))
	time.Sleep(50 * time.Millisecond)
	client.CloseIdleConnections()

	assertTCPEcho(t, client, M.ParseSocksaddrHostPort("echo.sunny", 80), []byte("sunny-0rtt"))

	client.connAccess.Lock()
	sess := client.session
	client.connAccess.Unlock()
	require.NotNil(t, sess, "expected active session")
	select {
	case <-sess.quicConn.HandshakeComplete():
	case <-time.After(3 * time.Second):
		require.Fail(t, "timed out waiting for 0-RTT handshake completion")
	}
	require.True(t, sess.quicConn.ConnectionState().Used0RTT, "expected Used0RTT == true on resumed SunnyQUIC connection")
}

func TestSunnyQUICWrongCredentials(t *testing.T) {
	serverTLS, clientTLS := newSunnyTestTLSConfigs(t)
	handler := &echoServiceHandler{}
	service, err := NewSunnyService[string](SunnyServiceOptions{
		Context:   t.Context(),
		Logger:    logger.NOP(),
		TLSConfig: serverTLS,
		Handler:   handler,
	})
	require.NoError(t, err)
	service.UpdateUsers([]string{"alice"}, []string{"u1"}, []string{"p1"})

	udpConn := startLocalUDP(t)
	if err := service.Start(udpConn); err != nil {
		_ = udpConn.Close()
		require.NoError(t, err)
	}
	defer service.Close()

	client, err := NewSunnyClient(SunnyClientOptions{
		Context:       t.Context(),
		Dialer:        N.SystemDialer,
		Logger:        logger.NOP(),
		ServerAddress: M.SocksaddrFromNet(udpConn.LocalAddr()).Unwrap(),
		TLSConfig:     clientTLS,
		Username:      "u1",
		Password:      "wrong-pass",
	})
	require.NoError(t, err)
	defer client.CloseWithError(nil)

	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	conn, err := client.DialConn(ctx, M.ParseSocksaddrHostPort("echo.sunny", 80))
	if err == nil {
		_, _ = conn.Write([]byte("trigger"))
		buf1 := make([]byte, 16)
		_, err = conn.Read(buf1)
		_ = conn.Close()
	}
	var appErr *quic.ApplicationError
	require.ErrorAs(t, err, &appErr)
	require.EqualValues(t, SunnyAuthErrorCode, appErr.ErrorCode)
}

func TestSunnyQUICAuthTimeout(t *testing.T) {
	serverTLS, clientTLS := newSunnyTestTLSConfigs(t)
	handler := &echoServiceHandler{}
	service, err := NewSunnyService[string](SunnyServiceOptions{
		Context:     t.Context(),
		Logger:      logger.NOP(),
		TLSConfig:   serverTLS,
		AuthTimeout: 150 * time.Millisecond,
		Handler:     handler,
	})
	require.NoError(t, err)
	service.UpdateUsers([]string{"alice"}, []string{"u1"}, []string{"p1"})

	udpConn := startLocalUDP(t)
	if err := service.Start(udpConn); err != nil {
		_ = udpConn.Close()
		require.NoError(t, err)
	}
	defer service.Close()

	stdClientCfg, err := clientTLS.STDConfig()
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	rawConn, err := quic.DialAddr(ctx, udpConn.LocalAddr().String(), stdClientCfg, &quic.Config{})
	require.NoError(t, err)
	defer rawConn.CloseWithError(0, "")

	// Do NOT send CmdAuthenticate; server must close the connection after AuthTimeout.
	select {
	case <-rawConn.Context().Done():
		// Closed promptly by server.
	case <-time.After(2 * time.Second):
		require.Fail(t, "expected server to close unauthenticated SunnyQUIC connection after AuthTimeout")
	}
}

func TestSunnyQUICUpdateUsers(t *testing.T) {
	serverTLS, clientTLS := newSunnyTestTLSConfigs(t)
	handler := &echoServiceHandler{}
	service, err := NewSunnyService[string](SunnyServiceOptions{
		Context:   t.Context(),
		Logger:    logger.NOP(),
		TLSConfig: serverTLS,
		Handler:   handler,
	})
	require.NoError(t, err)
	service.UpdateUsers([]string{"alice"}, []string{"u1"}, []string{"p1"})

	udpConn := startLocalUDP(t)
	if err := service.Start(udpConn); err != nil {
		_ = udpConn.Close()
		require.NoError(t, err)
	}
	defer service.Close()

	serverAddr := M.SocksaddrFromNet(udpConn.LocalAddr()).Unwrap()

	client1, err := NewSunnyClient(SunnyClientOptions{
		Context:       t.Context(),
		Dialer:        N.SystemDialer,
		Logger:        logger.NOP(),
		ServerAddress: serverAddr,
		TLSConfig:     clientTLS.Clone(),
		Username:      "u1",
		Password:      "p1",
	})
	require.NoError(t, err)
	assertTCPEcho(t, client1, M.ParseSocksaddrHostPort("echo.sunny", 80), []byte("before"))
	_ = client1.CloseWithError(nil)
	require.Equal(t, "alice", handler.lastTCPUser())

	service.UpdateUsers([]string{"bob"}, []string{"u2"}, []string{"p2"})

	client2, err := NewSunnyClient(SunnyClientOptions{
		Context:       t.Context(),
		Dialer:        N.SystemDialer,
		Logger:        logger.NOP(),
		ServerAddress: serverAddr,
		TLSConfig:     clientTLS.Clone(),
		Username:      "u2",
		Password:      "p2",
	})
	require.NoError(t, err)
	defer client2.CloseWithError(nil)
	assertTCPEcho(t, client2, M.ParseSocksaddrHostPort("echo.sunny", 80), []byte("after"))
	require.Equal(t, "bob", handler.lastTCPUser())

	clientOld, err := NewSunnyClient(SunnyClientOptions{
		Context:       t.Context(),
		Dialer:        N.SystemDialer,
		Logger:        logger.NOP(),
		ServerAddress: serverAddr,
		TLSConfig:     clientTLS.Clone(),
		Username:      "u1",
		Password:      "p1",
	})
	require.NoError(t, err)
	defer clientOld.CloseWithError(nil)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	conn, err := clientOld.DialConn(ctx, M.ParseSocksaddrHostPort("echo.sunny", 80))
	if err == nil {
		_, _ = conn.Write([]byte("trigger"))
		b := make([]byte, 16)
		_, err = conn.Read(b)
		_ = conn.Close()
	}
	var appErr *quic.ApplicationError
	require.ErrorAs(t, err, &appErr)
	require.EqualValues(t, SunnyAuthErrorCode, appErr.ErrorCode)
}
