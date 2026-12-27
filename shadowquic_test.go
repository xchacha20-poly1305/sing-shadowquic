package shadowquic

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-quic"
	"github.com/sagernet/sing/common/auth"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	utls "github.com/metacubex/utls"
	"github.com/stretchr/testify/require"
)

type echoServiceHandler struct {
	access   sync.Mutex
	tcpUsers []string
	udpUsers []string
	tcpDests []M.Socksaddr
	udpDests []M.Socksaddr
}

func (h *echoServiceHandler) NewConnectionEx(ctx context.Context, conn net.Conn, _ M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	user, _ := auth.UserFromContext[string](ctx)
	h.access.Lock()
	h.tcpUsers = append(h.tcpUsers, user)
	h.tcpDests = append(h.tcpDests, destination)
	h.access.Unlock()

	defer func() {
		_ = conn.Close()
		if onClose != nil {
			onClose(nil)
		}
	}()
	_, _ = io.Copy(conn, conn)
}

func (h *echoServiceHandler) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, _ M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	user, _ := auth.UserFromContext[string](ctx)
	h.access.Lock()
	h.udpUsers = append(h.udpUsers, user)
	h.udpDests = append(h.udpDests, destination)
	h.access.Unlock()

	defer func() {
		_ = conn.Close()
		if onClose != nil {
			onClose(nil)
		}
	}()
	for {
		buffer := buf.NewPacket()
		dst, err := conn.ReadPacket(buffer)
		if err != nil {
			buffer.Release()
			return
		}
		if err := conn.WritePacket(buffer, dst); err != nil {
			return
		}
	}
}

func (h *echoServiceHandler) lastTCPUser() string {
	h.access.Lock()
	defer h.access.Unlock()
	if len(h.tcpUsers) == 0 {
		return ""
	}
	return h.tcpUsers[len(h.tcpUsers)-1]
}

func (h *echoServiceHandler) lastUDPUser() string {
	h.access.Lock()
	defer h.access.Unlock()
	if len(h.udpUsers) == 0 {
		return ""
	}
	return h.udpUsers[len(h.udpUsers)-1]
}

func generateTestStdCert(t *testing.T, dnsName string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{dnsName},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	parsed, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	pool := x509.NewCertPool()
	pool.AddCert(parsed)
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
		Leaf:        parsed,
	}, pool
}

func startLocalUDP(t *testing.T) *net.UDPConn {
	t.Helper()
	conn, err := net.ListenUDP(N.NetworkUDP, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	require.NoError(t, err)
	return conn
}

func startDecoyQUICServer(t *testing.T, dnsName string) (string, *x509.CertPool, func()) {
	t.Helper()
	cert, pool := generateTestStdCert(t, dnsName)
	udpConn := startLocalUDP(t)
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h3"},
		MinVersion:   tls.VersionTLS13,
	}
	listener, err := quic.Listen(udpConn, tlsCfg, &quic.Config{})
	if err != nil {
		_ = udpConn.Close()
		require.NoError(t, err)
	}
	go func() {
		for {
			conn, err := listener.Accept(t.Context())
			if err != nil {
				return
			}
			go func(c *quic.Conn) {
				for {
					st, err := c.AcceptStream(t.Context())
					if err != nil {
						return
					}
					go func(s *quic.Stream) {
						defer s.Close()
						data, _ := io.ReadAll(s)
						_, _ = s.Write(append([]byte("DECOY:"), data...))
					}(st)
				}
			}(conn)
		}
	}()
	cleanup := func() {
		_ = listener.Close()
		_ = udpConn.Close()
	}
	return udpConn.LocalAddr().String(), pool, cleanup
}

type testClient interface {
	DialConn(ctx context.Context, destination M.Socksaddr) (net.Conn, error)
	ListenPacket(ctx context.Context) (net.PacketConn, error)
}

func assertTCPEcho(t *testing.T, client testClient, dst M.Socksaddr, msg []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	conn, err := client.DialConn(ctx, dst)
	require.NoError(t, err)
	defer conn.Close()
	_, err = conn.Write(msg)
	require.NoError(t, err)
	got := make([]byte, len(msg))
	_, err = io.ReadFull(conn, got)
	require.NoError(t, err)
	require.Equal(t, msg, got)
}

func assertUDPEcho(t *testing.T, client testClient) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	packetConn, err := client.ListenPacket(ctx)
	require.NoError(t, err)
	defer packetConn.Close()

	// IPv4 destination
	ipDst := M.SocksaddrFrom(netip.MustParseAddr("198.51.100.10"), 5353)
	_, err = packetConn.WriteTo([]byte("udp-ipv4"), ipDst)
	require.NoError(t, err)
	buf1 := make([]byte, 64)
	n, from, err := packetConn.ReadFrom(buf1)
	require.NoError(t, err)
	require.Equal(t, "udp-ipv4", string(buf1[:n]))
	require.Equal(t, ipDst.String(), M.SocksaddrFromNet(from).String())

	// Domain destination preservation
	domDst := M.ParseSocksaddrHostPort("dns.example.com", 53)
	_, err = packetConn.WriteTo([]byte("udp-domain"), domDst)
	require.NoError(t, err)
	n, from, err = packetConn.ReadFrom(buf1)
	require.NoError(t, err)
	require.Equal(t, "udp-domain", string(buf1[:n]))
	fromAddr := M.SocksaddrFromNet(from)
	require.Equal(t, "dns.example.com", fromAddr.Fqdn)
	require.Equal(t, uint16(53), fromAddr.Port)
}

func TestShadowQUIC1RTT_TCPAndUDP(t *testing.T) {
	handler := &echoServiceHandler{}
	service, err := NewService[string](ServiceOptions{
		Context:    t.Context(),
		Logger:     logger.NOP(),
		ServerName: "camouflage.example",
		Handler:    handler,
	})
	require.NoError(t, err)
	service.UpdateUsers([]string{"alice"}, []string{"user1"}, []string{"pass1"})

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
			client, err := NewClient(ClientOptions{
				Context:       t.Context(),
				Dialer:        N.SystemDialer,
				Logger:        logger.NOP(),
				ServerAddress: serverAddr,
				Username:      "user1",
				Password:      "pass1",
				ServerName:    "camouflage.example",
				UDPStream:     udpStream,
			})
			require.NoError(t, err)
			defer client.CloseWithError(nil)

			assertTCPEcho(t, client, M.ParseSocksaddrHostPort("echo.internal", 8080), []byte("hello shadowquic 1rtt"))
			require.Equal(t, "alice", handler.lastTCPUser())

			assertUDPEcho(t, client)
			require.Equal(t, "alice", handler.lastUDPUser())
		})
	}
}

func TestShadowQUIC0RTT(t *testing.T) {
	handler := &echoServiceHandler{}
	service, err := NewService[string](ServiceOptions{
		Context:          t.Context(),
		Logger:           logger.NOP(),
		ServerName:       "zero.example",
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

	serverAddr := M.SocksaddrFromNet(udpConn.LocalAddr()).Unwrap()
	client, err := NewClient(ClientOptions{
		Context:          t.Context(),
		Dialer:           N.SystemDialer,
		Logger:           logger.NOP(),
		ServerAddress:    serverAddr,
		Username:         "u0",
		Password:         "p0",
		ServerName:       "zero.example",
		ZeroRTTHandshake: true,
	})
	require.NoError(t, err)
	defer client.CloseWithError(nil)

	// 1st connection: 1-RTT + session ticket
	assertTCPEcho(t, client, M.ParseSocksaddrHostPort("echo.internal", 80), []byte("first-flight"))

	// Give server a moment to deliver NewSessionTicket before closing idle connection.
	time.Sleep(50 * time.Millisecond)
	client.CloseIdleConnections()

	// 2nd connection: should resume with 0-RTT!
	assertTCPEcho(t, client, M.ParseSocksaddrHostPort("echo.internal", 80), []byte("zero-rtt-flight"))

	client.connAccess.Lock()
	sess := client.session
	client.connAccess.Unlock()
	require.NotNil(t, sess, "expected active session")
	select {
	case <-sess.quicConn.HandshakeComplete():
	case <-time.After(3 * time.Second):
		require.Fail(t, "timed out waiting for 0-RTT handshake completion")
	}
	require.True(t, sess.quicConn.ConnectionState().Used0RTT, "expected Used0RTT == true on resumed ShadowQUIC connection")
	state, loaded := sess.quicConn.UTLSConnectionState()
	require.True(t, loaded)
	require.Equal(t, utls.JLSAuthenticated, state.JLS.Status)
}

func TestShadowQUICUpdateUsers(t *testing.T) {
	handler := &echoServiceHandler{}
	service, err := NewService[string](ServiceOptions{
		Context:    t.Context(),
		Logger:     logger.NOP(),
		ServerName: "reload.example",
		Handler:    handler,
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

	client1, err := NewClient(ClientOptions{
		Context:       t.Context(),
		Dialer:        N.SystemDialer,
		Logger:        logger.NOP(),
		ServerAddress: serverAddr,
		Username:      "u1",
		Password:      "p1",
		ServerName:    "reload.example",
	})
	require.NoError(t, err)
	assertTCPEcho(t, client1, M.ParseSocksaddrHostPort("t.local", 80), []byte("before-reload"))
	_ = client1.CloseWithError(nil)
	require.Equal(t, "alice", handler.lastTCPUser())

	// Hot-reload users: replace alice with bob.
	service.UpdateUsers([]string{"bob"}, []string{"u2"}, []string{"p2"})

	client2, err := NewClient(ClientOptions{
		Context:       t.Context(),
		Dialer:        N.SystemDialer,
		Logger:        logger.NOP(),
		ServerAddress: serverAddr,
		Username:      "u2",
		Password:      "p2",
		ServerName:    "reload.example",
	})
	require.NoError(t, err)
	defer client2.CloseWithError(nil)
	assertTCPEcho(t, client2, M.ParseSocksaddrHostPort("t.local", 80), []byte("after-reload"))
	require.Equal(t, "bob", handler.lastTCPUser())

	// Old user u1 should now be rejected.
	clientOld, err := NewClient(ClientOptions{
		Context:       t.Context(),
		Dialer:        N.SystemDialer,
		Logger:        logger.NOP(),
		ServerAddress: serverAddr,
		Username:      "u1",
		Password:      "p1",
		ServerName:    "reload.example",
	})
	require.NoError(t, err)
	defer clientOld.CloseWithError(nil)
	ctx, cancel := context.WithTimeout(t.Context(), 400*time.Millisecond)
	defer cancel()
	conn, err := clientOld.DialConn(ctx, M.ParseSocksaddrHostPort("t.local", 80))
	if conn != nil {
		_ = conn.Close()
	}
	require.Error(t, err, "expected old user u1 to fail after UpdateUsers")
}

func TestShadowQUICWrongCredsAndHijackedServer(t *testing.T) {
	// Start a non-JLS QUIC decoy server with a trusted cert for "decoy.example".
	decoyAddr, rootCAs, stopDecoy := startDecoyQUICServer(t, "decoy.example")
	defer stopDecoy()

	// 1. JLS client dialing a non-JLS (hijacked) QUIC server directly must fail with ErrJLSAuthFailed.
	t.Run("hijacked-server-1rtt", func(t *testing.T) {
		client, err := NewClient(ClientOptions{
			Context:       t.Context(),
			Dialer:        N.SystemDialer,
			Logger:        logger.NOP(),
			ServerAddress: M.ParseSocksaddr(decoyAddr),
			Username:      "user1",
			Password:      "pass1",
			ServerName:    "decoy.example",
			RootCAs:       rootCAs,
		})
		require.NoError(t, err)
		defer client.CloseWithError(nil)

		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		conn, err := client.DialConn(ctx, M.ParseSocksaddrHostPort("t.local", 80))
		if conn != nil {
			_ = conn.Close()
		}
		require.ErrorIs(t, err, ErrJLSAuthFailed)
	})

	// 2. ShadowQUIC server with JLSUpstream pointing to the decoy:
	// wrong password, wrong username, and wrong SNI all fall back to the decoy,
	// so the JLS client completes TLS with the decoy and rejects it with ErrJLSAuthFailed!
	handler := &echoServiceHandler{}
	service, err := NewService[string](ServiceOptions{
		Context:     t.Context(),
		Logger:      logger.NOP(),
		ServerName:  "decoy.example",
		JLSUpstream: decoyAddr,
		Handler:     handler,
	})
	require.NoError(t, err)
	service.UpdateUsers([]string{"alice"}, []string{"user1"}, []string{"pass1"})

	udpConn := startLocalUDP(t)
	if err := service.Start(udpConn); err != nil {
		_ = udpConn.Close()
		require.NoError(t, err)
	}
	defer service.Close()
	serverAddr := M.SocksaddrFromNet(udpConn.LocalAddr()).Unwrap()

	cases := []struct {
		name string
		user string
		pass string
		sni  string
	}{
		{"wrong-password", "user1", "wrong-pass", "decoy.example"},
		{"wrong-username", "wrong-user", "pass1", "decoy.example"},
		{"wrong-sni", "user1", "pass1", "other.example"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client, err := NewClient(ClientOptions{
				Context:       t.Context(),
				Dialer:        N.SystemDialer,
				Logger:        logger.NOP(),
				ServerAddress: serverAddr,
				Username:      tc.user,
				Password:      tc.pass,
				ServerName:    tc.sni,
				RootCAs:       rootCAs,
			})
			require.NoError(t, err)
			defer client.CloseWithError(nil)

			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			conn, err := client.DialConn(ctx, M.ParseSocksaddrHostPort("t.local", 80))
			if conn != nil {
				_ = conn.Close()
			}
			require.Error(t, err)
			// For matching SNI ("decoy.example"), decoy cert verifies and client explicitly catches ErrJLSAuthFailed.
			if tc.sni == "decoy.example" {
				require.ErrorIs(t, err, ErrJLSAuthFailed)
			}
		})
	}
}

func TestShadowQUICJLSUpstreamFallback(t *testing.T) {
	t.Run("unlimited", func(t *testing.T) {
		testJLSUpstreamFallback(t, 0)
	})
	t.Run("limited", func(t *testing.T) {
		testJLSUpstreamFallback(t, 800_000)
	})
}

func testJLSUpstreamFallback(t *testing.T, rate uint64) {
	decoyAddr, rootCAs, stopDecoy := startDecoyQUICServer(t, "decoy.example")
	defer stopDecoy()

	handler := &echoServiceHandler{}
	service, err := NewService[string](ServiceOptions{
		Context:                t.Context(),
		Logger:                 logger.NOP(),
		ServerName:             "decoy.example",
		JLSUpstreamRateLimit:   rate,
		JLSUpstream:            decoyAddr,
		JLSUpstreamIdleTimeout: 200 * time.Millisecond,
		Handler:                handler,
	})
	require.NoError(t, err)
	service.UpdateUsers([]string{"alice"}, []string{"user1"}, []string{"pass1"})

	udpConn := startLocalUDP(t)
	if err := service.Start(udpConn); err != nil {
		_ = udpConn.Close()
		require.NoError(t, err)
	}
	defer service.Close()

	// Normal non-JLS QUIC client (active prober) dials the ShadowQUIC server.
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	probeConn, err := quic.DialAddr(ctx, udpConn.LocalAddr().String(), &tls.Config{
		ServerName: "decoy.example",
		RootCAs:    rootCAs,
		NextProtos: []string{"h3"},
	}, &quic.Config{})
	require.NoError(t, err)

	stream, err := probeConn.OpenStreamSync(ctx)
	if err != nil {
		_ = probeConn.CloseWithError(0, "")
		require.NoError(t, err)
	}
	_, err = stream.Write([]byte("probe-payload"))
	require.NoError(t, err)
	_ = stream.Close()
	reply, err := io.ReadAll(stream)
	require.NoError(t, err)
	require.Equal(t, "DECOY:probe-payload", string(reply))

	require.Equal(t, 1, service.fallback.activeCount())

	_ = probeConn.CloseWithError(0, "")

	// Wait for idle timeout eviction.
	require.Eventually(t, func() bool {
		return service.fallback.activeCount() == 0
	}, 2*time.Second, 25*time.Millisecond, "fallback activeCount did not reach 0 after idle timeout")
}

func TestJLSRateLimiter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// At 800 kbit/s the bucket refills by 1000 bytes every 10 ms.
		lim := newJLSRateLimiter(800_000)
		for range 16 {
			if !lim.allow(1500) {
				break
			}
		}
		require.False(t, lim.allow(1500), "unbounded burst")
		time.Sleep(10 * time.Millisecond)
		require.False(t, lim.allow(1500), "refilled faster than configured")
		time.Sleep(5 * time.Millisecond)
		require.True(t, lim.allow(1500), "unused credit did not accumulate across cycles")
	})
}

type trackingDialer struct {
	N.Dialer
	closed atomic.Int32
}

type trackingConn struct {
	net.Conn
	closed *atomic.Int32
	once   sync.Once
}

func (c *trackingConn) Close() error {
	c.once.Do(func() {
		c.closed.Add(1)
	})
	return c.Conn.Close()
}

func (d *trackingDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	conn, err := d.Dialer.DialContext(ctx, network, destination)
	if err != nil {
		return nil, err
	}
	return &trackingConn{Conn: conn, closed: &d.closed}, nil
}

func TestShadowQUICDialCancellation(t *testing.T) {
	// 1. Mid-handshake cancel against an unresponsive UDP blackhole.
	blackhole := startLocalUDP(t)
	defer blackhole.Close()

	td := &trackingDialer{Dialer: N.SystemDialer}
	clientBH, err := NewClient(ClientOptions{
		Context:       t.Context(),
		Logger:        logger.NOP(),
		Dialer:        td,
		ServerAddress: M.SocksaddrFromNet(blackhole.LocalAddr()).Unwrap(),
		Username:      "u",
		Password:      "p",
		ServerName:    "bh.example",
		QUICOptions:   qtls.QUICOptions{IdleTimeout: 5 * time.Second},
	})
	require.NoError(t, err)

	dialCtx, dialCancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer dialCancel()
	conn, err := clientBH.DialConn(dialCtx, M.ParseSocksaddrHostPort("t.local", 80))
	if conn != nil {
		_ = conn.Close()
	}
	require.ErrorIs(t, err, context.DeadlineExceeded)

	// Closing the client cancels the background offer and closes the owned UDP socket.
	_ = clientBH.CloseWithError(nil)
	require.Eventually(t, func() bool {
		return td.closed.Load() > 0
	}, 2*time.Second, 10*time.Millisecond, "expected owned UDP socket to be closed after CloseWithError")

	// 2. Post-success dial context cancellation must leave returned TCP conn and UDP packetConn usable.
	handler := &echoServiceHandler{}
	service, err := NewService[string](ServiceOptions{
		Context:    t.Context(),
		Logger:     logger.NOP(),
		ServerName: "postcancel.example",
		Handler:    handler,
	})
	require.NoError(t, err)
	service.UpdateUsers([]string{"alice"}, []string{"u"}, []string{"p"})
	udpConn := startLocalUDP(t)
	if err := service.Start(udpConn); err != nil {
		_ = udpConn.Close()
		require.NoError(t, err)
	}
	defer service.Close()

	clientCtx, cancelClient := context.WithCancel(t.Context())
	defer cancelClient()
	sessionDialer := &trackingDialer{Dialer: N.SystemDialer}
	client, err := NewClient(ClientOptions{
		Context:       clientCtx,
		Dialer:        sessionDialer,
		Logger:        logger.NOP(),
		ServerAddress: M.SocksaddrFromNet(udpConn.LocalAddr()).Unwrap(),
		Username:      "u",
		Password:      "p",
		ServerName:    "postcancel.example",
	})
	require.NoError(t, err)
	defer client.CloseWithError(nil)

	tcpDialCtx, tcpDialCancel := context.WithCancel(t.Context())
	tcpConn, err := client.DialConn(tcpDialCtx, M.ParseSocksaddrHostPort("t.local", 80))
	if err != nil {
		tcpDialCancel()
		require.NoError(t, err)
	}
	// Cancel dial ctx immediately AFTER DialConn returns!
	tcpDialCancel()
	defer tcpConn.Close()

	_, err = tcpConn.Write([]byte("still-alive"))
	require.NoError(t, err)
	got := make([]byte, len("still-alive"))
	_, err = io.ReadFull(tcpConn, got)
	require.NoError(t, err)
	require.Equal(t, "still-alive", string(got))

	udpDialCtx, udpDialCancel := context.WithCancel(t.Context())
	pc, err := client.ListenPacket(udpDialCtx)
	if err != nil {
		udpDialCancel()
		require.NoError(t, err)
	}
	udpDialCancel()
	defer pc.Close()

	dst := M.SocksaddrFrom(netip.MustParseAddr("198.51.100.1"), 53)
	_, err = pc.WriteTo([]byte("udp-alive"), dst)
	require.NoError(t, err)
	rbuf := make([]byte, 32)
	n, _, err := pc.ReadFrom(rbuf)
	require.NoError(t, err)
	require.Equal(t, "udp-alive", string(rbuf[:n]))

	// Canceling the client lifetime must release the shared socket even with both streams open.
	cancelClient()
	require.Eventually(t, func() bool {
		return sessionDialer.closed.Load() == 1
	}, 2*time.Second, 10*time.Millisecond)
	_, err = client.DialConn(t.Context(), dst)
	require.ErrorIs(t, err, context.Canceled)
}

type fallbackLookupDialer struct {
	N.Dialer
	resolver *net.Resolver
	result   chan error
}

func (d *fallbackLookupDialer) DialContext(ctx context.Context, network string, dst M.Socksaddr) (net.Conn, error) {
	conn, err := (&net.Dialer{Resolver: d.resolver}).DialContext(ctx, network, dst.String())
	d.result <- ctx.Err()
	return conn, err
}

func TestFallbackShutdownDuringLookup(t *testing.T) {
	// Keep DNS entirely on loopback and leave the upstream lookup unanswered.
	dns := startLocalUDP(t)
	defer dns.Close()
	dialer := &fallbackLookupDialer{result: make(chan error, 1), resolver: &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, dns.LocalAddr().String())
		},
	}}
	service, err := NewService[string](ServiceOptions{
		Context:           t.Context(),
		Logger:            logger.NOP(),
		ServerName:        "decoy.example",
		JLSUpstream:       "fallback.example:443",
		JLSUpstreamDialer: dialer,
		Handler:           &echoServiceHandler{},
	})
	require.NoError(t, err)
	service.UpdateUsers([]string{"alice"}, []string{"user"}, []string{"pass"})
	socket := startLocalUDP(t)
	defer socket.Close()
	require.NoError(t, service.Start(socket))
	go func() {
		conn, _ := quic.DialAddr(t.Context(), socket.LocalAddr().String(), &tls.Config{ServerName: "decoy.example", NextProtos: []string{"h3"}, InsecureSkipVerify: true}, nil)
		if conn != nil {
			_ = conn.CloseWithError(0, "")
		}
	}()
	_ = dns.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, _, err := dns.ReadFrom(make([]byte, 1500)); err != nil {
		_ = service.Close()
		require.NoError(t, err)
	}
	closed := make(chan error, 1)
	go func() {
		closed <- service.Close()
	}()
	select {
	case err := <-closed:
		require.NoError(t, err)
	case <-time.After(time.Second):
		require.Fail(t, "service close stalled on DNS")
	}
	select {
	case err := <-dialer.result:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(time.Second):
		require.Fail(t, "lookup still running")
	}
}
