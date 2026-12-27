package shadowquic

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"math/big"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

type testServiceHandler struct {
	onTCP func(ctx context.Context, conn net.Conn, source, destination M.Socksaddr, onClose N.CloseHandlerFunc)
	onUDP func(ctx context.Context, conn N.PacketConn, source, destination M.Socksaddr, onClose N.CloseHandlerFunc)
}

func (h *testServiceHandler) NewConnectionEx(ctx context.Context, conn net.Conn, source, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	if h.onTCP != nil {
		h.onTCP(ctx, conn, source, destination, onClose)
		return
	}
	_ = conn.Close()
}

func (h *testServiceHandler) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	if h.onUDP != nil {
		h.onUDP(ctx, conn, source, destination, onClose)
		return
	}
	_ = conn.Close()
}

func newTestStdTLSCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		DNSNames:              []string{"localhost"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
	}
}

func newTestSessionPair(t *testing.T, udpStream bool, handler ServiceHandler) (*clientSession, *serverSession) {
	t.Helper()
	cert := newTestStdTLSCert(t)
	serverTLS := &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h3"},
	}
	clientTLS := &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{"h3"},
		ServerName:         "localhost",
	}
	quicCfg := &quic.Config{
		EnableDatagrams:       true,
		MaxIncomingStreams:    1 << 16,
		MaxIncomingUniStreams: 1 << 16,
	}

	listener, err := quic.ListenAddr("127.0.0.1:0", serverTLS, quicCfg)
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = listener.Close()
	})

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	serverConnCh := make(chan *quic.Conn, 1)
	go func() {
		conn, acceptErr := listener.Accept(t.Context())
		if acceptErr == nil {
			serverConnCh <- conn
		}
	}()

	clientQUIC, err := quic.DialAddr(ctx, listener.Addr().String(), clientTLS, quicCfg)
	require.NoError(t, err)

	var serverQUIC *quic.Conn
	select {
	case serverQUIC = <-serverConnCh:
	case <-ctx.Done():
		require.Fail(t, "timed out waiting for server QUIC accept")
	}

	var closeIdle atomic.Bool
	cSession := newClientSession(t.Context(), clientQUIC, nil, udpStream, &closeIdle, logger.NOP())
	sSession := newServerSession(serverSessionOptions{
		ctx:      t.Context(),
		quicConn: serverQUIC,
		handler:  handler,
		logger:   logger.NOP(),
	})
	go sSession.run()

	t.Cleanup(func() {
		cSession.closeWithError(nil)
		sSession.closeWithError(nil)
	})

	return cSession, sSession
}

func TestRelayHeaderCoalescingAndCachedBytes(t *testing.T) {
	t.Parallel()

	type tcpResult struct {
		dst     M.Socksaddr
		payload []byte
		err     error
	}
	gotCh := make(chan tcpResult, 3)

	handler := &testServiceHandler{
		onTCP: func(_ context.Context, conn net.Conn, _, destination M.Socksaddr, _ N.CloseHandlerFunc) {
			defer conn.Close()
			data, err := io.ReadAll(conn)
			gotCh <- tcpResult{dst: destination, payload: data, err: err}
			if err == nil {
				_, _ = conn.Write([]byte("ack:"))
				_, _ = conn.Write(data)
			}
		},
	}

	cSession, _ := newTestSessionPair(t, false, handler)

	t.Run("coalesce_with_headroom", func(t *testing.T) {
		dst := M.Socksaddr{Fqdn: "target.example.com", Port: 443}
		conn, err := cSession.dialTCP(t.Context(), dst, false)
		require.NoError(t, err)
		defer conn.Close()

		cConn := conn.(*clientStreamConn)
		require.True(t, cConn.NeedHandshakeForWrite())
		headroom := cConn.FrontHeadroom()
		require.Equal(t, 1+AddressSerializer.AddrPortLen(dst), headroom)

		buffer := buf.NewSize(headroom + 64)
		buffer.Resize(headroom, 0)
		_, _ = buffer.WriteString("hello-coalesced")
		require.NoError(t, cConn.WriteBuffer(buffer))

		require.False(t, cConn.NeedHandshakeForWrite())
		require.Equal(t, 0, cConn.FrontHeadroom())

		_, err = cConn.Write([]byte("-second"))
		require.NoError(t, err)
		require.NoError(t, cConn.CloseWrite())

		reply, err := io.ReadAll(cConn)
		require.NoError(t, err)
		require.Equal(t, "ack:hello-coalesced-second", string(reply))

		res := <-gotCh
		require.NoError(t, res.err)
		require.Equal(t, dst, res.dst)
		require.Equal(t, "hello-coalesced-second", string(res.payload))
	})

	t.Run("coalesce_without_headroom", func(t *testing.T) {
		dst := M.Socksaddr{Addr: netip.MustParseAddr("127.0.0.1"), Port: 8080}
		conn, err := cSession.dialTCP(t.Context(), dst, false)
		require.NoError(t, err)
		defer conn.Close()

		cConn := conn.(*clientStreamConn)
		buffer := buf.NewSize(32)
		_, _ = buffer.WriteString("no-headroom-data")
		require.NoError(t, cConn.WriteBuffer(buffer))
		require.NoError(t, cConn.CloseWrite())

		reply, err := io.ReadAll(cConn)
		require.NoError(t, err)
		require.Equal(t, "ack:no-headroom-data", string(reply))

		res := <-gotCh
		require.NoError(t, res.err)
		require.Equal(t, dst, res.dst)
		require.Equal(t, "no-headroom-data", string(res.payload))
	})

	t.Run("empty_closewrite_flushes_header", func(t *testing.T) {
		dst := M.Socksaddr{Addr: netip.MustParseAddr("127.0.0.1"), Port: 9090}
		conn, err := cSession.dialTCP(t.Context(), dst, false)
		require.NoError(t, err)
		defer conn.Close()

		cConn := conn.(*clientStreamConn)
		require.NoError(t, cConn.CloseWrite())
		require.False(t, cConn.NeedHandshakeForWrite())

		reply, err := io.ReadAll(cConn)
		require.NoError(t, err)
		require.Equal(t, "ack:", string(reply))

		res := <-gotCh
		require.NoError(t, res.err)
		require.Equal(t, dst, res.dst)
		require.Empty(t, res.payload)
	})
}

func TestRelayCopyConnHalfCloseAndDelayedReply(t *testing.T) {
	t.Parallel()

	// Use a real loopback TCP listener so the responder supports half-close (CloseWrite),
	// matching real sing-box outbound TCP targets.
	tcpLn, err := net.Listen(N.NetworkTCP, "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = tcpLn.Close()
	})

	responderConnCh := make(chan net.Conn, 1)
	go func() {
		conn, acceptErr := tcpLn.Accept()
		if acceptErr == nil {
			responderConnCh <- conn
		}
	}()

	// Server side bridges accepted QUIC stream via bufio.CopyConn to the TCP responder.
	responderDone := make(chan error, 1)
	handler := &testServiceHandler{
		onTCP: func(ctx context.Context, conn net.Conn, _, _ M.Socksaddr, _ N.CloseHandlerFunc) {
			out, dialErr := net.Dial(N.NetworkTCP, tcpLn.Addr().String())
			if dialErr != nil {
				_ = conn.Close()
				responderDone <- dialErr
				return
			}
			go func() {
				responderDone <- bufio.CopyConn(ctx, conn, out)
			}()
		},
	}

	cSession, _ := newTestSessionPair(t, false, handler)
	dst := M.Socksaddr{Addr: netip.MustParseAddr("127.0.0.1"), Port: 12345}
	clientConn, err := cSession.dialTCP(t.Context(), dst, false)
	require.NoError(t, err)
	defer clientConn.Close()

	// Requester sends request and half-closes.
	_, err = clientConn.Write([]byte("req-payload"))
	require.NoError(t, err)
	require.NoError(t, clientConn.(N.WriteCloser).CloseWrite())

	var responder net.Conn
	select {
	case responder = <-responderConnCh:
	case <-time.After(5 * time.Second):
		require.Fail(t, "timed out waiting for server handler")
	}
	defer responder.Close()

	// Responder reads request, waits 50ms, then sends delayed reply and stays idle (does NOT close).
	reqBuf := make([]byte, len("req-payload"))
	_, err = io.ReadFull(responder, reqBuf)
	require.NoError(t, err)
	require.Equal(t, "req-payload", string(reqBuf))

	time.Sleep(50 * time.Millisecond)
	_, err = responder.Write([]byte("delayed-reply"))
	require.NoError(t, err)

	// Requester reads the delayed reply completely.
	replyBuf := make([]byte, len("delayed-reply"))
	_, err = io.ReadFull(clientConn, replyBuf)
	require.NoError(t, err)
	require.Equal(t, "delayed-reply", string(replyBuf))

	// Now requester fully closes (sends STOP_SENDING on QUIC stream) while responder stays idle.
	// bufio.CopyConn on the server MUST exit promptly without timeout!
	require.NoError(t, clientConn.Close())

	select {
	case <-responderDone:
	case <-time.After(3 * time.Second):
		require.Fail(t, "bufio.CopyConn stalled after requester full close while responder remained idle")
	}
}

func TestStreamNotifyCloseConcurrencyAndReentry(t *testing.T) {
	t.Parallel()

	handler := &testServiceHandler{
		onTCP: func(_ context.Context, conn net.Conn, _, _ M.Socksaddr, _ N.CloseHandlerFunc) {
			defer conn.Close()
			_, _ = io.Copy(conn, conn)
		},
	}

	cSession, _ := newTestSessionPair(t, false, handler)
	dst := M.Socksaddr{Addr: netip.MustParseAddr("127.0.0.1"), Port: 7777}

	// Open two sibling streams on the same QUIC connection.
	s1, err := cSession.dialTCP(t.Context(), dst, false)
	require.NoError(t, err)
	s2, err := cSession.dialTCP(t.Context(), dst, false)
	require.NoError(t, err)
	defer s2.Close()

	notifier := s1.(N.CloseNotifier)

	var (
		fired1 atomic.Int32
		fired2 atomic.Int32
		late   atomic.Int32
	)
	// Callback 1 synchronously re-enters Close() — must NOT deadlock.
	notifier.NotifyClose(func() {
		fired1.Add(1)
		_ = s1.Close()
	})
	notifier.NotifyClose(func() {
		fired2.Add(1)
	})

	// Concurrent NotifyClose registrations racing with Close.
	var waitGroup sync.WaitGroup
	var raceFired atomic.Int32
	for range 16 {
		waitGroup.Go(func() {
			notifier.NotifyClose(func() {
				raceFired.Add(1)
			})
		})
	}

	require.NoError(t, s1.Close())
	waitGroup.Wait()

	require.Equal(t, int32(1), fired1.Load())
	require.Equal(t, int32(1), fired2.Load())
	require.Equal(t, int32(16), raceFired.Load())

	// Late registration after Close fires immediately and once.
	notifier.NotifyClose(func() {
		late.Add(1)
	})
	require.Equal(t, int32(1), late.Load())

	// Sibling stream s2 MUST remain completely usable after s1 closed!
	msg := []byte("sibling-still-alive")
	_, err = s2.Write(msg)
	require.NoError(t, err)
	echo := make([]byte, len(msg))
	_, err = io.ReadFull(s2, echo)
	require.NoError(t, err)
	require.Equal(t, msg, echo)
}

func TestRelayFirstWriteTimeoutRetry(t *testing.T) {
	resume := make(chan struct{})
	got := make(chan []byte, 1)
	s, _ := newTestSessionPair(t, false, &testServiceHandler{onTCP: func(ctx context.Context, c net.Conn, _, _ M.Socksaddr, _ N.CloseHandlerFunc) {
		defer c.Close()
		select {
		case <-resume:
		case <-ctx.Done():
			return
		}
		data, _ := io.ReadAll(c)
		got <- data
	}})
	conn, err := s.dialTCP(t.Context(), M.ParseSocksaddr("127.0.0.1:443"), false)
	require.NoError(t, err)
	defer conn.Close()
	// Exceed the initial stream window while the peer holds off reading.
	payload := bytes.Repeat([]byte("X"), 4<<20)
	require.NoError(t, conn.SetWriteDeadline(time.Now().Add(300*time.Millisecond)))
	n, err := conn.Write(payload)
	close(resume)
	require.True(t, E.IsTimeout(err))
	require.Positive(t, n)
	require.Less(t, n, len(payload))
	require.NoError(t, conn.SetWriteDeadline(time.Now().Add(5*time.Second)))
	written, err := conn.Write(payload[n:])
	require.NoError(t, err)
	require.Equal(t, len(payload)-n, written)
	require.NoError(t, conn.(N.WriteCloser).CloseWrite())
	select {
	case data := <-got:
		require.Equal(t, payload, data)
	case <-time.After(5 * time.Second):
		require.Fail(t, "peer did not receive FIN")
	}
}
