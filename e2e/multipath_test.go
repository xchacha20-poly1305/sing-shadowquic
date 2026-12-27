package e2e

import (
	"bytes"
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/congestion"
	"github.com/sagernet/sing-quic"
	congestion_meta2 "github.com/sagernet/sing-quic/congestion_meta2"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
	"github.com/xchacha20-poly1305/sing-shadowquic"
)

func TestSunnyExtraPath(t *testing.T) {
	t.Run("GoClient", func(t *testing.T) {
		testSunnyPath(t, false, "bbr")
	})
	for _, congestionControl := range []string{"cubic", "new_reno", "brutal"} {
		t.Run(congestionControl, func(t *testing.T) {
			testSunnyPath(t, false, congestionControl)
		})
	}
	t.Run("RustClient", func(t *testing.T) {
		testSunnyPath(t, true, "bbr")
	})
}

func testSunnyPath(t *testing.T, rust bool, cc string) {
	p := generateCertificates(t)
	dst := startEcho(t)
	var server M.Socksaddr
	if rust {
		server = M.ParseSocksaddr(goServerPaths(t, sunny, p, dst, 2))
	} else {
		server, _ = rustServerOptions(t, sunny, p, map[string]any{"max-path-num": 2})
	}
	relay, stats := startPathRelay(t, server)
	sent, received := &stats.sent, &stats.received
	var c N.Dialer
	if rust {
		c, _ = rustClientOptions(t, sunny, p, server.String(), password, false, map[string]any{
			"max-path-num": 2,
			"extra-paths":  []string{relay.LocalAddr().String()},
		})
	} else {
		goClient, err := shadowquic.NewSunnyClient(shadowquic.SunnyClientOptions{
			Context:           t.Context(),
			Dialer:            N.SystemDialer,
			Logger:            logger.NOP(),
			ServerAddress:     server,
			TLSConfig:         &tlsConfig{cfg: p.clientTLS()},
			Username:          user,
			Password:          password,
			CongestionControl: cc,
			ExtraPaths:        []shadowquic.SunnyExtraPath{{ServerAddress: M.ParseSocksaddr(relay.LocalAddr().String())}},
		})
		require.NoError(t, err)
		defer goClient.CloseWithError(nil)
		c = clientDialer{goClient}
	}
	require.NoError(t, transfer(t, c, dst.tcp))
	require.Eventually(t, func() bool {
		return received.Load() > 0
	}, timeout, 10*time.Millisecond)
	sent.Store(0)
	received.Store(0)
	// A probe can be lost or delayed while the peer supplies path CIDs.
	// Continue exercising the same connection until a full validation round
	// and several packets of application data have crossed the relay.
	data := sent
	if rust {
		data = received
	}
	deadline := time.Now().Add(timeout)
	for (data.Load() < 32<<10 || (!rust && stats.large.Load() <= 5)) && time.Now().Before(deadline) {
		require.NoError(t, transfer(t, c, dst.tcp))
		time.Sleep(5 * time.Millisecond)
	}
	t.Logf("extra path sent %d, received %d", sent.Load(), received.Load())
	require.GreaterOrEqual(t, data.Load(), int64(32<<10))
	checkUDP(t, c, dst.udp)
	if !rust {
		// Repeated packets above the initial MTU prove the path is carrying
		// application data, not just the few probes used to discover the MTU.
		require.Greater(t, stats.large.Load(), int64(5))
		stats.limit.Store(1290)
		stats.atFloor.Store(0)
		for end := time.Now().Add(timeout); stats.atFloor.Load() < 5 && time.Now().Before(end); {
			require.NoError(t, transfer(t, c, dst.tcp))
			time.Sleep(5 * time.Millisecond)
		}
		require.Positive(t, stats.dropped.Load())
		require.GreaterOrEqual(t, stats.atFloor.Load(), int64(5))
		t.Logf("secondary: %d packets above 1300, %d dropped, %d at 1290 after fallback", stats.large.Load(), stats.dropped.Load(), stats.atFloor.Load())
	}
}

type pathStats struct {
	sent, received, dropped atomic.Int64
	limit                   atomic.Int32
	large, atFloor          atomic.Int64
}

func startPathRelay(t *testing.T, server M.Socksaddr) (net.PacketConn, *pathStats) {
	t.Helper()
	relay, err := net.ListenPacket("udp4", loopback)
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = relay.Close()
	})
	var stats pathStats
	go func() {
		buffer := make([]byte, 65535)
		var client net.Addr
		for {
			n, from, err := relay.ReadFrom(buffer)
			if err != nil {
				return
			}
			if from.String() == server.String() {
				stats.received.Add(int64(n))
				if client != nil {
					relay.WriteTo(buffer[:n], client)
				}
			} else {
				client = from
				if limit := stats.limit.Load(); limit > 0 && n > int(limit) {
					stats.dropped.Add(1)
					continue
				}
				if n > 1300 {
					stats.large.Add(1)
				}
				if n == 1290 {
					stats.atFloor.Add(1)
				}
				stats.sent.Add(int64(n))
				_, _ = relay.WriteTo(buffer[:n], server.UDPAddr())
			}
		}
	}()

	return relay, &stats
}

func TestShadowMTUBlackHole(t *testing.T) {
	p := generateCertificates(t)
	dst := startEcho(t)
	server, _ := rustServer(t, shadow, p)
	relay, stats := startPathRelay(t, server)
	c, err := shadowquic.NewClient(shadowquic.ClientOptions{
		Context:                     t.Context(),
		Dialer:                      N.SystemDialer,
		Logger:                      logger.NOP(),
		ServerAddress:               M.ParseSocksaddr(relay.LocalAddr().String()),
		ServerName:                  "localhost",
		RootCAs:                     p.roots,
		Username:                    user,
		Password:                    password,
		QUICOptions:                 qtls.QUICOptions{InitialPacketSize: 1300},
		EnableMTUBlackHoleDetection: true,
		MinPacketSize:               1200,
	})
	require.NoError(t, err)
	defer c.CloseWithError(nil)
	d := clientDialer{c}
	require.NoError(t, transfer(t, d, dst.tcp))
	// A fresh handshake with the configured 1300-byte Initial cannot pass
	// this relay. The next transfer must recover on the existing connection.
	stats.limit.Store(1200)
	require.NoError(t, transfer(t, d, dst.tcp))
	require.Positive(t, stats.dropped.Load())
	t.Logf("recovered after %d oversized datagrams were dropped", stats.dropped.Load())
	checkUDP(t, d, dst.udp)
}

// Use real BBR controllers with a non-default starting size. A black hole
// confined to the second socket must not reset the primary controller.
func TestPathControllerIsolation(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), timeout)
	defer cancel()
	p := generateCertificates(t)
	cfg := &quic.Config{
		MaxPaths:                    2,
		InitialPacketSize:           1360,
		MinPacketSize:               1290,
		DisablePathMTUDiscovery:     true,
		EnableMTUBlackHoleDetection: true,
		MTUBlackHoleThreshold:       4,
	}
	listener, err := quic.ListenAddr(loopback, p.serverTLS(), cfg.Clone())
	require.NoError(t, err)
	defer listener.Close()
	var initial, recovered, unexpected atomic.Int32
	cfg.CongestionControlFactory = func(size congestion.ByteCount) congestion.CongestionControl {
		switch size {
		case 1360:
			initial.Add(1)
		case 1290:
			recovered.Add(1)
		default:
			unexpected.Add(1)
		}
		return congestion_meta2.NewBbrSenderWithProfile(size, congestion_meta2.ProfileStandard)
	}
	conn, err := quic.DialAddr(ctx, listener.Addr().String(), p.clientTLS(), cfg)
	require.NoError(t, err)
	defer conn.CloseWithError(0, "")
	s, err := listener.Accept(ctx)
	require.NoError(t, err)
	require.EqualValues(t, 1, initial.Load())
	relay, stats := startPathRelay(t, M.ParseSocksaddr(listener.Addr().String()))
	socket, err := net.Dial("udp4", relay.LocalAddr().String())
	require.NoError(t, err)
	require.NoError(t, conn.OpenExtraPath(ctx, socket))
	require.EqualValues(t, 2, initial.Load())
	deadline, _ := ctx.Deadline()
	payload := bytes.Repeat([]byte("independent paths"), 4096)
	transferOnce := func() {
		out, err := conn.OpenUniStreamSync(ctx)
		require.NoError(t, err)
		require.NoError(t, out.SetWriteDeadline(deadline))
		_, err = out.Write(payload)
		require.NoError(t, err)
		require.NoError(t, out.Close())
		in, err := s.AcceptUniStream(ctx)
		require.NoError(t, err)
		require.NoError(t, in.SetReadDeadline(deadline))
		got, err := io.ReadAll(in)
		require.NoError(t, err)
		require.True(t, bytes.Equal(payload, got))
	}
	transferOnce()
	require.Positive(t, stats.large.Load())
	stats.limit.Store(1290)
	for stats.atFloor.Load() < 3 && ctx.Err() == nil {
		transferOnce()
	}
	require.NoError(t, ctx.Err())
	require.EqualValues(t, 2, initial.Load())
	require.EqualValues(t, 1, recovered.Load())
	require.Zero(t, unexpected.Load())
	t.Logf("client controllers: %d at 1360, %d rebuilt at 1290", initial.Load(), recovered.Load())
}
