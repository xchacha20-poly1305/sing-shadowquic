package e2e

import (
	"bytes"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
	"github.com/xchacha20-poly1305/sing-shadowquic"
)

type lossRelay struct {
	delay                  atomic.Bool
	delayed                atomic.Int32
	up, down               atomic.Int32
	droppedUp, droppedDown atomic.Int32
	addr                   M.Socksaddr
}

func relayLoss(t *testing.T, server M.Socksaddr) *lossRelay {
	socket, err := net.ListenPacket("udp4", loopback)
	require.NoError(t, err)
	r := &lossRelay{addr: M.ParseSocksaddr(socket.LocalAddr().String())}
	done := make(chan struct{})
	t.Cleanup(func() {
		socket.Close()
		<-done
	})
	go func() {
		defer close(done)
		var timers sync.WaitGroup
		defer timers.Wait()
		var clientAddr net.Addr
		buffer := make([]byte, 65535)
		for {
			n, from, err := socket.ReadFrom(buffer)
			if err != nil {
				return
			}
			var dst net.Addr = server.UDPAddr()
			budget, dropped := &r.up, &r.droppedUp
			if from.String() == server.String() {
				dst = clientAddr
				budget, dropped = &r.down, &r.droppedDown
			} else {
				clientAddr = from
			}
			// Exclude handshake, control traffic, and padded path MTU probes.
			if n >= 760 && n < 1190 && budget.Load() > 0 {
				budget.Add(-1)
				dropped.Add(1)
				if r.delay.Load() {
					packet := bytes.Clone(buffer[:n])
					timers.Add(1)
					time.AfterFunc(100*time.Millisecond, func() {
						defer timers.Done()
						_, err := socket.WriteTo(packet, dst)
						if err == nil {
							r.delayed.Add(1)
						}
					})
				}
				continue
			}
			if dst != nil {
				_, _ = socket.WriteTo(buffer[:n], dst)
			}
		}
	}()
	return r
}

func direction(n, k uint8, initial bool) *shadowquic.FECDirectionOptions {
	return &shadowquic.FECDirectionOptions{
		N:            &n,
		K:            &k,
		Initial:      initial,
		FlushTimeout: new(25 * time.Millisecond),
	}
}

func rustDirection(fecDirectionOptions *shadowquic.FECDirectionOptions) map[string]any {
	if fecDirectionOptions == nil {
		return map[string]any{"enable": false}
	}
	options := map[string]any{
		"initial": fecDirectionOptions.Initial,
	}
	if fecDirectionOptions.Adaptive {
		options["adaptive"] = true
	}
	if fecDirectionOptions.N != nil {
		options["n"] = *fecDirectionOptions.N
	}
	if fecDirectionOptions.K != nil {
		options["k"] = *fecDirectionOptions.K
	}
	if fecDirectionOptions.Redundancy != nil {
		options["redundancy"] = *fecDirectionOptions.Redundancy
	}
	if fecDirectionOptions.FlushTimeout != nil {
		options["flush-timeout"] = fecDirectionOptions.FlushTimeout.Milliseconds()
	}
	return options
}

func fecBurst(t *testing.T, d N.Dialer, dst M.Socksaddr, r *lossRelay, up, down, count int, expectLoss bool) {
	t.Helper()
	packetConn, err := d.ListenPacket(t.Context(), M.ParseSocksaddr(loopback))
	require.NoError(t, err)
	defer packetConn.Close()
	require.NoError(t, packetConn.SetDeadline(time.Now().Add(timeout)))
	buffer := make([]byte, 2048)
	_, err = packetConn.WriteTo([]byte("warmup"), dst)
	require.NoError(t, err)
	n, _, err := packetConn.ReadFrom(buffer)
	require.NoError(t, err)
	require.Equal(t, "warmup", string(buffer[:n]))
	// Let the warmup block seal before arming loss on the next block.
	time.Sleep(80 * time.Millisecond)
	beforeUp, beforeDown := r.droppedUp.Load(), r.droppedDown.Load()
	r.up.Store(int32(up))
	r.down.Store(int32(down))
	want := make(map[byte][]byte)
	for i := range count {
		message := bytes.Repeat([]byte{byte(i + 1), byte(0xa0 + i), 0}, 270+7*i)
		want[message[0]] = message
		_, err = packetConn.WriteTo(message, dst)
		require.NoError(t, err)
	}
	require.NoError(t, packetConn.SetReadDeadline(time.Now().Add(250*time.Millisecond)))
	for {
		n, _, err = packetConn.ReadFrom(buffer)
		if err != nil {
			var ne net.Error
			require.ErrorAs(t, err, &ne)
			require.True(t, ne.Timeout())
			break
		}
		require.Positive(t, n)
		require.Contains(t, want, buffer[0], "duplicate delivery")
		require.Equal(t, want[buffer[0]], buffer[:n])
		delete(want, buffer[0])
	}
	lostUp, lostDown := r.droppedUp.Load()-beforeUp, r.droppedDown.Load()-beforeDown
	t.Logf("dropped up=%d down=%d, delivered %d/%d", lostUp, lostDown, count-len(want), count)
	require.EqualValues(t, up, lostUp)
	require.EqualValues(t, down, lostDown)
	if expectLoss {
		require.NotEmpty(t, want)
	} else {
		require.Empty(t, want)
	}
	require.NoError(t, packetConn.SetDeadline(time.Now().Add(timeout)))
	_, err = packetConn.WriteTo([]byte("still alive"), dst)
	require.NoError(t, err)
	n, _, err = packetConn.ReadFrom(buffer)
	require.NoError(t, err)
	require.Equal(t, "still alive", string(buffer[:n]))
}

func stressFEC(t *testing.T, d N.Dialer, dst M.Socksaddr, r *lossRelay) {
	t.Helper()
	conn, err := d.ListenPacket(t.Context(), M.ParseSocksaddr(loopback))
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, conn.SetDeadline(time.Now().Add(timeout)))
	_, err = conn.WriteTo([]byte("ready"), dst)
	require.NoError(t, err)
	_, _, err = conn.ReadFrom(make([]byte, 2048))
	require.NoError(t, err)
	time.Sleep(80 * time.Millisecond)
	before := r.droppedUp.Load()
	msg := bytes.Repeat([]byte{7}, 900)
	for range 40 {
		r.up.Store(3)
		for range 4 {
			_, err = conn.WriteTo(msg, dst)
			require.NoError(t, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	r.up.Store(0)
	dropped := r.droppedUp.Load() - before
	t.Logf("loss sample dropped %d uplink packets", dropped)
	require.Greater(t, dropped, int32(100))
}

func TestShadowFECStats(t *testing.T) {
	p := generateCertificates(t)
	dst := startEcho(t)
	dir := direction(6, 4, false)
	server := goServerWithIdle(t, shadow, p, dst, 0, &shadowquic.FECOptions{TX: dir, RX: dir}, 20*time.Second)
	options := map[string]any{"fec": map[string]any{"tx": rustDirection(dir), "rx": rustDirection(dir)}}
	d, log := rustClientOptions(t, shadow, p, server, password, false, options)
	require.NoError(t, transfer(t, d, dst.tcp))
	log.waitFor(t, "downlink connection stats")
	// Rust caches peer statistics for ten seconds. Refresh with nonzero counters.
	time.Sleep(10100 * time.Millisecond)
	require.NoError(t, transfer(t, d, dst.tcp))
	log.waitFor(t, "uplink FEC stats")
	log.waitFor(t, "downlink FEC stats")
}

func TestShadowFEC(t *testing.T) {
	for _, tc := range []struct {
		name            string
		tx, rx          *shadowquic.FECDirectionOptions
		up, down, count int
		loss            bool
	}{
		{"Adaptive", direction(24, 4, false), direction(6, 4, false), 1, 1, 4, false},
		{"AdaptiveInitial", direction(6, 4, true), direction(6, 4, true), 1, 1, 4, false},
		{"AdaptiveRefused", direction(6, 4, false), direction(6, 4, false), 2, 2, 4, false},
		{"Negotiated", direction(6, 4, false), direction(6, 4, false), 2, 2, 4, false},
		{"Initial", direction(6, 4, true), direction(8, 4, true), 2, 2, 4, false},
		{"Mixed", direction(6, 4, true), direction(8, 4, false), 1, 1, 1, false},
		{"MixedRX", direction(8, 4, false), direction(6, 4, true), 1, 1, 1, false},
		{"ServerOverride", direction(6, 4, false), nil, 2, 0, 4, false},
		{"ServerReject", nil, direction(6, 4, false), 0, 1, 1, true},
		{"TXOnly", direction(6, 4, false), nil, 1, 0, 1, false},
		{"RXOnly", nil, direction(6, 4, false), 0, 1, 1, false},
		{"Defaults", &shadowquic.FECDirectionOptions{}, &shadowquic.FECDirectionOptions{}, 1, 1, 1, false},
		{"Redundancy", &shadowquic.FECDirectionOptions{N: new(uint8(6)), Redundancy: new(1.0 / 3)}, direction(6, 4, false), 2, 2, 4, false},
		{"LateOriginal", direction(6, 4, false), direction(6, 4, false), 1, 1, 4, false},
		{"UDPStream", direction(6, 4, true), direction(6, 4, true), 1, 1, 1, false},
		{"Disabled", nil, nil, 1, 0, 1, true},
		{"Exhausted", direction(6, 4, false), direction(6, 4, false), 3, 0, 4, true},
	} {
		for _, useGoClient := range []bool{true, false} {
			role := "RustClient"
			if useGoClient {
				role = "GoClient"
			}
			t.Run(role+"/"+tc.name, func(t *testing.T) {
				p := generateCertificates(t)
				dst := startEcho(t)
				tx, rx := tc.tx, tc.rx
				if !useGoClient {
					tx, rx = rx, tx
				}
				adaptive := tc.name == "Adaptive" || tc.name == "AdaptiveInitial" || tc.name == "AdaptiveRefused"
				if adaptive {
					tx.Adaptive, rx.Adaptive = true, true
				}
				cfg := &shadowquic.FECOptions{TX: tx, RX: rx}
				rust := map[string]any{
					"tx": rustDirection(rx),
					"rx": rustDirection(tx),
				}
				options := map[string]any{"fec": rust}
				// The server may replace client TX dimensions. Its own TX must
				// match what the client armed for RX, otherwise it must refuse.
				switch tc.name {
				case "AdaptiveRefused":
					if useGoClient {
						rust["tx"], rust["rx"] = rustDirection(direction(6, 4, false)), rustDirection(direction(6, 4, false))
					} else {
						cfg.TX, cfg.RX = direction(6, 4, false), direction(6, 4, false)
					}
				case "ServerOverride":
					if useGoClient {
						cfg.TX = direction(5, 4, false)
					} else {
						rust["tx"] = rustDirection(direction(5, 4, false))
					}
				case "ServerReject":
					if useGoClient {
						rust["tx"] = rustDirection(direction(5, 4, false))
					} else {
						cfg.TX = direction(5, 4, false)
					}
				}
				if tc.name == "Disabled" {
					cfg = nil
					options = nil
				}
				var dialer N.Dialer
				var r *lossRelay
				var client *shadowquic.Client
				if useGoClient {
					server, _ := rustServerOptions(t, shadow, p, options)
					r = relayLoss(t, server)
					var err error
					client, err = shadowquic.NewClient(shadowquic.ClientOptions{
						Context:          t.Context(),
						Dialer:           N.SystemDialer,
						Logger:           logger.NOP(),
						ServerAddress:    r.addr,
						ServerName:       "localhost",
						RootCAs:          p.roots,
						Username:         user,
						Password:         password,
						FEC:              cfg,
						UDPStream:        tc.name == "UDPStream",
						ZeroRTTHandshake: tc.name == "Negotiated",
					})
					require.NoError(t, err)
					defer client.CloseWithError(nil)
					dialer = clientDialer{client}
				} else {
					server := goServerWithIdle(t, shadow, p, dst, 0, cfg, timeout)
					r = relayLoss(t, M.ParseSocksaddr(server))
					dialer, _ = rustClientOptions(t, shadow, p, r.addr.String(), password, tc.name == "UDPStream", options)
				}
				require.NoError(t, transfer(t, dialer, dst.tcp))
				if adaptive {
					// Exceed the 50-packet sample threshold and wait one control interval.
					for range 3 {
						require.NoError(t, transfer(t, dialer, dst.tcp))
					}
					time.Sleep(2200 * time.Millisecond)
					if tc.name != "AdaptiveRefused" {
						// With one repair per block, two erasures now exhaust either sender.
						fecBurst(t, dialer, dst.udp, r, 2, 0, 4, true)
						fecBurst(t, dialer, dst.udp, r, 0, 2, 4, true)
					}
				}
				if tc.name == "Adaptive" {
					// A sustained loss sample must raise the repair budget again.
					stressFEC(t, dialer, dst.udp, r)
					time.Sleep(2100 * time.Millisecond)
					fecBurst(t, dialer, dst.udp, r, 2, 0, 4, false)
				}
				r.delay.Store(tc.name == "LateOriginal")
				fecBurst(t, dialer, dst.udp, r, tc.up, tc.down, tc.count, tc.loss)
				if r.delay.Load() {
					require.EqualValues(t, 2, r.delayed.Load())
				}
				if client != nil && tc.name == "Negotiated" {
					_, first, active := client.ConnectionState()
					require.True(t, active)
					t.Logf("before reconnect %+v", first)
					require.GreaterOrEqual(t, first.Recovered, uint64(2))
					require.Positive(t, first.RepairACKs)
					require.NoError(t, client.CloseWithError(nil))
					require.NoError(t, transfer(t, dialer, dst.tcp))
					state, _, ok := client.ConnectionState()
					require.True(t, ok)
					t.Logf("reconnect Used0RTT=%v resumed=%v", state.Used0RTT, state.TLS.DidResume)
					require.True(t, state.Used0RTT)
					fecBurst(t, dialer, dst.udp, r, 1, 1, 1, false)
				}
				if client != nil {
					_, stats, loaded := client.ConnectionState()
					require.True(t, loaded)
					t.Logf("Go counters %+v", stats)
					if tc.down > 0 && !tc.loss && tc.name != "UDPStream" {
						require.GreaterOrEqual(t, stats.Recovered, uint64(1))
					}
					if tc.up > 0 && !tc.loss && tc.name != "UDPStream" {
						require.Positive(t, stats.RepairACKs)
					}
					if tx == nil {
						require.Zero(t, stats.SourcesTX)
					} else {
						require.Positive(t, stats.RepairsTX)
					}
				}
			})
		}
	}
}

// This test needs a Rust client that retains its endpoint's ticket cache.
func TestRustFECZeroRTT(t *testing.T) {
	requireRustSessionResumption(t)
	p := generateCertificates(t)
	dst := startEcho(t)
	dir := direction(6, 4, false)
	server := goServerConfig(t, shadow, p, dst, 0, &shadowquic.FECOptions{TX: dir, RX: dir})
	relay := relayLoss(t, M.ParseSocksaddr(server))
	options := map[string]any{
		"fec": map[string]any{
			"tx": rustDirection(dir),
			"rx": rustDirection(dir),
		},
	}
	d, log := rustClientOptions(t, shadow, p, relay.addr.String(), password, false, options)
	require.NoError(t, transfer(t, d, dst.tcp))
	log.waitFor(t, "QUIC Connection Error:timed out")
	require.NoError(t, transfer(t, d, dst.tcp))
	log.waitFor(t, "quic:zero_rtt_handshake_completed")
	fecBurst(t, d, dst.udp, relay, 1, 1, 1, false)
}
