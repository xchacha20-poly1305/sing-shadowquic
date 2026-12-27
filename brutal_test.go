package shadowquic

import (
	"bytes"
	"math"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/quic-go/congestion"
	"github.com/sagernet/quic-go/monotime"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

// Interop alone cannot detect a wrong bit/byte conversion, double counting
// callbacks, premature compensation, stale loss samples or shared path state.
func TestBrutalWindow(t *testing.T) {
	factory, err := congestionFactory(t.Context(), "brutal", &BrutalOptions{ACKCompensate: true})
	require.NoError(t, err)
	c := factory(1300).(*brutalSender)
	other := factory(1300)
	require.EqualValues(t, 137500, c.GetCongestionWindow())
	now := monotime.Now()
	batch := func(acked, lost int, rtt time.Duration) {
		t.Helper()
		a := make([]congestion.AckedPacketInfo, acked)
		for i := range a {
			a[i].BytesAcked = 1300
		}
		// Quinn reports one aggregate loss event after the ACK batch.
		// Rounding the two fragments independently would activate compensation early.
		var l []congestion.LostPacketInfo
		if lost > 0 {
			l = []congestion.LostPacketInfo{
				{BytesLost: congestion.ByteCount(lost*1300 - 100)},
				{BytesLost: 100},
			}
		}
		c.SetRTTStatsProvider(brutalRTT{rtt: rtt})
		c.OnCongestionEventEx(0, now, a, l)
	}
	batch(23, 25, 80*time.Millisecond)
	require.Equal(t, 1.0, c.ackRate)
	batch(1, 0, 80*time.Millisecond)
	require.EqualValues(t, 110000, c.GetCongestionWindow())
	// 50 samples, 50% delivery clamped to 80%, smoothed RTT 90ms.
	batch(1, 0, 160*time.Millisecond)
	require.EqualValues(t, 154687, c.GetCongestionWindow())
	require.EqualValues(t, 137500, other.GetCongestionWindow())
	now = now.Add(6 * time.Second)
	batch(1, 0, 90*time.Millisecond)
	require.EqualValues(t, 123750, c.GetCongestionWindow())
	plain, err := congestionFactory(t.Context(), "brutal", nil)
	require.NoError(t, err)
	c = plain(1300).(*brutalSender)
	batch(24, 25, 80*time.Millisecond)
	batch(1, 0, 80*time.Millisecond)
	require.EqualValues(t, 110000, c.GetCongestionWindow())
	batch(200, 0, time.Millisecond)
	require.EqualValues(t, 16384, c.GetCongestionWindow())
}

type brutalRTT struct {
	congestion.RTTStatsProvider
	rtt time.Duration
}

func (r brutalRTT) SmoothedRTT() time.Duration {
	return r.rtt
}

func TestBrutalConfiguration(t *testing.T) {
	for _, name := range []string{"", "bbr", "cubic", "new_reno"} {
		_, err := congestionFactory(t.Context(), name, &BrutalOptions{})
		require.Error(t, err)
	}
	for _, opt := range []BrutalOptions{
		{CWNDGain: math.NaN()},
		{MinACKRate: 1.1},
		{MinWindow: math.MaxUint64},
	} {
		_, err := congestionFactory(t.Context(), "brutal", &opt)
		require.Error(t, err)
	}
}

// Drop one full-sized data packet after authentication, before the server
// sees it. The stream must recover while the sender uses the requested floor.
type brutalLossSocket struct {
	net.PacketConn
	drop atomic.Bool
}

func (s *brutalLossSocket) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		n, addr, err := s.PacketConn.ReadFrom(p)
		if err != nil || n < 1000 || !s.drop.CompareAndSwap(true, false) {
			return n, addr, err
		}
	}
}

func TestShadowBrutalLossRecovery(t *testing.T) {
	server, err := NewService[string](ServiceOptions{
		Context:           t.Context(),
		Logger:            logger.NOP(),
		ServerName:        "echo.example",
		Handler:           &echoServiceHandler{},
		CongestionControl: "brutal",
	})
	require.NoError(t, err)
	server.UpdateUsers([]string{"alice"}, []string{"user"}, []string{"password"})
	socket := &brutalLossSocket{PacketConn: startLocalUDP(t)}
	defer socket.Close()
	require.NoError(t, server.Start(socket))
	defer server.Close()
	const floor = 23456
	client, err := NewClient(ClientOptions{
		Context:           t.Context(),
		Dialer:            N.SystemDialer,
		Logger:            logger.NOP(),
		ServerAddress:     M.SocksaddrFromNet(socket.LocalAddr()).Unwrap(),
		ServerName:        "echo.example",
		Username:          "user",
		Password:          "password",
		CongestionControl: "brutal",
		Brutal: &BrutalOptions{
			Bandwidth:     1_000_000,
			MinWindow:     floor,
			ACKCompensate: true,
		},
	})
	require.NoError(t, err)
	defer client.CloseWithError(nil)
	dst := M.ParseSocksaddr("echo.internal:8080")
	assertTCPEcho(t, client, dst, []byte("ready"))
	session, err := client.offer(t.Context())
	require.NoError(t, err)
	socket.drop.Store(true)
	assertTCPEcho(t, client, dst, bytes.Repeat([]byte("loss"), 64*1024))
	stats := session.quicConn.ConnectionStats()
	t.Logf("lost %d packets, cwnd %d bytes, RTT %s", stats.PacketsLost, stats.CongestionWindow, stats.SmoothedRTT)
	require.False(t, socket.drop.Load())
	require.Positive(t, stats.PacketsLost)
	require.EqualValues(t, floor, stats.CongestionWindow)
}
