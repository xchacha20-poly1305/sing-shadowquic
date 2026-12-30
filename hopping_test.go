package shadowquic

import (
	"net"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type observedUDPConn struct {
	*net.UDPConn
	reads chan *byte
}

func (c *observedUDPConn) Read(p []byte) (int, error) {
	select {
	case c.reads <- &p[0]:
	default:
	}
	return c.UDPConn.Read(p)
}

func TestHoppingRead(t *testing.T) {
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer server.Close()
	dial := func() *observedUDPConn {
		conn, err := net.DialUDP("udp4", nil, server.LocalAddr().(*net.UDPAddr))
		require.NoError(t, err)
		t.Cleanup(func() {
			_ = conn.Close()
		})
		return &observedUDPConn{conn, make(chan *byte, 1)}
	}
	old, next := dial(), dial()
	h := newHoppingConn(old)
	defer h.Close()
	require.NoError(t, h.SetReadDeadline(time.Now().Add(5*time.Second)))
	type packet struct {
		data string
		err  error
	}
	read := func(direct *observedUDPConn) <-chan packet {
		p := make([]byte, 64)
		result := make(chan packet, 1)
		go func() {
			n, err := h.Read(p)
			result <- packet{string(p[:n]), err}
		}()
		if direct != nil {
			select {
			case ptr := <-direct.reads:
				require.Same(t, &p[0], ptr)
			case <-time.After(time.Second):
				t.Fatal("no direct UDP read")
			}
		}
		return result
	}
	send := func(conn *observedUDPConn, payload string) {
		_, err := server.WriteToUDP([]byte(payload), conn.LocalAddr().(*net.UDPAddr))
		require.NoError(t, err)
	}
	first := read(old)
	require.NoError(t, h.switchSocket(next))
	select {
	case <-next.reads:
	case <-time.After(time.Second):
		t.Fatal("read stayed on the old port")
	}
	send(next, "new")
	require.Equal(t, packet{data: "new"}, <-first)
	late := read(next)
	send(old, "late")
	require.Equal(t, packet{data: "late"}, <-late)
	blocked := read(next)
	require.NoError(t, h.SetReadDeadline(time.Now().Add(30*time.Millisecond)))
	require.ErrorIs(t, (<-blocked).err, os.ErrDeadlineExceeded)
	require.NoError(t, h.SetReadDeadline(time.Now().Add(5*time.Second)))
	send(old, "restored")
	require.Eventually(t, func() bool {
		h.access.Lock()
		defer h.access.Unlock()
		return h.previous != nil && h.previous.pending != nil
	}, time.Second, time.Millisecond)
	require.Equal(t, packet{data: "restored"}, <-read(nil))
	require.Eventually(t, func() bool {
		h.access.Lock()
		defer h.access.Unlock()
		return h.previous == nil
	}, 2*time.Second, 10*time.Millisecond)
	send(next, "steady")
	require.Equal(t, packet{data: "steady"}, <-read(next))
	blocked = read(next)
	require.NoError(t, h.Close())
	require.ErrorIs(t, (<-blocked).err, net.ErrClosed)
}

// BenchmarkSteadyUDP measures one loopback send and one steady-state hopping read.
func BenchmarkSteadyUDP(b *testing.B) {
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(b, err)
	defer server.Close()
	conn, err := net.DialUDP("udp4", nil, server.LocalAddr().(*net.UDPAddr))
	require.NoError(b, err)
	h := newHoppingConn(conn)
	defer h.Close()

	dst := conn.LocalAddr().(*net.UDPAddr)
	payload := make([]byte, 1350)
	buffer := make([]byte, 1500)
	b.ReportAllocs()
	b.SetBytes(int64(len(payload)))
	for b.Loop() {
		if _, err := server.WriteToUDP(payload, dst); err != nil {
			b.Fatal(err)
		}
		n, err := h.Read(buffer)
		if err != nil {
			b.Fatal(err)
		}
		if n != len(payload) {
			b.Fatalf("received %d bytes, want %d", n, len(payload))
		}
	}
}
