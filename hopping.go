package shadowquic

import (
	"context"
	"math/rand/v2"
	"net"
	"os"
	"sync"
	"time"

	"github.com/sagernet/sing-quic"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/pipe"
)

// Keep one connected UDP facade for the lifetime of the QUIC transport.
// A raw descriptor would pin quic-go's batched I/O to the first socket.
type hoppingConn struct {
	remote       net.Addr
	packets      chan hopPacket
	done         chan struct{}
	readDeadline pipe.Deadline

	mu                sync.Mutex
	current, previous *hopSocket
	retire            *time.Timer
	writeDeadline     time.Time
}

type hopSocket struct {
	net.Conn
	retired chan struct{}
}

func (s *hopSocket) close() error {
	close(s.retired)
	return s.Conn.Close()
}

type hopPacket struct {
	socket *hopSocket
	buffer *buf.Buffer
	err    error
}

func newHoppingConn(conn net.Conn) *hoppingConn {
	h := &hoppingConn{
		remote: conn.RemoteAddr(),
		current: &hopSocket{
			Conn:    conn,
			retired: make(chan struct{}),
		},
		packets:      make(chan hopPacket),
		done:         make(chan struct{}),
		readDeadline: pipe.MakeDeadline(),
	}
	qtls.SetDesiredBufferSizes(conn)
	go h.receive(h.current)
	return h
}

func (c *Client) hopLoop(ctx context.Context, h *hoppingConn) {
	// Pin the address chosen by the first dial even for round-robin DNS.
	target := M.SocksaddrFromNet(h.remote).Unwrap()
	for {
		delay := c.hopInterval + time.Duration(rand.Int64N(int64(c.hopIntervalJitter)+1))
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
		next, err := c.dialer.DialContext(ctx, N.NetworkUDP, target)
		if err == nil {
			err = h.switchSocket(next)
			if err != nil {
				_ = next.Close()
			}
		}
		if err != nil && ctx.Err() == nil && c.logger != nil {
			c.logger.Warn("failed to change local UDP port: ", err)
		}
	}
}

func (h *hoppingConn) switchSocket(next net.Conn) error {
	if M.SocksaddrFromNet(next.RemoteAddr()).Unwrap() != M.SocksaddrFromNet(h.remote).Unwrap() {
		return E.New("UDP remote address changed")
	}
	qtls.SetDesiredBufferSizes(next)
	h.mu.Lock()
	defer h.mu.Unlock()
	select {
	case <-h.done:
		return net.ErrClosed
	default:
	}
	local := M.SocksaddrFromNet(h.current.LocalAddr()).Unwrap()
	addr := M.SocksaddrFromNet(next.LocalAddr()).Unwrap()
	if local.Addr != addr.Addr || local.Port == addr.Port {
		return E.New("expected a new UDP port on the same local address")
	}
	if !h.writeDeadline.IsZero() {
		if err := next.SetWriteDeadline(h.writeDeadline); err != nil {
			return err
		}
	}
	if h.previous != nil {
		h.retire.Stop()
		_ = h.previous.close()
	}
	old := h.current
	socket := &hopSocket{
		Conn:    next,
		retired: make(chan struct{}),
	}
	h.previous, h.current = old, socket
	// Drain replies already in flight, retaining at most one old socket.
	h.retire = time.AfterFunc(time.Second, func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		if h.previous == old {
			_ = old.close()
			h.previous = nil
		}
	})
	go h.receive(socket)
	return nil
}

func (h *hoppingConn) receive(conn *hopSocket) {
	for {
		b := buf.NewPacket()
		n, err := conn.Read(b.FreeBytes())
		b.Truncate(n)
		select {
		case h.packets <- hopPacket{
			socket: conn,
			buffer: b,
			err:    err,
		}:
		case <-conn.retired:
			b.Release()
			return
		}
		if err != nil {
			return
		}
	}
}

func (h *hoppingConn) Read(p []byte) (int, error) {
	for {
		select {
		case <-h.done:
			return 0, net.ErrClosed
		case <-h.readDeadline.Wait():
			return 0, os.ErrDeadlineExceeded
		case packet := <-h.packets:
			n := copy(p, packet.buffer.Bytes())
			packet.buffer.Release()
			if packet.err != nil {
				h.mu.Lock()
				active := packet.socket == h.current
				h.mu.Unlock()
				if !active {
					continue
				}
			}
			return n, packet.err
		}
	}
}

func (h *hoppingConn) Write(p []byte) (int, error) {
	h.mu.Lock()
	conn := h.current
	h.mu.Unlock()
	return conn.Write(p)
}

func (h *hoppingConn) Close() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	select {
	case <-h.done:
		return nil
	default:
		close(h.done)
	}
	if h.previous != nil {
		h.retire.Stop()
		_ = h.previous.close()
		h.previous = nil
	}
	return h.current.close()
}

func (h *hoppingConn) LocalAddr() net.Addr {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.current.LocalAddr()
}

func (h *hoppingConn) RemoteAddr() net.Addr {
	return h.remote
}

func (h *hoppingConn) SetReadDeadline(t time.Time) error {
	h.readDeadline.Set(t)
	return nil
}

func (h *hoppingConn) SetWriteDeadline(t time.Time) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.writeDeadline = t
	return h.current.SetWriteDeadline(t)
}

func (h *hoppingConn) SetDeadline(t time.Time) error {
	h.readDeadline.Set(t)
	return h.SetWriteDeadline(t)
}
