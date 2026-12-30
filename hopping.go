package shadowquic

import (
	"context"
	"errors"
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
)

// Keep one connected UDP facade for the lifetime of the QUIC transport.
// A raw descriptor would pin quic-go's batched I/O to the first socket.
type hoppingConn struct {
	remote net.Addr

	access            sync.Mutex
	closed            bool
	readDeadline      time.Time
	wakeups           uint64 // Distinguish internal interrupts from caller deadlines across concurrent reads.
	current, previous *hopSocket
	retire            *time.Timer
	writeDeadline     time.Time
}

type hopSocket struct {
	net.Conn
	readers  sync.WaitGroup
	retired  chan struct{}
	pending  []byte
	consumed chan struct{}
}

func (s *hopSocket) close() error {
	close(s.retired)
	return s.Conn.Close()
}

func newHoppingConn(conn net.Conn) *hoppingConn {
	h := &hoppingConn{
		remote: conn.RemoteAddr(),
		current: &hopSocket{
			Conn:    conn,
			retired: make(chan struct{}),
		},
	}
	qtls.SetDesiredBufferSizes(conn)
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
	h.access.Lock()
	defer h.access.Unlock()
	if h.closed {
		return net.ErrClosed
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
	if err := next.SetReadDeadline(h.readDeadline); err != nil {
		return err
	}
	// Wake direct reads before handing the old socket to the drain loop.
	if err := h.current.SetReadDeadline(time.Now()); err != nil {
		return err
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
		h.access.Lock()
		defer h.access.Unlock()
		if h.previous == old {
			if old.pending != nil {
				_ = h.current.SetReadDeadline(h.readDeadline)
			}
			_ = old.close()
			h.previous = nil
		}
	})
	go h.drain(old)
	return nil
}

func (h *hoppingConn) drain(old *hopSocket) {
	// No new direct reads can start on old after the switch.
	old.readers.Wait()
	if err := old.SetReadDeadline(time.Time{}); err != nil {
		return
	}
	buffer := buf.NewPacket()
	defer buffer.Release()
	freeBytes := buffer.FreeBytes()
	consumed := make(chan struct{}, 1)
	for {
		n, err := old.Read(freeBytes)
		if err != nil {
			return
		}
		h.access.Lock()
		if h.closed || h.previous != old {
			h.access.Unlock()
			return
		}
		// Only late replies need a copy. Interrupt a blocked current read
		// and keep its deadline expired until the reply is consumed.
		if err := h.current.SetReadDeadline(time.Now()); err != nil {
			h.access.Unlock()
			return
		}
		h.wakeups++
		old.pending = freeBytes[:n]
		old.consumed = consumed
		h.access.Unlock()
		select {
		case <-consumed:
		case <-old.retired:
			return
		}
	}
}

func (h *hoppingConn) Read(p []byte) (int, error) {
	for {
		h.access.Lock()
		if h.closed {
			h.access.Unlock()
			return 0, net.ErrClosed
		}
		conn := h.current
		if old := h.previous; old != nil && old.pending != nil {
			if !h.readDeadline.IsZero() && !time.Now().Before(h.readDeadline) {
				h.access.Unlock()
				return 0, os.ErrDeadlineExceeded
			}
			err := conn.SetReadDeadline(h.readDeadline)
			n := copy(p, old.pending)
			old.pending = nil
			old.consumed <- struct{}{}
			h.access.Unlock()
			return n, err
		}
		wakeups := h.wakeups
		conn.readers.Add(1)
		h.access.Unlock()

		n, err := conn.Read(p)
		conn.readers.Done()
		if err == nil || n > 0 {
			return n, err
		}
		h.access.Lock()
		retry := conn != h.current || (wakeups != h.wakeups && errors.Is(err, os.ErrDeadlineExceeded))
		h.access.Unlock()
		if !retry {
			return 0, err
		}
	}
}

func (h *hoppingConn) Write(p []byte) (int, error) {
	h.access.Lock()
	conn := h.current
	h.access.Unlock()
	return conn.Write(p)
}

func (h *hoppingConn) Close() error {
	h.access.Lock()
	defer h.access.Unlock()
	if h.closed {
		return nil
	}
	h.closed = true
	if h.previous != nil {
		h.retire.Stop()
		_ = h.previous.close()
		h.previous = nil
	}
	return h.current.close()
}

func (h *hoppingConn) LocalAddr() net.Addr {
	h.access.Lock()
	defer h.access.Unlock()
	return h.current.LocalAddr()
}

func (h *hoppingConn) RemoteAddr() net.Addr {
	return h.remote
}

func (h *hoppingConn) SetReadDeadline(t time.Time) error {
	h.access.Lock()
	defer h.access.Unlock()
	if h.previous == nil || h.previous.pending == nil {
		if err := h.current.SetReadDeadline(t); err != nil {
			return err
		}
	}
	h.readDeadline = t
	return nil
}

func (h *hoppingConn) SetWriteDeadline(t time.Time) error {
	h.access.Lock()
	defer h.access.Unlock()
	h.writeDeadline = t
	return h.current.SetWriteDeadline(t)
}

func (h *hoppingConn) SetDeadline(t time.Time) error {
	if err := h.SetReadDeadline(t); err != nil {
		return err
	}
	return h.SetWriteDeadline(t)
}
