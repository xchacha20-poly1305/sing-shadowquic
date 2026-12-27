package shadowquic

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	utls "github.com/metacubex/utls"
)

const (
	defaultJLSFallbackIdleTimeout = 60 * time.Second
	jlsRateLimitBurst             = 10 * time.Millisecond
)

type jlsFallbackManager struct {
	ctx          context.Context
	transport    *quic.Transport
	upstreamAddr string
	rateLimitBps uint64
	idleTimeout  time.Duration
	dialer       N.Dialer
	logger       logger.Logger

	access    sync.RWMutex
	conns     map[string]*jlsForwardConn
	closed    bool
	done      chan struct{}
	closeOnce sync.Once
	waitGroup sync.WaitGroup
}

type jlsForwardConn struct {
	key          string
	remoteAddr   net.Addr
	upstreamConn net.Conn
	sendLimiter  *jlsRateLimiter
	recvLimiter  *jlsRateLimiter
	lastActive   atomic.Int64
	closeOnce    sync.Once
}

func (c *jlsForwardConn) touch() {
	c.lastActive.Store(time.Now().UnixNano())
}

func (c *jlsForwardConn) close() {
	c.closeOnce.Do(func() {
		_ = c.upstreamConn.Close()
	})
}

type jlsRateLimiter struct {
	access         sync.Mutex
	last           time.Time
	bytesPerSecond float64
	capacity       float64
	tokens         float64
}

func newJLSRateLimiter(rateLimitBps uint64) *jlsRateLimiter {
	if rateLimitBps == 0 {
		return nil
	}
	rate := float64(rateLimitBps) / 8
	// A handshake flight may contain several back-to-back datagrams. Allow
	// four MTU-sized packets even when the 10 ms budget is smaller.
	capacity := max(4*1500, rate*jlsRateLimitBurst.Seconds())
	return &jlsRateLimiter{
		last:           time.Now(),
		bytesPerSecond: rate,
		capacity:       capacity,
		tokens:         capacity,
	}
}

func (l *jlsRateLimiter) allow(size int) bool {
	if l == nil {
		return true
	}
	l.access.Lock()
	defer l.access.Unlock()
	now := time.Now()
	l.tokens = min(l.capacity, l.tokens+now.Sub(l.last).Seconds()*l.bytesPerSecond)
	l.last = now
	if float64(size) > l.tokens {
		return false
	}
	l.tokens -= float64(size)
	return true
}

func newJLSFallbackManager(
	ctx context.Context,
	transport *quic.Transport,
	upstreamAddr string,
	rateLimitBps uint64,
	idleTimeout time.Duration,
	dialer N.Dialer,
	logger logger.Logger,
) *jlsFallbackManager {
	if idleTimeout <= 0 {
		idleTimeout = defaultJLSFallbackIdleTimeout
	}
	m := &jlsFallbackManager{
		ctx:          ctx,
		transport:    transport,
		upstreamAddr: upstreamAddr,
		rateLimitBps: rateLimitBps,
		idleTimeout:  idleTimeout,
		dialer:       dialer,
		logger:       logger,
		conns:        make(map[string]*jlsForwardConn),
		done:         make(chan struct{}),
	}
	if upstreamAddr != "" {
		m.waitGroup.Go(m.reapLoop)
	}
	return m
}

func (m *jlsFallbackManager) HandleHandshakeFallback(info *quic.HandshakeFallbackInfo) bool {
	if info == nil || !errors.Is(info.Err, utls.ErrJLSAuthFailed) {
		return false
	}
	if m.upstreamAddr == "" {
		// Silent drop: suppress CONNECTION_CLOSE without forwarding.
		return true
	}
	if info.RemoteAddr == nil {
		return true
	}
	key := info.RemoteAddr.String()

	m.access.RLock()
	if m.closed {
		m.access.RUnlock()
		return true
	}
	existing := m.conns[key]
	m.access.RUnlock()

	if existing != nil {
		existing.touch()
		for _, packet := range info.Packets {
			if existing.sendLimiter.allow(len(packet)) {
				_, _ = existing.upstreamConn.Write(packet)
			}
		}
		return true
	}

	upstreamConn, err := m.dialUpstream(info.Context)
	if err != nil {
		if m.logger != nil && !errors.Is(err, context.Canceled) {
			m.logger.Warn("jls fallback dial upstream ", m.upstreamAddr, ": ", err)
		}
		return true
	}

	entry := &jlsForwardConn{
		key:          key,
		remoteAddr:   info.RemoteAddr,
		upstreamConn: upstreamConn,
		sendLimiter:  newJLSRateLimiter(m.rateLimitBps),
		recvLimiter:  newJLSRateLimiter(m.rateLimitBps),
	}
	entry.touch()

	// Register in the interceptor map BEFORE returning true so subsequent
	// packets from this client are intercepted immediately.
	m.access.Lock()
	if m.closed || info.Context.Err() != nil {
		m.access.Unlock()
		entry.close()
		return true
	}
	if prev := m.conns[key]; prev != nil {
		m.access.Unlock()
		entry.close()
		prev.touch()
		for _, packet := range info.Packets {
			if prev.sendLimiter.allow(len(packet)) {
				_, _ = prev.upstreamConn.Write(packet)
			}
		}
		return true
	}
	m.conns[key] = entry
	m.waitGroup.Add(1)
	m.access.Unlock()

	// Start upstream response pump before replaying packets so responses
	// are read immediately.
	go m.pipeUpstream(entry)

	// Replay captured raw UDP datagrams in arrival order.
	for _, packet := range info.Packets {
		if len(packet) == 0 {
			continue
		}
		if entry.sendLimiter.allow(len(packet)) {
			if _, wErr := entry.upstreamConn.Write(packet); wErr != nil {
				if m.logger != nil {
					m.logger.Debug("jls fallback replay write: ", wErr)
				}
				break
			}
		}
	}
	return true
}

func (m *jlsFallbackManager) dialUpstream(handshakeCtx context.Context) (net.Conn, error) {
	// Keep service context values for custom dialers, but also interrupt DNS
	// and dialing when the listener stops waiting for this handshake.
	ctx, cancel := context.WithCancel(m.ctx)
	defer cancel()
	stop := context.AfterFunc(handshakeCtx, cancel)
	defer stop()
	if err := handshakeCtx.Err(); err != nil {
		return nil, err
	}
	if m.dialer != nil {
		return m.dialer.DialContext(ctx, N.NetworkUDP, M.ParseSocksaddr(m.upstreamAddr))
	}
	return (&net.Dialer{}).DialContext(ctx, N.NetworkUDP, m.upstreamAddr)
}

func (m *jlsFallbackManager) InterceptPacket(b []byte, addr net.Addr, _ quic.PacketInfo) bool {
	if addr == nil {
		return false
	}
	key := addr.String()
	m.access.RLock()
	entry := m.conns[key]
	m.access.RUnlock()
	if entry == nil {
		return false
	}
	entry.touch()
	if entry.sendLimiter.allow(len(b)) {
		_, _ = entry.upstreamConn.Write(b)
	}
	return true
}

func (m *jlsFallbackManager) pipeUpstream(entry *jlsForwardConn) {
	defer m.waitGroup.Done()
	defer m.removeConn(entry)

	buffer := buf.NewPacket()
	defer buffer.Release()

	for {
		n, err := entry.upstreamConn.Read(buffer.FreeBytes())
		if err != nil {
			return
		}
		entry.touch()
		if entry.recvLimiter.allow(n) {
			if _, wErr := m.transport.WriteTo(buffer.FreeBytes()[:n], entry.remoteAddr); wErr != nil {
				return
			}
		}
	}
}

func (m *jlsFallbackManager) removeConn(entry *jlsForwardConn) {
	entry.close()
	m.access.Lock()
	if m.conns[entry.key] == entry {
		delete(m.conns, entry.key)
	}
	m.access.Unlock()
}

func (m *jlsFallbackManager) reapLoop() {
	interval := max(min(m.idleTimeout/2, 5*time.Second), 10*time.Millisecond)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-m.done:
			return
		case <-m.ctx.Done():
			m.closeConns()
			return
		case now := <-ticker.C:
			cutoff := now.Add(-m.idleTimeout).UnixNano()
			var expired []*jlsForwardConn
			m.access.Lock()
			for key, entry := range m.conns {
				if entry.lastActive.Load() < cutoff {
					delete(m.conns, key)
					expired = append(expired, entry)
				}
			}
			m.access.Unlock()
			for _, entry := range expired {
				entry.close()
			}
		}
	}
}

func (m *jlsFallbackManager) activeCount() int {
	m.access.RLock()
	defer m.access.RUnlock()
	return len(m.conns)
}

func (m *jlsFallbackManager) closeConns() {
	m.closeOnce.Do(func() {
		close(m.done)
		m.access.Lock()
		m.closed = true
		conns := make([]*jlsForwardConn, 0, len(m.conns))
		for key, entry := range m.conns {
			delete(m.conns, key)
			conns = append(conns, entry)
		}
		m.access.Unlock()
		for _, entry := range conns {
			entry.close()
		}
	})
}

func (m *jlsFallbackManager) Close() error {
	m.closeConns()
	m.waitGroup.Wait()
	return nil
}
