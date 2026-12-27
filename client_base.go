package shadowquic

import (
	"context"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing-quic"
	M "github.com/sagernet/sing/common/metadata"
)

type clientOffer struct {
	done    chan struct{}
	cancel  func(error)
	session *clientSession
	err     error
	cause   error
}

type clientBase struct {
	ctx        context.Context
	offerNewFn func(ctx context.Context) (*clientSession, error)

	connAccess sync.Mutex
	session    *clientSession
	closeIdle  atomic.Bool
	pending    *clientOffer
}

func (c *clientBase) offer(ctx context.Context) (*clientSession, error) {
	if c.ctx != nil && c.ctx.Err() != nil {
		return nil, context.Cause(c.ctx)
	}
	c.connAccess.Lock()
	session := c.session
	if session != nil && session.active() {
		c.connAccess.Unlock()
		return session, nil
	}
	pending := c.pending
	if pending != nil {
		c.connAccess.Unlock()
		select {
		case <-pending.done:
			return pending.session, pending.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	// A pending offer is shared by concurrent callers. Do not derive offerCtx
	// from the foreground request ctx: a timed-out request must stop waiting for
	// the shared result, but it must not tear down the background QUIC dial that
	// may still be reused by later requests. The connection attempt is owned by
	// the client lifetime context instead.
	offerCtx := c.ctx
	if offerCtx == nil {
		offerCtx = context.Background()
	}
	offerCtx, cancel := context.WithCancelCause(offerCtx)
	pending = &clientOffer{
		done:   make(chan struct{}),
		cancel: cancel,
	}
	c.pending = pending
	c.connAccess.Unlock()

	go c.completeOffer(pending, offerCtx)

	select {
	case <-pending.done:
		return pending.session, pending.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (c *clientBase) offerWithStream(ctx context.Context) (*clientSession, error) {
	for {
		session, err := c.offer(ctx)
		if err != nil {
			return nil, err
		}
		if session.acquireStream() {
			return session, nil
		}
	}
}

func (c *clientBase) completeOffer(pending *clientOffer, offerCtx context.Context) {
	session, err := c.offerNewFn(offerCtx)

	c.connAccess.Lock()
	discardErr := pending.cause
	if discardErr == nil {
		discardErr = context.Cause(offerCtx)
	}
	if discardErr != nil {
		pending.err = discardErr
	} else {
		pending.session = session
		pending.err = err
		if err == nil {
			c.session = session
		}
	}
	if c.pending == pending {
		c.pending = nil
	}
	close(pending.done)
	c.connAccess.Unlock()

	pending.cancel(nil)
	if discardErr != nil && session != nil {
		session.closeWithError(discardErr)
	}
}

func (c *clientBase) DialConn(ctx context.Context, destination M.Socksaddr) (net.Conn, error) {
	session, err := c.offerWithStream(ctx)
	if err != nil {
		return nil, err
	}
	return session.openTCP(ctx, destination, qtls.KeepSessionFromContext(ctx))
}

func (c *clientBase) ListenPacket(ctx context.Context) (net.PacketConn, error) {
	session, err := c.offerWithStream(ctx)
	if err != nil {
		return nil, err
	}
	return session.openPacket(ctx, M.SocksaddrFrom(netip.IPv4Unspecified(), 0))
}

func (c *clientBase) CloseWithError(err error) error {
	if err == nil {
		err = os.ErrClosed
	}
	c.connAccess.Lock()
	session := c.session
	c.session = nil
	pending := c.pending
	if pending != nil {
		pending.cause = err
	}
	c.connAccess.Unlock()

	if pending != nil {
		pending.cancel(err)
	}
	if session != nil {
		session.closeWithError(err)
	}
	return nil
}

func (c *clientBase) SetKeepIdleConnections(keep bool) {
	c.closeIdle.Store(!keep)
	if !keep {
		c.CloseIdleConnections()
	}
}

func (c *clientBase) CloseIdleConnections() {
	c.connAccess.Lock()
	session := c.session
	c.connAccess.Unlock()
	if session != nil {
		session.closeIfIdle()
	}
}
