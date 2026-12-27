package shadowquic

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-quic"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

var (
	_ net.Conn        = (*streamConn)(nil)
	_ N.ExtendedConn  = (*streamConn)(nil)
	_ N.WriteCloser   = (*streamConn)(nil)
	_ N.CloseNotifier = (*streamConn)(nil)
)

var (
	_ net.Conn        = (*clientStreamConn)(nil)
	_ N.ExtendedConn  = (*clientStreamConn)(nil)
	_ N.WriteCloser   = (*clientStreamConn)(nil)
	_ N.CloseNotifier = (*clientStreamConn)(nil)
	_ N.EarlyWriter   = (*clientStreamConn)(nil)
	_ N.FrontHeadroom = (*clientStreamConn)(nil)
)

type streamConn struct {
	stream     *quic.Stream
	quicConn   *quic.Conn
	localAddr  net.Addr
	remoteAddr net.Addr
	onClose    func()

	access          sync.Mutex
	readDone        bool
	writeDone       bool
	closed          bool
	callbacks       []func()
	watchersStarted bool
	stopConnWatch   func() bool
	stopStreamWatch func() bool
	onCloseCalled   bool
}

func newStreamConn(stream *quic.Stream, quicConn *quic.Conn, localAddr, remoteAddr net.Addr, onClose func()) *streamConn {
	if localAddr == nil {
		localAddr = M.Socksaddr{}
	}
	if remoteAddr == nil {
		remoteAddr = M.Socksaddr{}
	}
	return &streamConn{
		stream:     stream,
		quicConn:   quicConn,
		localAddr:  localAddr,
		remoteAddr: remoteAddr,
		onClose:    onClose,
	}
}

func (c *streamConn) Read(p []byte) (int, error) {
	n, err := c.stream.Read(p)
	if err != nil {
		if errors.Is(err, io.EOF) {
			c.markReadDone()
			return n, io.EOF
		}
		if !E.IsTimeout(err) {
			c.markTerminal()
		}
		return n, qtls.WrapError(err)
	}
	return n, nil
}

func (c *streamConn) ReadBuffer(buffer *buf.Buffer) error {
	_, err := buffer.ReadOnceFrom(c)
	return err
}

func (c *streamConn) Write(p []byte) (int, error) {
	n, err := c.stream.Write(p)
	if err != nil {
		if !E.IsTimeout(err) {
			if c.quicConn != nil && c.quicConn.Context().Err() != nil {
				c.markTerminal()
			} else {
				c.markWriteDone()
			}
		}
		return n, qtls.WrapError(err)
	}
	return n, nil
}

func (c *streamConn) WriteBuffer(buffer *buf.Buffer) error {
	defer buffer.Release()
	_, err := c.Write(buffer.Bytes())
	return err
}

func (c *streamConn) CloseWrite() error {
	err := c.stream.Close()
	c.markWriteDone()
	return qtls.WrapError(err)
}

func (c *streamConn) Close() error {
	c.access.Lock()
	callbacks, stopConn, stopStream := c.detachTerminalLocked()
	callOnClose := !c.onCloseCalled && c.onClose != nil
	if callOnClose {
		c.onCloseCalled = true
	}
	c.access.Unlock()

	c.finishTerminal(callbacks, stopConn, stopStream)

	c.stream.CancelRead(0)
	_ = c.stream.SetWriteDeadline(time.Now())
	err := c.stream.Close()
	if callOnClose {
		c.onClose()
	}
	return qtls.WrapError(err)
}

func (c *streamConn) NotifyClose(callback func()) {
	if callback == nil {
		return
	}
	c.access.Lock()
	if c.closed {
		c.access.Unlock()
		callback()
		return
	}
	if c.quicConn != nil && c.quicConn.Context().Err() != nil {
		callbacks, stopConn, stopStream := c.detachTerminalLocked()
		c.access.Unlock()
		c.finishTerminal(callbacks, stopConn, stopStream)
		callback()
		return
	}
	if c.readDone && (c.writeDone || c.stream.Context().Err() != nil) {
		callbacks, stopConn, stopStream := c.detachTerminalLocked()
		c.access.Unlock()
		c.finishTerminal(callbacks, stopConn, stopStream)
		callback()
		return
	}
	c.callbacks = append(c.callbacks, callback)
	c.ensureWatchersLocked()
	c.access.Unlock()
}

func (c *streamConn) ensureWatchersLocked() {
	if c.closed || c.watchersStarted {
		return
	}
	c.watchersStarted = true
	if c.quicConn != nil {
		c.stopConnWatch = context.AfterFunc(c.quicConn.Context(), func() {
			c.markTerminal()
		})
	}
	// stream.Context() is canceled on local CloseWrite, CancelWrite, remote STOP_SENDING,
	// or parent connection closure. Transitioning only when readDone is true keeps local
	// CloseWrite from prematurely terminating reverse reads while still firing immediately
	// on remote STOP_SENDING after EOF.
	c.stopStreamWatch = context.AfterFunc(c.stream.Context(), func() {
		c.markWriteDone()
	})
}

func (c *streamConn) markReadDone() {
	c.access.Lock()
	if c.closed {
		c.access.Unlock()
		return
	}
	c.readDone = true
	if !c.writeDone && c.stream.Context().Err() == nil {
		c.access.Unlock()
		return
	}
	callbacks, stopConn, stopStream := c.detachTerminalLocked()
	c.access.Unlock()
	c.finishTerminal(callbacks, stopConn, stopStream)
}

func (c *streamConn) markWriteDone() {
	c.access.Lock()
	if c.closed {
		c.access.Unlock()
		return
	}
	c.writeDone = true
	if !c.readDone {
		c.access.Unlock()
		return
	}
	callbacks, stopConn, stopStream := c.detachTerminalLocked()
	c.access.Unlock()
	c.finishTerminal(callbacks, stopConn, stopStream)
}

func (c *streamConn) markTerminal() {
	c.access.Lock()
	callbacks, stopConn, stopStream := c.detachTerminalLocked()
	c.access.Unlock()
	c.finishTerminal(callbacks, stopConn, stopStream)
}

func (c *streamConn) detachTerminalLocked() (callbacks []func(), stopConn, stopStream func() bool) {
	if c.closed {
		return nil, nil, nil
	}
	c.closed = true
	c.readDone = true
	c.writeDone = true
	callbacks = c.callbacks
	c.callbacks = nil
	stopConn = c.stopConnWatch
	c.stopConnWatch = nil
	stopStream = c.stopStreamWatch
	c.stopStreamWatch = nil
	return callbacks, stopConn, stopStream
}

func (c *streamConn) finishTerminal(callbacks []func(), stopConn, stopStream func() bool) {
	if stopConn != nil {
		stopConn()
	}
	if stopStream != nil {
		stopStream()
	}
	for _, cb := range callbacks {
		cb()
	}
}

func (c *streamConn) LocalAddr() net.Addr {
	return c.localAddr
}

func (c *streamConn) RemoteAddr() net.Addr {
	return c.remoteAddr
}

func (c *streamConn) SetDeadline(t time.Time) error {
	return c.stream.SetDeadline(t)
}

func (c *streamConn) SetReadDeadline(t time.Time) error {
	return c.stream.SetReadDeadline(t)
}

func (c *streamConn) SetWriteDeadline(t time.Time) error {
	return c.stream.SetWriteDeadline(t)
}

type clientStreamConn struct {
	*streamConn
	destination    M.Socksaddr
	requestWritten atomic.Bool
	headerSent     int // guarded by writeAccess
	writeAccess    sync.Mutex
}

func newClientStreamConn(stream *quic.Stream, quicConn *quic.Conn, destination M.Socksaddr, onClose func()) *clientStreamConn {
	destination = canonicalizeSocksaddr(destination)
	return &clientStreamConn{
		streamConn:  newStreamConn(stream, quicConn, M.Socksaddr{}, destination, onClose),
		destination: destination,
	}
}

func (c *clientStreamConn) NeedHandshakeForWrite() bool {
	return !c.requestWritten.Load()
}

func (c *clientStreamConn) FrontHeadroom() int {
	if c.requestWritten.Load() {
		return 0
	}
	return 1 + AddressSerializer.AddrPortLen(c.destination)
}

func (c *clientStreamConn) Write(p []byte) (int, error) {
	if c.requestWritten.Load() {
		return c.streamConn.Write(p)
	}
	c.writeAccess.Lock()
	defer c.writeAccess.Unlock()
	if c.requestWritten.Load() {
		return c.streamConn.Write(p)
	}
	return c.writeRequestLocked(p, nil)
}

func (c *clientStreamConn) WriteBuffer(buffer *buf.Buffer) error {
	defer buffer.Release()
	if !c.requestWritten.Load() {
		c.writeAccess.Lock()
		defer c.writeAccess.Unlock()
		if !c.requestWritten.Load() {
			_, err := c.writeRequestLocked(buffer.Bytes(), buffer)
			return err
		}
	}
	_, err := c.streamConn.Write(buffer.Bytes())
	return err
}

// The first write can time out anywhere in the header or payload. Remember
// header progress across retries and report only payload bytes to the caller.
func (c *clientStreamConn) writeRequestLocked(payload []byte, buffer *buf.Buffer) (int, error) {
	headerLen := 1 + AddressSerializer.AddrPortLen(c.destination)
	if buffer == nil || buffer.Start() < headerLen {
		buffer = buf.NewSize(headerLen + len(payload))
		defer buffer.Release()
		buffer.Resize(headerLen, 0)
		_, _ = buffer.Write(payload)
	}
	if err := encodeConnectHeader(buf.With(buffer.ExtendHeader(headerLen)), c.destination); err != nil {
		return 0, err
	}
	n, err := c.streamConn.Write(buffer.Bytes()[c.headerSent:])
	headerBytes := min(n, headerLen-c.headerSent)
	c.headerSent += headerBytes
	if c.headerSent == headerLen {
		c.requestWritten.Store(true)
	}
	return n - headerBytes, err
}

func (c *clientStreamConn) CloseWrite() error {
	c.writeAccess.Lock()
	if !c.requestWritten.Load() {
		if _, err := c.writeRequestLocked(nil, nil); err != nil {
			c.writeAccess.Unlock()
			return err
		}
	}
	c.writeAccess.Unlock()
	return c.streamConn.CloseWrite()
}
