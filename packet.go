package shadowquic

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-quic"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/pipe"
)

const (
	udpPacketQueueSize  = 128
	maxUniStreamPayload = 0xffff
)

var (
	_ N.NetPacketConn     = (*udpPacketConn)(nil)
	_ N.FrontHeadroom     = (*udpPacketConn)(nil)
	_ N.PacketReadWaiter  = (*udpPacketConn)(nil)
	_ N.PacketBatchWriter = (*udpPacketConn)(nil)
)

type udpPacket struct {
	data *buf.Buffer
	dst  M.Socksaddr
}

func (p udpPacket) copyTo(buffer *buf.Buffer) error {
	if p.data.Len() > buffer.FreeLen() {
		return io.ErrShortBuffer
	}
	_, err := buffer.Write(p.data.Bytes())
	return err
}

type udpPacketConn struct {
	ctx           context.Context
	cancel        context.CancelCauseFunc
	quicConn      *quic.Conn
	controlStream *quic.Stream
	controlReader io.Reader
	hub           *udpHub
	udpStream     bool
	logger        logger.Logger
	onClose       func()

	data            chan udpPacket
	readDeadline    pipe.Deadline
	readWaitOptions N.ReadWaitOptions

	writeAccess    sync.Mutex
	sendCIDs       map[M.Socksaddr]uint16
	sendUniStreams map[M.Socksaddr]*quic.SendStream

	activeWrite atomic.Pointer[quic.SendStream]
	recvCIDs    []uint16 // guarded by hub.receiveAccess

	closeOnce sync.Once
}

func newUDPPacketConn(
	ctx context.Context,
	quicConn *quic.Conn,
	controlStream *quic.Stream,
	controlReader io.Reader,
	hub *udpHub,
	udpStream bool,
	log logger.Logger,
	onClose func(),
) *udpPacketConn {
	if controlReader == nil {
		controlReader = controlStream
	}
	ctx, cancel := context.WithCancelCause(ctx)
	return &udpPacketConn{
		ctx:            ctx,
		cancel:         cancel,
		quicConn:       quicConn,
		controlStream:  controlStream,
		controlReader:  controlReader,
		hub:            hub,
		udpStream:      udpStream,
		logger:         log,
		onClose:        onClose,
		data:           make(chan udpPacket, udpPacketQueueSize),
		readDeadline:   pipe.MakeDeadline(),
		sendCIDs:       make(map[M.Socksaddr]uint16),
		sendUniStreams: make(map[M.Socksaddr]*quic.SendStream),
	}
}

func (c *udpPacketConn) FrontHeadroom() int {
	if c.udpStream {
		return 4
	}
	return 2
}

func (c *udpPacketConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	select {
	case packet := <-c.data:
		err := packet.copyTo(buffer)
		packet.data.Release()
		if err != nil {
			return M.Socksaddr{}, err
		}
		return packet.dst, nil
	case <-c.ctx.Done():
		return M.Socksaddr{}, io.ErrClosedPipe
	case <-c.readDeadline.Wait():
		return M.Socksaddr{}, os.ErrDeadlineExceeded
	}
}

func (c *udpPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case packet := <-c.data:
		n := copy(p, packet.data.Bytes())
		var addr net.Addr
		if packet.dst.IsDomain() {
			addr = packet.dst
		} else {
			addr = packet.dst.UDPAddr()
		}
		packet.data.Release()
		return n, addr, nil
	case <-c.ctx.Done():
		return 0, nil, io.ErrClosedPipe
	case <-c.readDeadline.Wait():
		return 0, nil, os.ErrDeadlineExceeded
	}
}

func (c *udpPacketConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	defer buffer.Release()
	select {
	case <-c.ctx.Done():
		return net.ErrClosed
	default:
	}
	destination = canonicalizeSocksaddr(destination)
	if !destination.IsValid() {
		return E.New("invalid destination address")
	}

	c.writeAccess.Lock()
	defer c.writeAccess.Unlock()

	select {
	case <-c.ctx.Done():
		return net.ErrClosed
	default:
	}

	cid, loaded := c.sendCIDs[destination]
	if !loaded {
		var err error
		cid, err = c.hub.allocSendID()
		if err != nil {
			return err
		}
		if err = writeUDPControlHeader(c.controlStream, destination, cid); err != nil {
			c.hub.releaseSendID(cid)
			return qtls.WrapError(err)
		}
		c.sendCIDs[destination] = cid
	}

	if !c.udpStream {
		return c.sendOverDatagramLocked(buffer, cid)
	}
	return c.sendOverUniStreamLocked(buffer, destination, cid)
}

func (c *udpPacketConn) sendOverDatagramLocked(buffer *buf.Buffer, cid uint16) error {
	var err error
	if buffer.Start() >= 2 {
		header := buffer.ExtendHeader(2)
		binary.BigEndian.PutUint16(header, cid)
		err = c.quicConn.SendDatagram(buffer.Bytes())
	} else {
		packet := buf.NewSize(2 + buffer.Len())
		binary.BigEndian.PutUint16(packet.Extend(2), cid)
		_, _ = packet.Write(buffer.Bytes())
		err = c.quicConn.SendDatagram(packet.Bytes())
		packet.Release()
	}
	if err != nil {
		if tooLarge, isTooLarge := errors.AsType[*quic.DatagramTooLargeError](err); isTooLarge {
			if c.logger != nil {
				c.logger.Warn("drop oversized UDP datagram: ", tooLarge)
			}
			return E.Cause1(N.ErrPacketTooBig, tooLarge)
		}
		return qtls.WrapError(err)
	}
	return nil
}

func (c *udpPacketConn) sendOverUniStreamLocked(buffer *buf.Buffer, destination M.Socksaddr, cid uint16) error {
	payloadLen := buffer.Len()
	if payloadLen > maxUniStreamPayload {
		return E.Extend(N.ErrPacketTooBig, "payload length ", payloadLen, " exceeds ", maxUniStreamPayload)
	}
	uniStream, loaded := c.sendUniStreams[destination]
	if !loaded {
		var err error
		uniStream, err = c.quicConn.OpenUniStream()
		if err != nil {
			return qtls.WrapError(err)
		}
		c.sendUniStreams[destination] = uniStream
	}

	// Publish before checking cancellation so Close can interrupt flow control
	// without taking writeAccess, including on the first write to a new stream.
	c.activeWrite.Store(uniStream)
	defer c.activeWrite.Store(nil)
	if c.ctx.Err() != nil {
		return net.ErrClosed
	}

	headerLen := 2
	if !loaded {
		headerLen += 2
	}
	if buffer.Start() < headerLen {
		packet := buf.NewSize(headerLen + payloadLen)
		defer packet.Release()
		packet.Resize(headerLen, 0)
		_, _ = packet.Write(buffer.Bytes())
		buffer = packet
	}
	header := buffer.ExtendHeader(headerLen)
	if !loaded {
		binary.BigEndian.PutUint16(header, cid)
		header = header[2:]
	}
	binary.BigEndian.PutUint16(header, uint16(payloadLen))
	_, err := uniStream.Write(buffer.Bytes())
	if err != nil {
		_ = uniStream.SetWriteDeadline(time.Now())
		_ = uniStream.Close()
		delete(c.sendUniStreams, destination)
		return qtls.WrapError(err)
	}
	return nil
}

func (c *udpPacketConn) WritePacketBatch(buffers []*buf.Buffer, destinations []M.Socksaddr) error {
	var tooBigErr error
	for i, buffer := range buffers {
		err := c.WritePacket(buffer, destinations[i])
		if err != nil {
			if N.IsPacketTooBig(err) {
				tooBigErr = err
				continue
			}
			buf.ReleaseMulti(buffers[i+1:])
			return err
		}
	}
	return tooBigErr
}

func (c *udpPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	err := c.WritePacket(buf.As(p), M.SocksaddrFromNet(addr))
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *udpPacketConn) enqueuePacket(data *buf.Buffer, dst M.Socksaddr) bool {
	select {
	case <-c.ctx.Done():
		data.Release()
		return false
	default:
	}
	select {
	case c.data <- udpPacket{data: data, dst: dst}:
		return true
	case <-c.ctx.Done():
		data.Release()
		return false
	default:
		data.Release()
		return true
	}
}

func (c *udpPacketConn) readControlLoop(onFirstHeader func(M.Socksaddr)) {
	for {
		dst, cid, err := readUDPControlHeader(c.controlReader)
		if err != nil {
			c.closeWithError(err)
			return
		}
		if !c.hub.registerRecvCID(cid, c, dst) {
			return
		}
		if onFirstHeader != nil {
			onFirstHeader(dst)
			onFirstHeader = nil
		}
	}
}

func (c *udpPacketConn) Close() error {
	c.closeWithError(os.ErrClosed)
	return nil
}

func (c *udpPacketConn) closeWithError(err error) {
	c.closeOnce.Do(func() {
		c.cancel(err)

		c.controlStream.CancelRead(0)
		_ = c.controlStream.SetWriteDeadline(time.Now())
		_ = c.controlStream.Close()

		if stream := c.activeWrite.Load(); stream != nil {
			_ = stream.SetWriteDeadline(time.Now())
		}
		c.writeAccess.Lock()
		sendIDs := make([]uint16, 0, len(c.sendCIDs))
		for _, cid := range c.sendCIDs {
			sendIDs = append(sendIDs, cid)
		}
		clear(c.sendCIDs)
		uniStreams := make([]*quic.SendStream, 0, len(c.sendUniStreams))
		for _, s := range c.sendUniStreams {
			uniStreams = append(uniStreams, s)
		}
		clear(c.sendUniStreams)
		c.writeAccess.Unlock()

		for _, s := range uniStreams {
			_ = s.SetWriteDeadline(time.Now())
			_ = s.Close()
		}
		c.hub.releaseSendIDs(sendIDs)

		c.hub.unregisterRecvCIDs(c)

		for {
			select {
			case packet := <-c.data:
				packet.data.Release()
			default:
				if c.onClose != nil {
					c.onClose()
				}
				return
			}
		}
	})
}

func (c *udpPacketConn) LocalAddr() net.Addr {
	return c.quicConn.LocalAddr()
}

func (c *udpPacketConn) SetDeadline(t time.Time) error {
	c.readDeadline.Set(t)
	return nil
}

func (c *udpPacketConn) SetReadDeadline(t time.Time) error {
	c.readDeadline.Set(t)
	return nil
}

func (c *udpPacketConn) SetWriteDeadline(t time.Time) error {
	return os.ErrInvalid
}
