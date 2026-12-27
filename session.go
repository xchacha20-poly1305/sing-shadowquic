package shadowquic

import (
	std_bufio "bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-quic"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/canceler"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const (
	maxPreludePacketsPerCID = 16
	maxPendingPreludeCIDs   = 256
	preludeTTL              = 10 * time.Second
	defaultSunnyAuthTimeout = 3200 * time.Millisecond
)

type recvBinding struct {
	packetConn *udpPacketConn
	dst        M.Socksaddr
}

type preludeEntry struct {
	packets   []*buf.Buffer
	notify    chan struct{}
	createdAt time.Time
}

type udpHub struct {
	sendAccess      sync.Mutex
	nextSendID      uint16
	occupiedSendIDs map[uint16]struct{}

	receiveAccess   sync.Mutex
	receiveBindings map[uint16]*recvBinding
	preludes        map[uint16]*preludeEntry
	closed          bool
}

func newUDPHub() *udpHub {
	return &udpHub{
		nextSendID:      1,
		occupiedSendIDs: make(map[uint16]struct{}),
		receiveBindings: make(map[uint16]*recvBinding),
		preludes:        make(map[uint16]*preludeEntry),
	}
}

func (h *udpHub) allocSendID() (uint16, error) {
	h.sendAccess.Lock()
	defer h.sendAccess.Unlock()
	if len(h.occupiedSendIDs) >= 65536 {
		return 0, E.New("no available UDP context ID")
	}
	for range 65536 {
		id := h.nextSendID
		h.nextSendID++
		if _, loaded := h.occupiedSendIDs[id]; !loaded {
			h.occupiedSendIDs[id] = struct{}{}
			return id, nil
		}
	}
	return 0, E.New("no available UDP context ID")
}

func (h *udpHub) releaseSendID(id uint16) {
	h.sendAccess.Lock()
	delete(h.occupiedSendIDs, id)
	h.sendAccess.Unlock()
}

func (h *udpHub) releaseSendIDs(ids []uint16) {
	if len(ids) == 0 {
		return
	}
	h.sendAccess.Lock()
	for _, id := range ids {
		delete(h.occupiedSendIDs, id)
	}
	h.sendAccess.Unlock()
}

func (h *udpHub) registerRecvCID(cid uint16, assoc *udpPacketConn, dst M.Socksaddr) bool {
	h.receiveAccess.Lock()
	if h.closed || assoc.ctx.Err() != nil {
		h.receiveAccess.Unlock()
		return false
	}
	assoc.recvCIDs = append(assoc.recvCIDs, cid)
	h.receiveBindings[cid] = &recvBinding{packetConn: assoc, dst: dst}
	var pending []*buf.Buffer
	if entry, ok := h.preludes[cid]; ok {
		delete(h.preludes, cid)
		pending = entry.packets
		entry.packets = nil
		close(entry.notify)
	}
	h.receiveAccess.Unlock()

	for _, buffer := range pending {
		assoc.enqueuePacket(buffer, dst)
	}
	return true
}

func (h *udpHub) unregisterRecvCIDs(packetConn *udpPacketConn) {
	h.receiveAccess.Lock()
	cids := packetConn.recvCIDs
	packetConn.recvCIDs = nil
	for _, cid := range cids {
		if binding := h.receiveBindings[cid]; binding != nil && binding.packetConn == packetConn {
			delete(h.receiveBindings, cid)
		}
	}
	h.receiveAccess.Unlock()
}

func (h *udpHub) evictExpiredPreludesLocked(now time.Time) {
	for cid, entry := range h.preludes {
		if now.Sub(entry.createdAt) > preludeTTL {
			buf.ReleaseMulti(entry.packets)
			entry.packets = nil
			close(entry.notify)
			delete(h.preludes, cid)
		}
	}
}

func (h *udpHub) deliverDatagram(cid uint16, payload []byte) {
	data := buf.NewSize(len(payload))
	if len(payload) > 0 {
		_, _ = data.Write(payload)
	}

	h.receiveAccess.Lock()
	if h.closed {
		h.receiveAccess.Unlock()
		data.Release()
		return
	}
	if binding, loaded := h.receiveBindings[cid]; loaded {
		h.receiveAccess.Unlock()
		binding.packetConn.enqueuePacket(data, binding.dst)
		return
	}
	now := time.Now()
	h.evictExpiredPreludesLocked(now)
	if entry, loaded := h.preludes[cid]; loaded {
		if len(entry.packets) < maxPreludePacketsPerCID {
			entry.packets = append(entry.packets, data)
			h.receiveAccess.Unlock()
			return
		}
		h.receiveAccess.Unlock()
		data.Release()
		return
	}
	if len(h.preludes) < maxPendingPreludeCIDs {
		h.preludes[cid] = &preludeEntry{
			packets:   []*buf.Buffer{data},
			notify:    make(chan struct{}),
			createdAt: now,
		}
		h.receiveAccess.Unlock()
		return
	}
	h.receiveAccess.Unlock()
	data.Release()
}

func (h *udpHub) waitRecvBinding(ctx context.Context, cid uint16) (*recvBinding, bool) {
	h.receiveAccess.Lock()
	if h.closed {
		h.receiveAccess.Unlock()
		return nil, false
	}
	if binding, loaded := h.receiveBindings[cid]; loaded {
		h.receiveAccess.Unlock()
		return binding, true
	}
	now := time.Now()
	h.evictExpiredPreludesLocked(now)
	entry, loaded := h.preludes[cid]
	if !loaded {
		if len(h.preludes) >= maxPendingPreludeCIDs {
			h.receiveAccess.Unlock()
			return nil, false
		}
		entry = &preludeEntry{
			notify:    make(chan struct{}),
			createdAt: now,
		}
		h.preludes[cid] = entry
	}
	notify := entry.notify
	h.receiveAccess.Unlock()

	timer := time.NewTimer(preludeTTL)
	defer timer.Stop()
	select {
	case <-notify:
		h.receiveAccess.Lock()
		binding := h.receiveBindings[cid]
		h.receiveAccess.Unlock()
		return binding, binding != nil
	case <-ctx.Done():
		return nil, false
	case <-timer.C:
		return nil, false
	}
}

func (h *udpHub) close() {
	h.receiveAccess.Lock()
	if h.closed {
		h.receiveAccess.Unlock()
		return
	}
	h.closed = true
	for cid, entry := range h.preludes {
		buf.ReleaseMulti(entry.packets)
		entry.packets = nil
		close(entry.notify)
		delete(h.preludes, cid)
	}
	clear(h.receiveBindings)
	h.receiveAccess.Unlock()
}

func runDatagramLoop(ctx context.Context, quicConn *quic.Conn, hub *udpHub) {
	for {
		raw, err := quicConn.ReceiveDatagram(ctx)
		if err != nil {
			return
		}
		if len(raw) < 2 {
			continue
		}
		cid := binary.BigEndian.Uint16(raw[:2])
		hub.deliverDatagram(cid, raw[2:])
	}
}

func runUniStreamLoop(ctx context.Context, quicConn *quic.Conn, hub *udpHub) {
	for {
		stream, err := quicConn.AcceptUniStream(ctx)
		if err != nil {
			return
		}
		go handleIncomingUniStream(ctx, stream, hub)
	}
}

func handleIncomingUniStream(ctx context.Context, stream *quic.ReceiveStream, hub *udpHub) {
	defer stream.CancelRead(0)
	var cidBuf [2]byte
	if _, err := io.ReadFull(stream, cidBuf[:]); err != nil {
		return
	}
	cid := binary.BigEndian.Uint16(cidBuf[:])
	binding, loaded := hub.waitRecvBinding(ctx, cid)
	if !loaded {
		return
	}
	var lenBuf [2]byte
	for {
		if _, err := io.ReadFull(stream, lenBuf[:]); err != nil {
			return
		}
		payloadLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		data := buf.NewSize(payloadLen)
		if payloadLen > 0 {
			if _, err := io.ReadFull(stream, data.Extend(payloadLen)); err != nil {
				data.Release()
				return
			}
		}
		if !binding.packetConn.enqueuePacket(data, binding.dst) {
			return
		}
	}
}

type clientSession struct {
	ctx       context.Context
	cancel    context.CancelCauseFunc
	quicConn  *quic.Conn
	rawConn   io.Closer
	udpStream bool
	closeIdle *atomic.Bool
	logger    logger.Logger
	hub       *udpHub

	access   sync.Mutex
	closed   bool
	connErr  error
	streams  int
	udpConns map[*udpPacketConn]struct{}
}

func newClientSession(
	ctx context.Context,
	quicConn *quic.Conn,
	rawConn io.Closer,
	udpStream bool,
	closeIdle *atomic.Bool,
	log logger.Logger,
) *clientSession {
	ctx, cancel := context.WithCancelCause(ctx)
	s := &clientSession{
		ctx:       ctx,
		cancel:    cancel,
		quicConn:  quicConn,
		rawConn:   rawConn,
		udpStream: udpStream,
		closeIdle: closeIdle,
		logger:    log,
		hub:       newUDPHub(),
		udpConns:  make(map[*udpPacketConn]struct{}),
	}
	context.AfterFunc(ctx, func() {
		s.closeWithError(context.Cause(ctx))
	})
	context.AfterFunc(quicConn.Context(), func() {
		s.closeWithError(context.Cause(quicConn.Context()))
	})
	go runDatagramLoop(s.ctx, s.quicConn, s.hub)
	go runUniStreamLoop(s.ctx, s.quicConn, s.hub)
	return s
}

func (s *clientSession) active() bool {
	select {
	case <-s.quicConn.Context().Done():
		return false
	default:
	}
	select {
	case <-s.ctx.Done():
		return false
	default:
	}
	return true
}

func (s *clientSession) acquireStream() bool {
	s.access.Lock()
	defer s.access.Unlock()
	if s.closed {
		return false
	}
	s.streams++
	return true
}

func (s *clientSession) releaseStream(keepSession bool) {
	s.access.Lock()
	s.streams--
	s.access.Unlock()
	if !keepSession && s.closeIdle != nil && s.closeIdle.Load() {
		s.closeIfIdle()
	}
}

func (s *clientSession) dialTCP(ctx context.Context, destination M.Socksaddr, keepSession bool) (net.Conn, error) {
	if !s.acquireStream() {
		return nil, E.Errors(s.connErr, os.ErrClosed)
	}
	return s.openTCP(ctx, destination, keepSession)
}

func (s *clientSession) openTCP(ctx context.Context, destination M.Socksaddr, keepSession bool) (net.Conn, error) {
	stream, err := s.quicConn.OpenStreamSync(ctx)
	if err != nil {
		s.releaseStream(false)
		return nil, qtls.WrapError(err)
	}
	return newClientStreamConn(stream, s.quicConn, destination, func() {
		s.releaseStream(keepSession)
	}), nil
}

func (s *clientSession) listenPacket(ctx context.Context, bindAddr M.Socksaddr) (N.NetPacketConn, error) {
	// Reserve the session until the association is visible to idle cleanup.
	if !s.acquireStream() {
		return nil, E.Errors(s.connErr, os.ErrClosed)
	}
	return s.openPacket(ctx, bindAddr)
}

func (s *clientSession) openPacket(ctx context.Context, bindAddr M.Socksaddr) (N.NetPacketConn, error) {
	defer s.releaseStream(false)
	stream, err := s.quicConn.OpenStreamSync(ctx)
	if err != nil {
		return nil, qtls.WrapError(err)
	}
	cmd := CmdAssociateOverDatagram
	if s.udpStream {
		cmd = CmdAssociateOverStream
	}
	if err = writeCommandHeader(stream, cmd, normalizeBindAddr(bindAddr)); err != nil {
		stream.CancelRead(0)
		_ = stream.Close()
		return nil, qtls.WrapError(err)
	}

	var assoc *udpPacketConn
	assoc = newUDPPacketConn(
		s.ctx,
		s.quicConn,
		stream,
		stream,
		s.hub,
		s.udpStream,
		s.logger,
		func() {
			s.releaseUDPConn(assoc)
		},
	)

	s.access.Lock()
	if s.closed {
		err = E.Errors(s.connErr, os.ErrClosed)
		s.access.Unlock()
		_ = assoc.Close()
		return nil, err
	}
	s.udpConns[assoc] = struct{}{}
	s.access.Unlock()

	go assoc.readControlLoop(nil)
	return assoc, nil
}

func (s *clientSession) releaseUDPConn(assoc *udpPacketConn) {
	s.access.Lock()
	delete(s.udpConns, assoc)
	s.access.Unlock()
	if s.closeIdle != nil && s.closeIdle.Load() {
		s.closeIfIdle()
	}
}

func (s *clientSession) closeIfIdle() {
	s.closeSession(os.ErrClosed, true)
}

func (s *clientSession) closeWithError(err error) {
	s.closeSession(err, false)
}

func (s *clientSession) closeSession(err error, idleOnly bool) {
	s.access.Lock()
	if s.closed || (idleOnly && (s.streams != 0 || len(s.udpConns) != 0)) {
		s.access.Unlock()
		return
	}
	// Association close callbacks can synchronously request idle cleanup.
	s.closed = true
	s.connErr = err
	conns := s.udpConns
	s.udpConns = nil
	s.access.Unlock()

	s.cancel(err)
	s.hub.close()
	for assoc := range conns {
		assoc.closeWithError(err)
	}
	_ = s.quicConn.CloseWithError(0, "")
	if s.rawConn != nil {
		_ = s.rawConn.Close()
	}
}

type serverSessionOptions struct {
	fec              *fecSettings
	ctx              context.Context
	quicConn         *quic.Conn
	handler          ServiceHandler
	logger           logger.Logger
	udpTimeout       time.Duration
	authTimeout      time.Duration
	requireSunnyAuth bool
	lookupSunnyUser  func([64]byte) (context.Context, bool)
	authedCtx        context.Context
}

type serverSession struct {
	fec              *fecSettings
	fecClaimed       atomic.Bool
	ctx              context.Context
	cancel           context.CancelCauseFunc
	quicConn         *quic.Conn
	handler          ServiceHandler
	logger           logger.Logger
	udpTimeout       time.Duration
	authTimeout      time.Duration
	requireSunnyAuth bool
	lookupSunnyUser  func([64]byte) (context.Context, bool)
	hub              *udpHub

	authAccess  sync.Mutex
	authedCtx   context.Context
	authDone    chan struct{}
	authClaimed atomic.Bool
	authTimer   *time.Timer

	access   sync.Mutex
	udpConns map[*udpPacketConn]struct{}

	closeOnce sync.Once
}

func newServerSession(options serverSessionOptions) *serverSession {
	ctx, cancel := context.WithCancelCause(options.ctx)
	authTimeout := options.authTimeout
	if options.requireSunnyAuth && authTimeout <= 0 {
		authTimeout = defaultSunnyAuthTimeout
	}
	authedCtx := options.authedCtx
	if authedCtx == nil {
		authedCtx = ctx
	}
	s := &serverSession{
		fec:              options.fec,
		ctx:              ctx,
		cancel:           cancel,
		quicConn:         options.quicConn,
		handler:          options.handler,
		logger:           options.logger,
		udpTimeout:       options.udpTimeout,
		authTimeout:      authTimeout,
		requireSunnyAuth: options.requireSunnyAuth,
		lookupSunnyUser:  options.lookupSunnyUser,
		hub:              newUDPHub(),
		authedCtx:        authedCtx,
		udpConns:         make(map[*udpPacketConn]struct{}),
	}
	if options.requireSunnyAuth {
		s.authDone = make(chan struct{})
	}
	return s
}

func (s *serverSession) run() {
	defer s.closeWithError(os.ErrClosed)

	if s.requireSunnyAuth {
		s.authTimer = time.AfterFunc(s.authTimeout, func() {
			if s.authClaimed.CompareAndSwap(false, true) {
				_ = s.quicConn.CloseWithError(quic.ApplicationErrorCode(SunnyAuthErrorCode), "authentication timeout")
				s.closeWithError(ErrAuthTimeout)
			}
		})
	}

	go func() {
		if !s.waitAuth() {
			return
		}
		runDatagramLoop(s.ctx, s.quicConn, s.hub)
	}()
	go func() {
		if !s.waitAuth() {
			return
		}
		runUniStreamLoop(s.ctx, s.quicConn, s.hub)
	}()

	for {
		stream, err := s.quicConn.AcceptStream(s.ctx)
		if err != nil {
			return
		}
		go s.handleStream(stream)
	}
}

func (s *serverSession) waitAuth() bool {
	if !s.requireSunnyAuth {
		return true
	}
	select {
	case <-s.authDone:
		return true
	case <-s.ctx.Done():
		return false
	}
}

func (s *serverSession) userContext() context.Context {
	s.authAccess.Lock()
	ctx := s.authedCtx
	s.authAccess.Unlock()
	return ctx
}

func (s *serverSession) handleStream(stream *quic.Stream) {
	reader := std_bufio.NewReaderSize(stream, 512)
	cmd, err := reader.ReadByte()
	if err != nil {
		stream.CancelRead(0)
		_ = stream.Close()
		return
	}

	if cmd == CmdAuthenticate {
		s.handleSunnyAuthStream(stream, reader)
		return
	}

	if !s.waitAuth() {
		stream.CancelRead(0)
		_ = stream.Close()
		return
	}

	switch cmd {
	case CmdExtension:
		s.handleExtension(stream, reader)
	case CmdConnect:
		s.handleTCPStream(stream, reader)
	case CmdAssociateOverDatagram:
		s.handleUDPStream(stream, reader, false)
	case CmdAssociateOverStream:
		s.handleUDPStream(stream, reader, true)
	default:
		stream.CancelRead(0)
		_ = stream.Close()
	}
}

func (s *serverSession) handleSunnyAuthStream(stream *quic.Stream, br *std_bufio.Reader) {
	defer func() {
		stream.CancelRead(0)
		_ = stream.Close()
	}()
	if !s.requireSunnyAuth {
		return
	}
	var hash [sunnyAuthHashLen]byte
	if _, err := io.ReadFull(br, hash[:]); err != nil {
		_ = s.quicConn.CloseWithError(quic.ApplicationErrorCode(SunnyAuthErrorCode), "invalid auth payload")
		s.closeWithError(ErrAuthFailed)
		return
	}
	if !s.authClaimed.CompareAndSwap(false, true) {
		_ = s.quicConn.CloseWithError(quic.ApplicationErrorCode(SunnyAuthErrorCode), "duplicate authentication")
		s.closeWithError(ErrAuthFailed)
		return
	}
	if s.authTimer != nil {
		s.authTimer.Stop()
	}
	var (
		userCtx context.Context
		loaded  bool
	)
	if s.lookupSunnyUser != nil {
		userCtx, loaded = s.lookupSunnyUser(hash)
	}
	if !loaded {
		_ = s.quicConn.CloseWithError(quic.ApplicationErrorCode(SunnyAuthErrorCode), "authentication failed")
		s.closeWithError(ErrAuthFailed)
		return
	}
	if userCtx == nil {
		userCtx = s.ctx
	}
	s.authAccess.Lock()
	s.authedCtx = userCtx
	s.authAccess.Unlock()
	close(s.authDone)
}

func (s *serverSession) handleTCPStream(stream *quic.Stream, br *std_bufio.Reader) {
	destination, err := AddressSerializer.ReadAddrPort(br)
	if err != nil {
		stream.CancelRead(0)
		_ = stream.Close()
		return
	}
	destination = canonicalizeSocksaddr(destination)
	if !destination.IsValid() {
		stream.CancelRead(0)
		_ = stream.Close()
		return
	}
	source := M.SocksaddrFromNet(s.quicConn.RemoteAddr())
	var conn net.Conn = newStreamConn(stream, s.quicConn, s.quicConn.LocalAddr(), s.quicConn.RemoteAddr(), nil)
	if buffered := br.Buffered(); buffered > 0 {
		cached := buf.NewSize(buffered)
		if _, err = io.ReadFull(br, cached.Extend(buffered)); err != nil {
			cached.Release()
			_ = conn.Close()
			return
		}
		conn = bufio.NewCachedConn(conn, cached)
	}
	s.handler.NewConnectionEx(s.userContext(), conn, source, destination, nil)
}

func (s *serverSession) handleUDPStream(stream *quic.Stream, br *std_bufio.Reader, udpStream bool) {
	if _, err := AddressSerializer.ReadAddrPort(br); err != nil {
		stream.CancelRead(0)
		_ = stream.Close()
		return
	}

	var assoc *udpPacketConn
	assoc = newUDPPacketConn(
		s.ctx,
		s.quicConn,
		stream,
		br,
		s.hub,
		udpStream,
		s.logger,
		func() {
			s.access.Lock()
			delete(s.udpConns, assoc)
			s.access.Unlock()
		},
	)

	s.access.Lock()
	if s.ctx.Err() != nil {
		s.access.Unlock()
		_ = assoc.Close()
		return
	}
	s.udpConns[assoc] = struct{}{}
	s.access.Unlock()

	firstDstCh := make(chan M.Socksaddr, 1)
	go assoc.readControlLoop(func(dst M.Socksaddr) {
		firstDstCh <- dst
	})

	select {
	case firstDst := <-firstDstCh:
		source := M.SocksaddrFromNet(s.quicConn.RemoteAddr())
		connCtx := s.userContext()
		var packetConn N.PacketConn = assoc
		if s.udpTimeout > 0 {
			connCtx, packetConn = canceler.NewPacketConn(connCtx, assoc, s.udpTimeout)
		}
		s.handler.NewPacketConnectionEx(connCtx, packetConn, source, firstDst, nil)
	case <-assoc.ctx.Done():
		_ = assoc.Close()
	case <-s.ctx.Done():
		_ = assoc.Close()
	}
}

func (s *serverSession) closeWithError(err error) {
	s.closeOnce.Do(func() {
		if s.authTimer != nil {
			s.authTimer.Stop()
		}
		s.cancel(err)
		s.hub.close()

		s.access.Lock()
		conns := make([]*udpPacketConn, 0, len(s.udpConns))
		for assoc := range s.udpConns {
			conns = append(conns, assoc)
		}
		clear(s.udpConns)
		s.access.Unlock()

		for _, assoc := range conns {
			assoc.closeWithError(err)
		}
		_ = s.quicConn.CloseWithError(0, "")
	})
}
