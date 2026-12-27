package shadowquic

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

func TestUDPDatagramAndUniStreamScalarAndBatch(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name      string
		udpStream bool
	}{
		{name: "datagram", udpStream: false},
		{name: "unistream", udpStream: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Server echoes every UDP packet back with the exact same M.Socksaddr (including domain!).
			handler := &testServiceHandler{
				onUDP: func(_ context.Context, conn N.PacketConn, _, _ M.Socksaddr, _ N.CloseHandlerFunc) {
					defer conn.Close()
					for {
						buffer := buf.NewPacket()
						dst, err := conn.ReadPacket(buffer)
						if err != nil {
							buffer.Release()
							return
						}
						if err = conn.WritePacket(buffer, dst); err != nil {
							return
						}
					}
				},
			}

			cSession, _ := newTestSessionPair(t, tc.udpStream, handler)
			packetConn, err := cSession.listenPacket(t.Context(), M.Socksaddr{})
			require.NoError(t, err)
			defer packetConn.Close()

			destinations := []M.Socksaddr{
				{Addr: netip.MustParseAddr("192.0.2.10"), Port: 5300},
				{Addr: netip.MustParseAddr("2001:db8::42"), Port: 5301},
				{Addr: netip.MustParseAddr("::ffff:192.0.2.20"), Port: 5302},
				{Fqdn: "resolver.example.net", Port: 53},
			}
			expectedDsts := []M.Socksaddr{
				{Addr: netip.MustParseAddr("192.0.2.10"), Port: 5300},
				{Addr: netip.MustParseAddr("2001:db8::42"), Port: 5301},
				{Addr: netip.MustParseAddr("192.0.2.20"), Port: 5302}, // canonicalized IPv4
				{Fqdn: "resolver.example.net", Port: 53},              // domain preserved verbatim
			}
			payloads := [][]byte{
				[]byte("pkt-ipv4"),
				[]byte("pkt-ipv6"),
				[]byte("pkt-mapped"),
				[]byte("pkt-domain"),
			}

			// 1. Scalar WritePacket + ReadPacket (including empty 0-byte datagram).
			for i := range destinations {
				buffer := buf.NewSize(len(payloads[i]))
				_, _ = buffer.Write(payloads[i])
				require.NoError(t, packetConn.WritePacket(buffer, destinations[i]))

				readBuffer := buf.NewPacket()
				gotDst, err := packetConn.ReadPacket(readBuffer)
				require.NoError(t, err)
				require.Equal(t, expectedDsts[i], gotDst)
				require.Equal(t, payloads[i], readBuffer.Bytes())
				readBuffer.Release()
			}

			// Empty 0-byte datagram.
			emptyBuf := buf.NewSize(0)
			require.NoError(t, packetConn.WritePacket(emptyBuf, destinations[3]))
			readBuffer := buf.NewPacket()
			gotDst, err := packetConn.ReadPacket(readBuffer)
			require.NoError(t, err)
			require.Equal(t, expectedDsts[3], gotDst)
			require.Empty(t, readBuffer.Bytes())
			readBuffer.Release()

			// 2. Batch WritePacketBatch + WaitReadPacket (zero-copy & headroom copy modes).
			batchWriter := packetConn.(N.PacketBatchWriter)
			batchBufs := make([]*buf.Buffer, len(destinations))
			for i := range destinations {
				buffer := buf.NewSize(64)
				buffer.Resize(4, 0) // exercise in-place headroom path
				_, _ = buffer.Write(payloads[i])
				batchBufs[i] = buffer
			}
			require.NoError(t, batchWriter.WritePacketBatch(batchBufs, destinations))

			waiter := packetConn.(N.PacketReadWaiter)
			for i := range destinations {
				needCopy := waiter.InitializeReadWaiter(N.ReadWaitOptions{FrontHeadroom: i * 4})
				require.Equal(t, i*4 > 0, needCopy)
				gotBuf, gotDst, err := waiter.WaitReadPacket()
				require.NoError(t, err)
				// Note: over Datagram, ordering across packets can theoretically reorder on loopback,
				// so validate membership by payload/destination.
				found := false
				for j := range expectedDsts {
					if gotDst == expectedDsts[j] && string(gotBuf.Bytes()) == string(payloads[j]) {
						found = true
						break
					}
				}
				gotBuf.Release()
				require.True(t, found, "unexpected echoed packet dst=%v", gotDst)
			}
		})
	}
}

func TestUDPPreludeOutOfOrderAndBounds(t *testing.T) {
	t.Parallel()

	hub := newUDPHub()
	defer hub.close()

	// Deliver packets for CID 7 BEFORE registerRecvCID (out-of-order prelude).
	for i := range maxPreludePacketsPerCID + 5 {
		hub.deliverDatagram(7, []byte{byte(i)})
	}

	// Verify bounded per-CID cap.
	hub.receiveAccess.Lock()
	require.Len(t, hub.preludes[7].packets, maxPreludePacketsPerCID)
	hub.receiveAccess.Unlock()

	// Verify bounded total pending CIDs cap.
	for cid := uint16(100); cid < uint16(100+maxPendingPreludeCIDs+20); cid++ {
		hub.deliverDatagram(cid, []byte("x"))
	}
	hub.receiveAccess.Lock()
	require.LessOrEqual(t, len(hub.preludes), maxPendingPreludeCIDs)
	hub.receiveAccess.Unlock()

	// Register CID 7 and confirm all maxPreludePacketsPerCID packets flush in order.
	assoc := &udpPacketConn{
		ctx:  t.Context(),
		data: make(chan udpPacket, udpPacketQueueSize),
	}
	dst := M.Socksaddr{Fqdn: "prelude.test", Port: 53}
	hub.registerRecvCID(7, assoc, dst)

	for i := range maxPreludePacketsPerCID {
		select {
		case packet := <-assoc.data:
			require.Equal(t, dst, packet.dst)
			require.Equal(t, []byte{byte(i)}, packet.data.Bytes())
			packet.data.Release()
		case <-time.After(time.Second):
			require.Failf(t, "missing flushed prelude packet", "packet %d", i)
		}
	}
}

func TestUDPBoundaryLengthsAndControlCloseCleanup(t *testing.T) {
	t.Parallel()

	serverAssocClosed := make(chan struct{}, 1)
	handler := &testServiceHandler{
		onUDP: func(_ context.Context, conn N.PacketConn, _, _ M.Socksaddr, _ N.CloseHandlerFunc) {
			defer func() {
				_ = conn.Close()
				serverAssocClosed <- struct{}{}
			}()
			for {
				buffer := buf.NewPacket()
				dst, err := conn.ReadPacket(buffer)
				if err != nil {
					buffer.Release()
					return
				}
				if err = conn.WritePacket(buffer, dst); err != nil {
					return
				}
			}
		},
	}

	t.Run("oversized_datagram_does_not_kill_assoc", func(t *testing.T) {
		t.Parallel()
		cSession, sSession := newTestSessionPair(t, false, handler)
		packetConn, err := cSession.listenPacket(t.Context(), M.Socksaddr{})
		require.NoError(t, err)

		dst := M.Socksaddr{Addr: netip.MustParseAddr("127.0.0.1"), Port: 4000}
		// 10 KiB exceeds QUIC datagram MTU -> must return N.ErrPacketTooBig.
		jumbo := buf.NewSize(10 * 1024)
		jumbo.Extend(10 * 1024)
		err = packetConn.WritePacket(jumbo, dst)
		require.True(t, N.IsPacketTooBig(err), "expected ErrPacketTooBig, got %v", err)

		// Association must remain healthy for normal packets.
		okBuffer := buf.NewSize(16)
		_, _ = okBuffer.WriteString("still-works")
		require.NoError(t, packetConn.WritePacket(okBuffer, dst))

		readBuffer := buf.NewPacket()
		gotDst, err := packetConn.ReadPacket(readBuffer)
		require.NoError(t, err)
		require.Equal(t, dst, gotDst)
		require.Equal(t, "still-works", string(readBuffer.Bytes()))
		readBuffer.Release()

		// Closing client control stream must terminate server association and clean CIDs.
		require.NoError(t, packetConn.Close())
		// A control header decoded before Close may reach registration after cleanup.
		cSession.hub.registerRecvCID(42, packetConn.(*udpPacketConn), dst)
		cSession.hub.receiveAccess.Lock()
		remaining := len(cSession.hub.receiveBindings)
		cSession.hub.receiveAccess.Unlock()
		require.Zero(t, remaining)
		select {
		case <-serverAssocClosed:
		case <-time.After(3 * time.Second):
			require.Fail(t, "server UDP association did not close after client control stream closed")
		}
		require.Eventually(t, func() bool {
			cSession.hub.sendAccess.Lock()
			sendCount := len(cSession.hub.occupiedSendIDs)
			cSession.hub.sendAccess.Unlock()
			sSession.hub.receiveAccess.Lock()
			recvCount := len(sSession.hub.receiveBindings)
			sSession.hub.receiveAccess.Unlock()
			return sendCount == 0 && recvCount == 0
		}, 2*time.Second, 10*time.Millisecond, "CIDs were not cleaned up after association close")
	})

	t.Run("oversized_unistream_rejected", func(t *testing.T) {
		t.Parallel()
		cSession, _ := newTestSessionPair(t, true, handler)
		packetConn, err := cSession.listenPacket(t.Context(), M.Socksaddr{})
		require.NoError(t, err)
		defer packetConn.Close()

		dst := M.Socksaddr{Addr: netip.MustParseAddr("127.0.0.1"), Port: 4001}
		huge := buf.NewSize(65536)
		huge.Extend(65536)
		err = packetConn.WritePacket(huge, dst)
		require.True(t, N.IsPacketTooBig(err), "expected ErrPacketTooBig, got %v", err)

		// Subsequent normal packet still works.
		okBuffer := buf.NewSize(16)
		_, _ = okBuffer.WriteString("uni-ok")
		require.NoError(t, packetConn.WritePacket(okBuffer, dst))

		readBuffer := buf.NewPacket()
		_, err = packetConn.ReadPacket(readBuffer)
		require.NoError(t, err)
		require.Equal(t, "uni-ok", string(readBuffer.Bytes()))
		readBuffer.Release()
	})
}

func TestUDPCopyPacketRelay(t *testing.T) {
	t.Parallel()

	// Real UDP echo server on loopback.
	echoAddr, err := net.ResolveUDPAddr(N.NetworkUDP, "127.0.0.1:0")
	require.NoError(t, err)
	echoSock, err := net.ListenUDP(N.NetworkUDP, echoAddr)
	require.NoError(t, err)
	defer echoSock.Close()

	go func() {
		var packet [2048]byte
		for {
			n, from, rErr := echoSock.ReadFromUDP(packet[:])
			if rErr != nil {
				return
			}
			_, _ = echoSock.WriteToUDP(packet[:n], from)
		}
	}()

	handler := &testServiceHandler{
		onUDP: func(ctx context.Context, conn N.PacketConn, _, _ M.Socksaddr, _ N.CloseHandlerFunc) {
			sock, lErr := net.ListenUDP(N.NetworkUDP, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if lErr != nil {
				_ = conn.Close()
				return
			}
			_ = bufio.CopyPacketConn(ctx, conn, bufio.NewPacketConn(sock))
		},
	}

	cSession, _ := newTestSessionPair(t, false, handler)
	packetConn, err := cSession.listenPacket(t.Context(), M.Socksaddr{})
	require.NoError(t, err)
	defer packetConn.Close()

	dst := M.SocksaddrFromNet(echoSock.LocalAddr())
	buffer := buf.NewSize(32)
	_, _ = buffer.WriteString("via-copy-packet")
	require.NoError(t, packetConn.WritePacket(buffer, dst))

	readBuffer := buf.NewPacket()
	defer readBuffer.Release()
	gotDst, err := packetConn.ReadPacket(readBuffer)
	require.NoError(t, err)
	require.Equal(t, dst, gotDst)
	require.Equal(t, "via-copy-packet", string(readBuffer.Bytes()))
}

func TestUDPShutdownWithIdleClose(t *testing.T) {
	s, _ := newTestSessionPair(t, false, &echoServiceHandler{})
	s.closeIdle.Store(true)
	packetConn, err := s.listenPacket(t.Context(), M.Socksaddr{})
	require.NoError(t, err)
	_, err = packetConn.WriteTo([]byte("echo"), M.ParseSocksaddr("127.0.0.1:53"))
	require.NoError(t, err)
	require.NoError(t, packetConn.SetReadDeadline(time.Now().Add(3*time.Second)))
	_, _, err = packetConn.ReadFrom(make([]byte, 32))
	require.NoError(t, err)
	s.closeWithError(net.ErrClosed)
	require.Error(t, s.quicConn.Context().Err())
}

func TestUDPCloseDuringUniStreamWrite(t *testing.T) {
	s, peer := newTestSessionPair(t, true, &echoServiceHandler{})
	packetConn, err := s.listenPacket(t.Context(), M.Socksaddr{})
	require.NoError(t, err)
	// Stall the peer before CID lookup so it cannot drain the QUIC stream.
	peer.hub.receiveAccess.Lock()
	defer peer.hub.receiveAccess.Unlock()
	dst := M.ParseSocksaddr("127.0.0.1:53")
	payload := make([]byte, 60<<10)
	_, err = packetConn.WriteTo(payload, dst)
	require.NoError(t, err)
	done := make(chan error, 1)
	go func() {
		for range 128 {
			if _, err := packetConn.WriteTo(payload, dst); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	select {
	case err := <-done:
		require.Failf(t, "expected flow control to block writing", "got %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	closed := make(chan error, 1)
	go func() {
		closed <- packetConn.Close()
	}()
	select {
	case err := <-closed:
		require.NoError(t, err)
	case <-time.After(2 * time.Second):
		require.Fail(t, "Close blocked by flow control")
	}
	select {
	case err := <-done:
		require.Error(t, err)
	case <-time.After(time.Second):
		require.Fail(t, "Close did not interrupt writer")
	}
	require.True(t, s.active())
}
