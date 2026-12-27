package e2e

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

type targets struct {
	tcp, udp M.Socksaddr
}

func startEcho(t *testing.T) targets {
	listener, err := net.Listen("tcp4", loopback)
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = listener.Close()
	})
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(timeout))
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()
	socket, err := net.ListenPacket("udp4", loopback)
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = socket.Close()
	})
	go echoPackets(socket)
	// localhost may resolve to either loopback family.
	_, port, err := net.SplitHostPort(socket.LocalAddr().String())
	require.NoError(t, err)
	if v6, err := net.ListenPacket("udp6", net.JoinHostPort("::1", port)); err == nil {
		t.Cleanup(func() {
			_ = v6.Close()
		})
		go echoPackets(v6)
	}
	return targets{M.ParseSocksaddr(listener.Addr().String()), M.ParseSocksaddr(socket.LocalAddr().String())}
}

func echoPackets(conn net.PacketConn) {
	packet := make([]byte, 65535)
	for {
		n, addr, err := conn.ReadFrom(packet)
		if err != nil {
			return
		}
		if _, err = conn.WriteTo(packet[:n], addr); err != nil {
			return
		}
	}
}

// Only forward to this test's echo listeners.
func (dst targets) NewConnectionEx(ctx context.Context, conn net.Conn, _, addr M.Socksaddr, closeHandler N.CloseHandlerFunc) {
	if closeHandler != nil {
		defer closeHandler(nil)
	}
	defer conn.Close()
	if addr.Unwrap() != dst.tcp {
		return
	}
	peer, err := net.DialTimeout(N.NetworkTCP, addr.String(), timeout)
	if err != nil {
		return
	}
	defer peer.Close()
	_ = bufio.CopyConn(ctx, conn, peer)
}

func (dst targets) NewPacketConnectionEx(_ context.Context, c N.PacketConn, _, _ M.Socksaddr, closeHandler N.CloseHandlerFunc) {
	if closeHandler != nil {
		defer closeHandler(nil)
	}
	defer c.Close()
	peer, err := net.DialTimeout(N.NetworkUDP, dst.udp.String(), timeout)
	if err != nil {
		return
	}
	defer peer.Close()
	for {
		buffer := buf.NewPacket()
		addr, err := c.ReadPacket(buffer)
		if err != nil || addr.Unwrap() != dst.udp {
			buffer.Release()
			return
		}
		peer.SetDeadline(time.Now().Add(timeout))
		_, err = peer.Write(buffer.Bytes())
		buffer.Release()
		if err != nil {
			return
		}
		reply := buf.NewPacket()
		if _, err = reply.ReadOnceFrom(peer); err != nil {
			reply.Release()
			return
		}
		if c.WritePacket(reply, addr) != nil {
			return
		}
	}
}

func transfer(t *testing.T, d N.Dialer, dst M.Socksaddr) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), timeout)
	defer cancel()
	c, err := d.DialContext(ctx, N.NetworkTCP, dst)
	if err != nil {
		return err
	}
	defer c.Close()
	require.NoError(t, c.SetDeadline(time.Now().Add(timeout)))
	for _, message := range [][]byte{[]byte("first message"), bytes.Repeat([]byte{0, 1, 255}, 8192), []byte("last message")} {
		if _, err = c.Write(message); err != nil {
			return err
		}
		got := make([]byte, len(message))
		if _, err = io.ReadFull(c, got); err != nil {
			return err
		}
		require.Equal(t, message, got)
	}
	// A FIN must make it through the proxy and the echo listener in both directions.
	require.NoError(t, c.(N.WriteCloser).CloseWrite())
	n, err := c.Read(make([]byte, 1))
	require.Zero(t, n)
	require.ErrorIs(t, err, io.EOF)
	return nil
}

func checkUDP(t *testing.T, d N.Dialer, dst M.Socksaddr) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), timeout)
	defer cancel()
	conn, err := d.ListenPacket(ctx, M.ParseSocksaddr("0.0.0.0:0"))
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(timeout)))
	for _, msg := range [][]byte{[]byte("packet one"), bytes.Repeat([]byte{0, 1, 255}, 300)} {
		n, err := conn.WriteTo(msg, dst)
		require.NoError(t, err)
		require.Equal(t, len(msg), n)
		got := make([]byte, 2048)
		n, from, err := conn.ReadFrom(got)
		require.NoError(t, err)
		require.Equal(t, msg, got[:n])
		src := M.SocksaddrFromNet(from).Unwrap()
		require.Equal(t, dst.Port, src.Port)
		require.True(t, src.Addr.IsLoopback() || src.Fqdn == "localhost", "unexpected source %v", src)
	}
}
