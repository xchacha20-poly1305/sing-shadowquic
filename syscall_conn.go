package shadowquic

import (
	"net"
	"syscall"

	"github.com/sagernet/quic-go"
	N "github.com/sagernet/sing/common/network"
)

var (
	_ quic.IOActivityConn = (*syscallConn)(nil)
	_ quic.IOActivityConn = (*syscallPacketConn)(nil)
)

type syscallConn struct {
	net.Conn
	rawConn syscall.RawConn
	onRead  func(size int)
	onWrite func(size int)
}

func (c *syscallConn) SyscallConn() (syscall.RawConn, error) {
	return c.rawConn, nil
}

func (c *syscallConn) IOActivityFuncs() (onRead func(size int), onWrite func(size int)) {
	return c.onRead, c.onWrite
}

func (c *syscallConn) Upstream() any {
	return c.Conn
}

func (c *syscallConn) ReaderReplaceable() bool {
	return true
}

func (c *syscallConn) WriterReplaceable() bool {
	return true
}

type nonSyscallConn struct {
	net.Conn
}

func (c nonSyscallConn) Upstream() any {
	return c.Conn
}

type syscallPacketConn struct {
	net.PacketConn
	rawConn syscall.RawConn
	onRead  func(size int)
	onWrite func(size int)
}

func (c *syscallPacketConn) SyscallConn() (syscall.RawConn, error) {
	return c.rawConn, nil
}

func (c *syscallPacketConn) IOActivityFuncs() (onRead func(size int), onWrite func(size int)) {
	return c.onRead, c.onWrite
}

func (c *syscallPacketConn) Upstream() any {
	return c.PacketConn
}

func (c *syscallPacketConn) ReaderReplaceable() bool {
	return true
}

func (c *syscallPacketConn) WriterReplaceable() bool {
	return true
}

type nonSyscallPacketConn struct {
	net.PacketConn
}

func (c nonSyscallPacketConn) Upstream() any {
	return c.PacketConn
}

func withSyscallConn(conn net.Conn) net.Conn {
	reader, readCounters := N.UnwrapCountReader(conn, nil)
	socket, isSyscallConn := reader.(syscall.Conn)
	if !isSyscallConn {
		if _, implementsSyscall := conn.(syscall.Conn); implementsSyscall {
			return nonSyscallConn{Conn: conn}
		}
		return conn
	}
	writer, writeCounters := N.UnwrapCountWriter(conn, nil)
	if any(writer) != any(reader) {
		if _, implementsSyscall := conn.(syscall.Conn); implementsSyscall {
			return nonSyscallConn{Conn: conn}
		}
		return conn
	}
	rawConn, err := socket.SyscallConn()
	if err != nil {
		if _, implementsSyscall := conn.(syscall.Conn); implementsSyscall {
			return nonSyscallConn{Conn: conn}
		}
		return conn
	}
	if len(readCounters) == 0 && len(writeCounters) == 0 {
		if _, implementsSyscall := conn.(syscall.Conn); implementsSyscall {
			return conn
		}
	}
	return &syscallConn{
		Conn:    conn,
		rawConn: rawConn,
		onRead:  activityFunc(readCounters),
		onWrite: activityFunc(writeCounters),
	}
}

func withSyscallPacketConn(conn net.PacketConn) net.PacketConn {
	if packetConn, isPacketConn := conn.(N.PacketConn); isPacketConn {
		reader, readCounters := N.UnwrapCountPacketReader(packetConn, nil)
		socket, isSyscallConn := reader.(syscall.Conn)
		if !isSyscallConn {
			if _, implementsSyscall := conn.(syscall.Conn); implementsSyscall {
				return nonSyscallPacketConn{PacketConn: conn}
			}
			return conn
		}
		writer, writeCounters := N.UnwrapCountPacketWriter(packetConn, nil)
		if any(writer) != any(reader) {
			if _, implementsSyscall := conn.(syscall.Conn); implementsSyscall {
				return nonSyscallPacketConn{PacketConn: conn}
			}
			return conn
		}
		rawConn, err := socket.SyscallConn()
		if err != nil {
			if _, implementsSyscall := conn.(syscall.Conn); implementsSyscall {
				return nonSyscallPacketConn{PacketConn: conn}
			}
			return conn
		}
		if len(readCounters) == 0 && len(writeCounters) == 0 {
			if _, implementsSyscall := conn.(syscall.Conn); implementsSyscall {
				return conn
			}
		}
		return &syscallPacketConn{
			PacketConn: conn,
			rawConn:    rawConn,
			onRead:     activityFunc(readCounters),
			onWrite:    activityFunc(writeCounters),
		}
	}
	socket, isSyscallConn := conn.(syscall.Conn)
	if !isSyscallConn {
		return conn
	}
	if _, err := socket.SyscallConn(); err != nil {
		return nonSyscallPacketConn{PacketConn: conn}
	}
	return conn
}

func activityFunc(counters []N.CountFunc) func(size int) {
	if len(counters) == 0 {
		return nil
	}
	return func(size int) {
		for _, counter := range counters {
			counter(int64(size))
		}
	}
}
