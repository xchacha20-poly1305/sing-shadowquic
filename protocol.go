package shadowquic

import (
	"crypto/sha256"
	"encoding/binary"
	"io"
	"net/netip"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	utls "github.com/metacubex/utls"
)

const (
	CmdConnect               byte = 0x01
	CmdAssociateOverDatagram byte = 0x03
	CmdAssociateOverStream   byte = 0x04
	CmdAuthenticate          byte = 0x05
	CmdExtension             byte = 0xff
	SunnyAuthErrorCode            = 263

	sunnyAuthHashLen = 64
)

var AddressSerializer = M.NewSerializer(
	M.AddressFamilyByte(0x01, M.AddressFamilyIPv4),
	M.AddressFamilyByte(0x04, M.AddressFamilyIPv6),
	M.AddressFamilyByte(0x03, M.AddressFamilyFqdn),
)

var (
	ErrJLSAuthFailed      = utls.ErrJLSAuthFailed
	ErrAuthFailed         = E.New("authentication failed")
	ErrAuthTimeout        = E.New("authentication timeout")
	ErrUnsupportedCommand = E.New("unsupported command")
	ErrInvalidPacket      = E.New("invalid packet")
)

type ServiceHandler interface {
	N.TCPConnectionHandlerEx
	N.UDPConnectionHandlerEx
}

// SunnyAuthHash computes the 64-byte SunnyQUIC AUTH_HASH wire value:
// bytes [0:32] hold the raw SHA-256 digest of "username:password" and
// bytes [32:64] are zero-padded.
func SunnyAuthHash(username, password string) [64]byte {
	sum := sha256.Sum256([]byte(username + ":" + password))
	var hash [64]byte
	copy(hash[:32], sum[:])
	return hash
}

func canonicalizeSocksaddr(addr M.Socksaddr) M.Socksaddr {
	if addr.IsIP() {
		return addr.Unwrap()
	}
	return addr
}

func normalizeBindAddr(addr M.Socksaddr) M.Socksaddr {
	addr = canonicalizeSocksaddr(addr)
	if !addr.IsValid() {
		return M.Socksaddr{Addr: netip.IPv4Unspecified(), Port: 0}
	}
	return addr
}

func encodeConnectHeader(dst *buf.Buffer, destination M.Socksaddr) error {
	destination = canonicalizeSocksaddr(destination)
	if err := dst.WriteByte(CmdConnect); err != nil {
		return err
	}
	return AddressSerializer.WriteAddrPort(dst, destination)
}

func writeCommandHeader(w io.Writer, cmd byte, addr M.Socksaddr) error {
	addr = canonicalizeSocksaddr(addr)
	buffer := buf.NewSize(1 + AddressSerializer.AddrPortLen(addr))
	defer buffer.Release()
	if err := buffer.WriteByte(cmd); err != nil {
		return err
	}
	if err := AddressSerializer.WriteAddrPort(buffer, addr); err != nil {
		return err
	}
	return common.Error(w.Write(buffer.Bytes()))
}

func writeUDPControlHeader(w io.Writer, dst M.Socksaddr, cid uint16) error {
	dst = canonicalizeSocksaddr(dst)
	buffer := buf.NewSize(AddressSerializer.AddrPortLen(dst) + 2)
	defer buffer.Release()
	if err := AddressSerializer.WriteAddrPort(buffer, dst); err != nil {
		return err
	}
	binary.BigEndian.PutUint16(buffer.Extend(2), cid)
	return common.Error(w.Write(buffer.Bytes()))
}

func readUDPControlHeader(r io.Reader) (M.Socksaddr, uint16, error) {
	dst, err := AddressSerializer.ReadAddrPort(r)
	if err != nil {
		return M.Socksaddr{}, 0, err
	}
	dst = canonicalizeSocksaddr(dst)
	if !dst.IsValid() {
		return M.Socksaddr{}, 0, ErrInvalidPacket
	}
	var cidBuf [2]byte
	if _, err = io.ReadFull(r, cidBuf[:]); err != nil {
		return M.Socksaddr{}, 0, err
	}
	return dst, binary.BigEndian.Uint16(cidBuf[:]), nil
}
