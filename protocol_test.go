package shadowquic

import (
	"bytes"
	"testing"

	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
)

func TestProtocolUDPControlHeader(t *testing.T) {
	t.Parallel()

	var wire bytes.Buffer
	dst := M.Socksaddr{Fqdn: "udp.example.org", Port: 9999}
	require.NoError(t, writeUDPControlHeader(&wire, dst, 0x1234))

	gotDst, gotCID, err := readUDPControlHeader(&wire)
	require.NoError(t, err)
	require.Equal(t, dst, gotDst)
	require.Equal(t, uint16(0x1234), gotCID)

	// Truncated header fails cleanly.
	_, _, err = readUDPControlHeader(bytes.NewReader([]byte{0x01, 127, 0, 0, 1, 0x00}))
	require.Error(t, err)
}
