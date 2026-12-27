package shadowquic

import (
	"io"
	"os"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func (c *udpPacketConn) InitializeReadWaiter(options N.ReadWaitOptions) bool {
	c.readWaitOptions = options
	return options.NeedHeadroom()
}

func (c *udpPacketConn) WaitReadPacket() (*buf.Buffer, M.Socksaddr, error) {
	select {
	case packet := <-c.data:
		if c.readWaitOptions.NeedHeadroom() {
			buffer := c.readWaitOptions.NewPacketBuffer()
			_, err := buffer.Write(packet.data.Bytes())
			packet.data.Release()
			if err != nil {
				buffer.Release()
				return nil, M.Socksaddr{}, err
			}
			c.readWaitOptions.PostReturn(buffer)
			return buffer, packet.dst, nil
		}
		return packet.data, packet.dst, nil
	case <-c.ctx.Done():
		return nil, M.Socksaddr{}, io.ErrClosedPipe
	case <-c.readDeadline.Wait():
		return nil, M.Socksaddr{}, os.ErrDeadlineExceeded
	}
}
