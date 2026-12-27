package e2e

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
	sq "github.com/xchacha20-poly1305/sing-shadowquic"
)

// Keep real loopback sockets. Fail one rebind, then delay an encrypted
// datagram on the old socket until the new port has sent traffic.
type hopDialer struct {
	N.Dialer
	mu       sync.Mutex
	attempts int
	sockets  []*hopSocket
	delay    bool
	pending  []byte
	old      *hopSocket
	released int
}

type hopSocket struct {
	net.Conn
	owner *hopDialer
	sent  bool
}

func (d *hopDialer) DialContext(ctx context.Context, network string, dst M.Socksaddr) (net.Conn, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.attempts++
	if d.attempts == 2 {
		return nil, errors.New("temporary socket failure")
	}
	c, err := d.Dialer.DialContext(ctx, network, dst)
	if err != nil {
		return nil, err
	}
	s := &hopSocket{Conn: c, owner: d}
	d.sockets = append(d.sockets, s)
	return s, nil
}

func (s *hopSocket) Write(p []byte) (int, error) {
	d := s.owner
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.delay && d.old == nil && len(p) > 500 {
		d.old = s
		d.pending = bytes.Clone(p)
		return len(p), nil
	}
	n, err := s.Conn.Write(p)
	if err == nil {
		s.sent = true
	}
	if err == nil && d.old != nil && d.old != s && d.pending != nil {
		if _, e := d.old.Conn.Write(d.pending); e == nil {
			d.released++
		}
		d.pending = nil
	}
	return n, err
}

func TestPortHopping(t *testing.T) {
	for _, peer := range []string{"Go", "Rust"} {
		t.Run(peer, func(t *testing.T) {
			p := generateCertificates(t)
			dst := startEcho(t)
			var server M.Socksaddr
			if peer == "Rust" {
				server, _ = rustServerOptions(t, shadow, p, rustBrutal())
			} else {
				server = M.ParseSocksaddr(startGoServer(t, shadow, p, dst, 0, nil, timeout, "brutal"))
			}
			d := &hopDialer{Dialer: N.SystemDialer}
			var jitter time.Duration
			if peer == "Rust" {
				jitter = 20 * time.Millisecond
			}
			c, err := sq.NewClient(sq.ClientOptions{
				Context:           t.Context(),
				Dialer:            d,
				Logger:            logger.NOP(),
				ServerAddress:     server,
				ServerName:        "localhost",
				RootCAs:           p.roots,
				Username:          user,
				Password:          password,
				ZeroRTTHandshake:  peer == "Rust",
				HopInterval:       100 * time.Millisecond,
				HopIntervalJitter: jitter,
				CongestionControl: "brutal",
				Brutal: &sq.BrutalOptions{
					Bandwidth:     20_000_000,
					ACKCompensate: true,
				},
			})
			require.NoError(t, err)
			defer c.CloseWithError(nil)
			for range 2 {
				d.mu.Lock()
				start := len(d.sockets)
				d.mu.Unlock()
				stream, err := c.DialConn(t.Context(), dst.tcp)
				require.NoError(t, err)
				require.NoError(t, stream.SetDeadline(time.Now().Add(timeout)))
				udp, err := c.ListenPacket(t.Context())
				require.NoError(t, err)
				require.NoError(t, udp.SetDeadline(time.Now().Add(timeout)))
				msg := bytes.Repeat([]byte("hop"), 1024)
				got := make([]byte, len(msg))
				for i := 0; ; i++ {
					_, err = stream.Write(msg)
					require.NoError(t, err)
					_, err = io.ReadFull(stream, got)
					require.NoError(t, err)
					require.Equal(t, msg, got)
					_, err = udp.WriteTo([]byte{byte(i)}, dst.udp)
					require.NoError(t, err)
					n, _, err := udp.ReadFrom(got)
					require.NoError(t, err)
					require.Equal(t, []byte{byte(i)}, got[:n])
					d.mu.Lock()
					d.delay = true
					count := len(d.sockets) - start
					ports := d.sockets[start:]
					sent := ports[count-1].sent
					d.mu.Unlock()
					if count > 1 {
						require.NotEqual(t, ports[count-2].LocalAddr(), ports[count-1].LocalAddr())
					}
					if count >= 4 && sent {
						break
					}
					time.Sleep(10 * time.Millisecond)
				}
				stream.Close()
				udp.Close()
				require.NoError(t, c.CloseWithError(nil))
			}
			d.mu.Lock()
			defer d.mu.Unlock()
			require.Equal(t, 1, d.released)
			for i, s := range d.sockets {
				t.Logf("socket %d %v -> %v", i, s.LocalAddr(), s.RemoteAddr())
				require.Equal(t, server.String(), s.RemoteAddr().String())
				_, err := s.Conn.Write([]byte{0})
				require.ErrorIs(t, err, net.ErrClosed)
			}
		})
	}
}

func rustBrutal() map[string]any {
	return map[string]any{
		"congestion-control": map[string]any{
			"brutal": map[string]any{
				"bandwidth": 20_000_000,
			},
		},
	}
}

func TestRustBrutalClient(t *testing.T) {
	for _, proto := range []string{shadow, sunny} {
		t.Run(proto, func(t *testing.T) {
			p := generateCertificates(t)
			dst := startEcho(t)
			server := startGoServer(t, proto, p, dst, 0, nil, timeout, "brutal")
			options := rustBrutal()
			if proto == shadow {
				options["port-hopping"] = map[string]any{
					"enable":          true,
					"interval":        1000,
					"interval-jitter": 0,
				}
			}
			c, log := rustClientOptions(t, proto, p, server, password, false, options)
			require.NoError(t, transfer(t, c, dst.tcp))
			if proto == shadow {
				log.waitFor(t, "shadowquic:rebind")
			}
			checkUDP(t, c, dst.udp)
			require.NoError(t, transfer(t, c, dst.tcp))
			log.waitFor(t, "using brutal")
		})
	}
}
