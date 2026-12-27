package e2e

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-quic"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
	"github.com/xchacha20-poly1305/sing-shadowquic"
)

const (
	loopback = "127.0.0.1:0"
	idle     = 300 * time.Millisecond
	timeout  = 5 * time.Second
	user     = "alice"
	password = "interop-password"
	shadow   = "shadowquic"
	sunny    = "sunnyquic"
)

type quicClient interface {
	DialConn(ctx context.Context, destination M.Socksaddr) (net.Conn, error)
	ListenPacket(ctx context.Context) (net.PacketConn, error)
	CloseWithError(error) error
}

type client interface {
	N.Dialer
	CloseWithError(error) error
}

type clientDialer struct {
	quicClient
}

func (d clientDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		return d.DialConn(ctx, destination)
	case N.NetworkUDP:
		packetConn, err := d.quicClient.ListenPacket(ctx)
		if err != nil {
			return nil, err
		}
		return bufio.NewBindPacketConn(packetConn, destination), nil
	default:
		return nil, E.Extend(N.ErrUnknownNetwork, network)
	}
}

func (d clientDialer) ListenPacket(ctx context.Context, _ M.Socksaddr) (net.PacketConn, error) {
	return d.quicClient.ListenPacket(ctx)
}

func goClient(t *testing.T, proto string, p certificates, server M.Socksaddr, pass string, stream, early bool) client {
	var c quicClient
	var err error
	if proto == shadow {
		c, err = shadowquic.NewClient(shadowquic.ClientOptions{
			Context:          t.Context(),
			Dialer:           N.SystemDialer,
			Logger:           logger.NOP(),
			ServerAddress:    server,
			ServerName:       "localhost",
			RootCAs:          p.roots,
			Username:         user,
			Password:         pass,
			UDPStream:        stream,
			ZeroRTTHandshake: early,
		})
	} else {
		c, err = shadowquic.NewSunnyClient(shadowquic.SunnyClientOptions{
			Context:          t.Context(),
			Dialer:           N.SystemDialer,
			Logger:           logger.NOP(),
			ServerAddress:    server,
			TLSConfig:        &tlsConfig{cfg: p.clientTLS()},
			Username:         user,
			Password:         pass,
			UDPStream:        stream,
			ZeroRTTHandshake: early,
		})
	}
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = c.CloseWithError(nil)
	})
	return clientDialer{c}
}

type service interface {
	UpdateUsers([]string, []string, []string)
	Start(net.PacketConn) error
	Close() error
}

func goServer(t *testing.T, proto string, p certificates, dst targets) string {
	return goServerPaths(t, proto, p, dst, 0)
}

func goServerPaths(t *testing.T, proto string, p certificates, dst targets, maxPaths uint32) string {
	return goServerConfig(t, proto, p, dst, maxPaths, nil)
}

func goServerConfig(t *testing.T, proto string, p certificates, dst targets, maxPaths uint32, fec *shadowquic.FECOptions) string {
	return goServerWithIdle(t, proto, p, dst, maxPaths, fec, idle)
}

func goServerWithIdle(t *testing.T, proto string, p certificates, dst targets, maxPaths uint32, fec *shadowquic.FECOptions, idleTimeout time.Duration) string {
	return startGoServer(t, proto, p, dst, maxPaths, fec, idleTimeout, "")
}

func startGoServer(
	t *testing.T,
	proto string,
	p certificates,
	dst targets,
	maxPaths uint32,
	fec *shadowquic.FECOptions,
	idleTimeout time.Duration,
	cc string,
) string {
	var s service
	var err error
	if proto == shadow {
		s, err = shadowquic.NewService[string](shadowquic.ServiceOptions{
			CongestionControl: cc,
			FEC:               fec,
			Context:           t.Context(),
			Logger:            logger.NOP(),
			ServerName:        "localhost",
			JLSUpstream:       p.decoy(t),
			QUICOptions:       qtls.QUICOptions{IdleTimeout: idleTimeout},
			Handler:           dst,
			ZeroRTTHandshake:  true,
		})
	} else {
		s, err = shadowquic.NewSunnyService[string](shadowquic.SunnyServiceOptions{
			CongestionControl: cc,
			MaxPaths:          maxPaths,
			Context:           t.Context(),
			Logger:            logger.NOP(),
			TLSConfig:         &tlsConfig{cfg: p.serverTLS()},
			Handler:           dst,
			ZeroRTTHandshake:  true,
		})
	}
	require.NoError(t, err)
	s.UpdateUsers([]string{user}, []string{user}, []string{password})
	socket, err := net.ListenPacket("udp4", loopback)
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = socket.Close()
	})
	require.NoError(t, s.Start(socket))
	t.Cleanup(func() {
		_ = s.Close()
	})
	return socket.LocalAddr().String()
}

func TestGoClient(t *testing.T) {
	for _, proto := range []string{shadow, sunny} {
		t.Run(proto, func(t *testing.T) {
			p := generateCertificates(t)
			dst := startEcho(t)
			server, log := rustServer(t, proto, p)
			dial := func(t *testing.T, stream bool) client { return goClient(t, proto, p, server, password, stream, true) }
			t.Run("WrongPassword", func(t *testing.T) {
				c := goClient(t, proto, p, server, "wrong", false, false)
				err := transfer(t, c, dst.tcp)
				if proto == shadow {
					// JLS rejection can also be silent on the wire. Confirm the
					// server rejected authentication and still accepts valid traffic.
					require.Error(t, err)
					log.waitFor(t, "authentication failed")
					require.NoError(t, transfer(t, dial(t, false), dst.tcp))
				} else {
					var app *quic.ApplicationError
					require.ErrorAs(t, err, &app)
					require.EqualValues(t, shadowquic.SunnyAuthErrorCode, app.ErrorCode)
				}
			})
			t.Run("TCP", func(t *testing.T) {
				require.NoError(t, transfer(t, dial(t, false), dst.tcp))
			})
			t.Run("DatagramIP", func(t *testing.T) {
				checkUDP(t, dial(t, false), dst.udp)
			})
			t.Run("UniStream", func(t *testing.T) {
				checkUDP(t, dial(t, true), dst.udp)
			})
			if proto == shadow {
				t.Run("DatagramDomain", func(t *testing.T) {
					checkUDP(t, dial(t, false), M.ParseSocksaddrHostPort("localhost", dst.udp.Port))
				})
				t.Run("ZeroRTTReconnect", func(t *testing.T) {
					c := dial(t, false)
					require.NoError(t, transfer(t, c, dst.tcp))
					require.NoError(t, c.CloseWithError(nil))
					require.NoError(t, transfer(t, c, dst.tcp))
				})
			}
		})
	}
}

func TestRustClient(t *testing.T) {
	for _, proto := range []string{shadow, sunny} {
		t.Run(proto, func(t *testing.T) {
			p := generateCertificates(t)
			dst := startEcho(t)
			server := goServer(t, proto, p, dst)
			dial := func(t *testing.T, stream bool) N.Dialer {
				d, _ := rustClient(t, proto, p, server, password, stream)
				return d
			}
			t.Run("TCP", func(t *testing.T) {
				require.NoError(t, transfer(t, dial(t, false), dst.tcp))
			})
			t.Run("Datagram", func(t *testing.T) {
				checkUDP(t, dial(t, false), dst.udp)
			})
			t.Run("UniStream", func(t *testing.T) {
				checkUDP(t, dial(t, true), dst.udp)
			})
			if proto == shadow {
				t.Run("ZeroRTTReconnect", func(t *testing.T) {
					requireRustSessionResumption(t)
					d, log := rustClient(t, proto, p, server, password, false)
					require.NoError(t, transfer(t, d, dst.tcp))
					// Wait until Rust discards the idle connection but retains the session ticket.
					log.waitFor(t, "QUIC Connection Error:timed out")
					require.NoError(t, transfer(t, d, dst.tcp))
					log.waitFor(t, "quic:zero_rtt_handshake_completed")
				})
				t.Run("ActiveProbe", func(t *testing.T) {
					ctx, cancel := context.WithTimeout(t.Context(), timeout)
					defer cancel()
					conn, err := quic.DialAddr(ctx, server, p.clientTLS(), nil)
					require.NoError(t, err)
					defer conn.CloseWithError(0, "")
					stream, err := conn.OpenStreamSync(ctx)
					require.NoError(t, err)
					require.NoError(t, stream.SetDeadline(time.Now().Add(timeout)))
					_, err = stream.Write([]byte("probe"))
					require.NoError(t, err)
					require.NoError(t, stream.Close())
					reply, err := io.ReadAll(stream)
					require.NoError(t, err)
					require.Equal(t, "decoy:probe", string(reply))
				})
			} else {
				t.Run("WrongPassword", func(t *testing.T) {
					d, log := rustClient(t, proto, p, server, "wrong", false)
					require.Error(t, transfer(t, d, dst.tcp))
					log.waitFor(t, "authentication failed")
				})
			}
		})
	}
}
