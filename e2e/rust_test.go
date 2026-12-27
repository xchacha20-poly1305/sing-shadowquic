package e2e

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/socks"

	"github.com/containerd/errdefs"
	"github.com/moby/moby/api/pkg/stdcopy"
	"github.com/moby/moby/api/types/container"
	dockerclient "github.com/moby/moby/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type rustLog struct {
	access sync.Mutex
	buf    bytes.Buffer
}

func (l *rustLog) Write(p []byte) (int, error) {
	l.access.Lock()
	defer l.access.Unlock()
	return l.buf.Write(p)
}

func (l *rustLog) String() string {
	l.access.Lock()
	defer l.access.Unlock()
	return l.buf.String()
}

func (l *rustLog) waitFor(t *testing.T, event string) {
	t.Helper()
	require.Eventually(t, func() bool {
		return strings.Contains(strings.ToLower(l.String()), strings.ToLower(event))
	}, timeout, 10*time.Millisecond, "missing Rust event %q", event)
}

const rustImage = "ghcr.io/spongebob888/shadowquic:0.5.1"

func requireRustSessionResumption(t *testing.T) {
	t.Helper()
	t.Skip("ShadowQUIC currently creates a new endpoint on reconnect and loses the session ticket cache")
}

var docker *dockerclient.Client

func TestMain(m *testing.M) {
	var err error
	docker, err = dockerclient.New(dockerclient.FromEnv)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := ensureRustImage(); err != nil {
		_ = docker.Close()
		fmt.Fprintf(os.Stderr, "cannot prepare %s: %v\n", rustImage, err)
		os.Exit(1)
	}
	defer docker.Close()
	m.Run()
}

func ensureRustImage() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	_, err := docker.ImageInspect(ctx, rustImage)
	if !errdefs.IsNotFound(err) {
		return err
	}
	pull, err := docker.ImagePull(ctx, rustImage, dockerclient.ImagePullOptions{})
	if err != nil {
		return err
	}
	defer pull.Close()
	return pull.Wait(ctx)
}

func runRust(t *testing.T, config any, network, addr string, certs ...string) *rustLog {
	t.Helper()
	data, err := json.Marshal(config)
	require.NoError(t, err)
	file := filepath.Join(t.TempDir(), "config.yaml")
	require.NoError(t, os.WriteFile(file, data, 0o600))
	name := "sing-shadowquic-e2e-" + rand.Text()
	host := &container.HostConfig{NetworkMode: "host"}
	for _, path := range append(certs, file) {
		host.Binds = append(host.Binds, path+":"+path+":ro,Z")
	}
	ctx := t.Context()
	created, err := docker.ContainerCreate(ctx, dockerclient.ContainerCreateOptions{
		Name:       name,
		Config:     &container.Config{Image: rustImage, Cmd: []string{"-c", file, "run"}},
		HostConfig: host,
	})
	require.NoError(t, err)
	stream, attachErr := docker.ContainerAttach(ctx, created.ID, dockerclient.ContainerAttachOptions{
		Stream: true, Stdout: true, Stderr: true,
	})
	log := new(rustLog)
	done := make(chan error, 1)
	t.Cleanup(func() {
		// The test context is already canceled when cleanup runs.
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, err := docker.ContainerRemove(ctx, created.ID, dockerclient.ContainerRemoveOptions{Force: true, RemoveVolumes: true})
		assert.NoError(t, err, "remove %s", name)
		if attachErr == nil {
			stream.Close()
			<-done
		}
		if t.Failed() || strings.Contains(log.String(), "panicked at") {
			t.Logf("Rust %s %s:\n%s", network, addr, log.String())
		}
	})
	require.NoError(t, attachErr)
	go func() {
		defer close(done)
		_, err := stdcopy.StdCopy(log, log, stream.Reader)
		done <- err
	}()
	_, err = docker.ContainerStart(ctx, created.ID, dockerclient.ContainerStartOptions{})
	require.NoError(t, err)
	for deadline := time.Now().Add(timeout); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		select {
		case err := <-done:
			require.NoError(t, err, "read Rust output")
			require.Failf(t, "Rust exited early", "Rust exited before binding %s", addr)
		default:
		}
		if network == N.NetworkTCP {
			if c, err := net.DialTimeout(N.NetworkTCP, addr, 100*time.Millisecond); err == nil {
				_ = c.Close()
				return log
			}
		} else if strings.Contains(log.String(), "application:started") {
			c, err := net.ListenPacket("udp4", addr)
			if errors.Is(err, syscall.EADDRINUSE) {
				return log
			}
			require.NoError(t, err)
			_ = c.Close()
		}
	}
	require.Failf(t, "Rust did not bind", "Rust did not bind %s %s", network, addr)
	return nil
}

func rustServer(t *testing.T, proto string, p certificates) (M.Socksaddr, *rustLog) {
	return rustServerOptions(t, proto, p, nil)
}

func rustServerOptions(t *testing.T, proto string, p certificates, options map[string]any) (M.Socksaddr, *rustLog) {
	socket, err := net.ListenPacket("udp4", loopback)
	require.NoError(t, err)
	addr := socket.LocalAddr().String()
	require.NoError(t, socket.Close())
	inbound := map[string]any{
		"tag":       "quic-in",
		"type":      proto,
		"bind-addr": addr,
		"users": []map[string]any{{
			"username": user,
			"password": password,
		}},
		"server-name": "localhost",
		"alpn":        []string{"h3"},
		"zero-rtt":    true,
		"gso":         false,
	}
	var certs []string
	if proto == shadow {
		inbound["jls-upstream"] = map[string]any{
			"addr": p.decoy(t),
		}
	} else {
		certs = []string{p.cert, p.key}
		inbound["cert-path"] = p.cert
		inbound["key-path"] = p.key
	}
	maps.Copy(inbound, options)
	log := runRust(t, map[string]any{
		"inbounds": []any{inbound},
		"outbounds": []any{map[string]any{
			"tag":  "direct",
			"type": "direct",
		}},
		"log-level": "debug",
	}, "udp", addr, certs...)
	return M.ParseSocksaddr(addr), log
}

func rustClient(t *testing.T, proto string, p certificates, server, pass string, stream bool) (N.Dialer, *rustLog) {
	return rustClientOptions(t, proto, p, server, pass, stream, nil)
}

func rustClientOptions(t *testing.T, proto string, p certificates, server, pass string, stream bool, options map[string]any) (N.Dialer, *rustLog) {
	listener, err := net.Listen("tcp4", loopback)
	require.NoError(t, err)
	addr := listener.Addr().String()
	require.NoError(t, listener.Close())
	outbound := map[string]any{
		"tag":         "quic-out",
		"type":        proto,
		"addr":        server,
		"username":    user,
		"password":    pass,
		"server-name": "localhost",
		"alpn":        []string{"h3"},
		"zero-rtt":    true,
		"over-stream": stream,
		"gso":         false,
	}
	var certs []string
	if proto == sunny {
		certs = []string{p.ca}
		outbound["cert-path"] = p.ca
	}
	maps.Copy(outbound, options)
	level := "debug"
	if _, hopping := options["port-hopping"]; hopping {
		level = "trace" // shadowquic:rebind is only emitted at trace level.
	}
	log := runRust(t, map[string]any{
		"inbounds": []any{map[string]any{
			"tag":       "socks-in",
			"type":      "socks",
			"bind-addr": addr,
		}},
		"outbounds": []any{outbound},
		"log-level": level,
	}, "tcp", addr, certs...)
	return socks.NewClient(N.SystemDialer, M.ParseSocksaddr(addr), socks.Version5, "", ""), log
}
