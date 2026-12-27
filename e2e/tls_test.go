package e2e

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	aTLS "github.com/sagernet/sing/common/tls"

	"github.com/stretchr/testify/require"
)

type certificates struct {
	ca, cert, key string
	roots         *x509.CertPool
	leaf          tls.Certificate
}

func generateCertificates(t *testing.T) certificates {
	dir := t.TempDir()
	write := func(name, kind string, data []byte) string {
		path := filepath.Join(dir, name+".pem")
		require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: data}), 0o600))
		return path
	}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "interop CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	require.NoError(t, err)
	ca, err = x509.ParseCertificate(caDER)
	require.NoError(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		NotBefore:    ca.NotBefore,
		NotAfter:     ca.NotAfter,
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, caKey)
	require.NoError(t, err)
	privateDER, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	return certificates{
		ca: write("ca", "CERTIFICATE", caDER), cert: write("cert", "CERTIFICATE", der), key: write("key", "PRIVATE KEY", privateDER),
		roots: roots, leaf: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key},
	}
}

func (p certificates) clientTLS() *tls.Config {
	return &tls.Config{ServerName: "localhost", RootCAs: p.roots, NextProtos: []string{"h3"}}
}

func (p certificates) serverTLS() *tls.Config {
	return &tls.Config{Certificates: []tls.Certificate{p.leaf}, NextProtos: []string{"h3"}}
}

// Adapt standard TLS configs to sing's client and server interfaces.
type tlsConfig struct {
	cfg     *tls.Config
	timeout time.Duration
}

func (c *tlsConfig) ServerName() string                   { return c.cfg.ServerName }
func (c *tlsConfig) SetServerName(v string)               { c.cfg.ServerName = v }
func (c *tlsConfig) NextProtos() []string                 { return c.cfg.NextProtos }
func (c *tlsConfig) SetNextProtos(v []string)             { c.cfg.NextProtos = v }
func (c *tlsConfig) HandshakeTimeout() time.Duration      { return c.timeout }
func (c *tlsConfig) SetHandshakeTimeout(v time.Duration)  { c.timeout = v }
func (c *tlsConfig) STDConfig() (*tls.Config, error)      { return c.cfg, nil }
func (c *tlsConfig) Client(n net.Conn) (aTLS.Conn, error) { return tls.Client(n, c.cfg), nil }
func (c *tlsConfig) Server(n net.Conn) (aTLS.Conn, error) { return tls.Server(n, c.cfg), nil }
func (c *tlsConfig) Start() error                         { return nil }
func (c *tlsConfig) Close() error                         { return nil }
func (c *tlsConfig) Clone() aTLS.Config                   { return &tlsConfig{c.cfg.Clone(), c.timeout} }

func (p certificates) decoy(t *testing.T) string {
	listener, err := quic.ListenAddr(loopback, p.serverTLS(), nil)
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = listener.Close()
	})
	ctx := t.Context()
	go func() {
		for {
			conn, err := listener.Accept(ctx)
			if err != nil {
				return
			}
			go func() {
				stream, err := conn.AcceptStream(ctx)
				if err != nil {
					return
				}
				defer stream.Close()
				_ = stream.SetDeadline(time.Now().Add(timeout))
				_, _ = stream.Write([]byte("decoy:"))
				_, _ = io.Copy(stream, stream)
			}()
		}
	}()
	return listener.Addr().String()
}
