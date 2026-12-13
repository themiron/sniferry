package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type endpointConn struct {
	net.Conn
	remote net.Addr
	local  net.Addr
}

func (c endpointConn) RemoteAddr() net.Addr { return c.remote }
func (c endpointConn) LocalAddr() net.Addr  { return c.local }

// pipeListener runs the real listener loops and protocol stacks over net.Pipe.
type pipeListener struct {
	conns chan net.Conn
	ctx   context.Context
	close context.CancelFunc
}

func newListener(t *testing.T) *pipeListener {
	ctx, close := context.WithCancel(t.Context())
	t.Cleanup(close)
	return &pipeListener{
		conns: make(chan net.Conn),
		ctx:   ctx,
		close: close,
	}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.ctx.Done():
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	l.close()
	return nil
}

func (l *pipeListener) Addr() net.Addr { return &net.TCPAddr{} }

func (l *pipeListener) connect(ctx context.Context) (net.Conn, error) {
	client, server := net.Pipe()
	if err := client.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		client.Close()
		server.Close()
		return nil, err
	}
	select {
	case l.conns <- server:
		return client, nil
	case <-ctx.Done():
		client.Close()
		server.Close()
		return nil, ctx.Err()
	}
}

func testCertificate(t *testing.T, domain string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	cert := x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     []string{domain},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, &cert, &cert, pub, key)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
	}, roots
}

func checkAccessLog(t *testing.T, logs, backend, upstream string, want int) {
	t.Helper()
	count := 0
	for line := range strings.Lines(logs) {
		fields := strings.Fields(line)
		if slices.Contains(fields, "backend="+backend) && slices.Contains(fields, "upstream="+upstream) {
			count++
		}
	}
	require.Equal(t, want, count, "access entries for %s via %s: %s", backend, upstream, logs)
}

func validatedListener(t *testing.T, cfg listenerConfig) listenerConfig {
	t.Helper()
	err := cfg.validate()
	require.NoError(t, err)
	return cfg
}
