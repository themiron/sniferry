package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestTLSPassthrough(t *testing.T) {
	const domain = "api.example.test"
	cert, roots := testCertificate(t, domain)

	front := newListener(t)
	cfg := validatedListener(t, listenerConfig{
		Listen:       "127.0.0.1:8443",
		protocol:     "tls",
		plainHTTP:    "http",
		AllowedHosts: []string{"*.example.test"},
	})
	dials := make(chan string, 3)
	cfg.dial = func(_ context.Context, _, addr string) (net.Conn, error) {
		dials <- addr
		upstream, origin := net.Pipe()
		go func() {
			defer origin.Close()
			server := tls.Server(origin, &tls.Config{
				Certificates: []tls.Certificate{cert},
			})
			_, _ = io.Copy(server, server)
		}()
		return upstream, nil
	}
	svc := newService(t.Context())
	t.Cleanup(svc.close)
	listen := func(_, _ string) (net.Listener, error) {
		return front, nil
	}
	err := svc.apply([]listenerConfig{cfg}, listen)
	require.NoError(t, err)

	conn, err := front.connect(t.Context())
	require.NoError(t, err)
	defer conn.Close()

	client := tls.Client(conn, &tls.Config{
		ServerName: domain,
		RootCAs:    roots,
	})
	err = client.Handshake()
	require.NoError(t, err)
	dialed := <-dials
	want := domain + ":8443"
	require.Equal(t, want, dialed)

	// Narrow the allowlist without rebinding the listener.
	cfg.AllowedHosts = []string{"other.test"}
	cfg = validatedListener(t, cfg)
	rejectRebind := func(_, addr string) (net.Listener, error) {
		return nil, fmt.Errorf("unexpected rebind of %s", addr)
	}
	err = svc.apply([]listenerConfig{cfg}, rejectRebind)
	require.NoError(t, err)

	// The established stream still reaches the original TLS server.
	data := []byte("application payload")
	_, err = client.Write(data)
	require.NoError(t, err)

	got := make([]byte, len(data))
	_, err = io.ReadFull(client, got)
	require.NoError(t, err)
	require.Equal(t, data, got)

	// New connections must obey the updated allowlist.
	for _, name := range []string{domain, "blocked.test", ""} {
		next, err := front.connect(t.Context())
		require.NoError(t, err)

		blocked := tls.Client(next, &tls.Config{
			ServerName:         name,
			RootCAs:            roots,
			InsecureSkipVerify: name == "",
		})
		err = blocked.Handshake()
		next.Close()
		require.Error(t, err, "SNI %q", name)

		select {
		case addr := <-dials:
			t.Fatalf("unexpected dial %s", addr)
		default:
		}
	}
}

func TestSNIRouting(t *testing.T) {
	listener := validatedListener(t, listenerConfig{
		Listen:       ":8443",
		protocol:     "tls",
		AccessLog:    true,
		AllowedHosts: []string{"*"},
		Routes: []hostRoute{
			{
				Match:   "example.com",
				Backend: "192.0.2.10",
			},
			{
				Match:   "canary.example.net",
				Backend: "192.0.2.12",
			},
			{
				Match:   "*.example.net",
				Backend: "192.0.2.11:*",
			},
			{
				Match:   "*.cdn.example",
				Backend: "*:*",
			},
			{
				Match:   "example.org",
				Backend: "*:443",
			},
		},
	})
	for _, tc := range []struct {
		name    string
		address string
	}{
		{
			name:    "example.com",
			address: "192.0.2.10:8443",
		},
		{
			name:    "sub.example.com",
			address: "sub.example.com:8443",
		},
		{
			name:    "a.b.example.net",
			address: "192.0.2.11:8443",
		},
		{
			name:    "canary.example.net",
			address: "192.0.2.12:8443",
		},
		{
			name:    "files.cdn.example",
			address: "files.cdn.example:8443",
		},
		{
			name:    "example.net",
			address: "example.net:8443",
		},
		{
			name:    "api.example.net.attacker.org",
			address: "api.example.net.attacker.org:8443",
		},
		{
			name:    "example.org",
			address: "example.org:443",
		},
		{
			name:    "",
			address: "",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			cfg := listener
			var logs strings.Builder
			defer log.SetOutput(log.Writer())
			log.SetOutput(&logs)
			var dialed string
			received := make(chan string, 1)
			cfg.dial = func(_ context.Context, _, addr string) (net.Conn, error) {
				dialed = addr
				up, origin := net.Pipe()
				go func() {
					defer origin.Close()
					host, _, _ := readHello(origin, 0)
					received <- host
					// End the handshake with a fatal TLS alert once the relay is reading.
					_, _ = origin.Write([]byte{21, 3, 3, 0, 2, 2, 40})
				}()
				return endpointConn{
					Conn: up,
					remote: &net.TCPAddr{
						IP:   net.ParseIP("192.0.2.50"),
						Port: 443,
					},
					local: up.LocalAddr(),
				}, nil
			}
			client, front := net.Pipe()
			defer client.Close()
			go func() {
				_ = tls.Client(client, &tls.Config{
					ServerName:         tc.name,
					InsecureSkipVerify: tc.name == "",
				}).HandshakeContext(ctx)
			}()
			err := forwardStream(ctx, front, cfg)
			require.Equal(t, tc.address, dialed)
			if tc.name == "" {
				require.ErrorIs(t, err, errNoName)
				return
			}
			require.NoError(t, err)
			checkAccessLog(t, logs.String(), tc.address, "192.0.2.50:443", 1)
			select {
			case host := <-received:
				require.Equal(t, tc.name, host)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
		})
	}
}

func TestDirectUnixTLSDefaultPort(t *testing.T) {
	cfg := validatedListener(t, listenerConfig{
		Listen:       "unix:/run/sniferry/mixed.sock",
		protocol:     "tls",
		plainHTTP:    "http",
		AllowedHosts: []string{"origin.test"},
	})
	var dialed string
	cfg.dial = func(_ context.Context, _, addr string) (net.Conn, error) {
		dialed = addr
		return nil, net.ErrClosed
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	client, server := net.Pipe()
	defer client.Close()
	go func() {
		_ = tls.Client(client, &tls.Config{
			ServerName: "origin.test",
		}).HandshakeContext(ctx)
	}()
	err := forwardStream(ctx, endpointConn{
		Conn:   server,
		remote: &net.UnixAddr{},
		local:  &net.UnixAddr{},
	}, cfg)
	require.ErrorIs(t, err, net.ErrClosed)
	require.Equal(t, "origin.test:443", dialed)
}
