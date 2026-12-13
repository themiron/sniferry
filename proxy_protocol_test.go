package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	pp "github.com/pires/go-proxyproto"
	"github.com/stretchr/testify/require"
)

func TestProxyHeaders(t *testing.T) {
	for _, v := range []byte{1, 2} {
		src := net.TCPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.1:5678"))
		dst := net.TCPAddrFromAddrPort(netip.MustParseAddrPort("198.51.100.1:443"))
		c, w := net.Pipe()
		defer c.Close()
		defer w.Close()
		trusted := netip.MustParsePrefix("127.0.0.0/8")
		cfg := listenerConfig{
			ProxyTrustedSources: []netip.Prefix{trusted},
		}
		h, err := pp.HeaderProxyFromAddrs(v, src, dst).Format()
		require.NoError(t, err)
		go func() {
			_, _ = w.Write(append(h, 'A'))
		}()
		front := endpointConn{
			Conn:   c,
			remote: net.TCPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:6543")),
			local:  dst,
		}
		got, err := acceptProxy(front, cfg)
		require.NoError(t, err)
		b := make([]byte, 1)
		_, err = io.ReadFull(got, b)
		require.NoError(t, err)
		const payload byte = 'A'
		received := b[0]
		require.Equal(t, payload, received)
		wantSource := src.String()
		peer := got.RemoteAddr().String()
		require.Equal(t, wantSource, peer)

		version := int(v)
		cfg.SendProxy = 3 - version
		cfg.Routes = []hostRoute{
			{
				Match:     "test",
				Backend:   "test:443",
				SendProxy: &version,
			},
		}
		err = cfg.validateRoutes()
		require.NoError(t, err)

		dest, err := cfg.target("test")
		require.NoError(t, err)
		up, read := net.Pipe()
		defer read.Close()
		cfg.dial = func(context.Context, string, string) (net.Conn, error) {
			return up, nil
		}
		out := make(chan error, 1)
		go func() {
			conn, err := cfg.dialOrigin(t.Context(), "tcp", dest, got.RemoteAddr(), got.LocalAddr())
			if conn != nil {
				conn.Close()
			}
			out <- err
		}()
		header, err := pp.Read(bufio.NewReader(read))
		require.NoError(t, err)
		wantDestination := dst.String()
		source := header.SourceAddr.String()
		destination := header.DestinationAddr.String()
		require.Equal(t, wantSource, source)
		require.Equal(t, wantDestination, destination)
		require.Equal(t, v, header.Version)
		dialErr := <-out
		require.NoError(t, dialErr)

		_, err = acceptProxy(endpointConn{
			Conn:   c,
			remote: src,
			local:  dst,
		}, cfg)
		require.Error(t, err, "untrusted PROXY header accepted")
	}
}

func TestTrustedProxyFiltering(t *testing.T) {
	cfg := listenerConfig{
		ProxyTrustedSources: []netip.Prefix{
			netip.MustParsePrefix("127.0.0.1/32"),
			netip.MustParsePrefix("::1/128"),
		},
	}
	for address, want := range map[string]bool{
		"127.0.0.1": true, "::1": true, "::ffff:127.0.0.1": true,
		"127.0.0.2": false, "192.0.2.1": false, "2001:db8::1": false,
	} {
		checkProxyPeer(t, cfg, &net.TCPAddr{
			IP: net.ParseIP(address),
		}, want)
	}
}

func checkProxyPeer(t *testing.T, cfg listenerConfig, peer net.Addr, want bool) {
	t.Helper()
	client, server := net.Pipe()
	go func() {
		defer client.Close()
		_, _ = io.WriteString(client, "PROXY TCP4 192.0.2.1 192.0.2.2 5678 443\r\n")
	}()
	_, err := acceptProxy(endpointConn{
		Conn:   server,
		remote: peer,
	}, cfg)
	server.Close()
	if want {
		require.NoError(t, err, "%v", peer)
	} else {
		require.Error(t, err, "%v", peer)
	}
}

func TestUnixPeerFiltering(t *testing.T) {
	peer := &net.UnixAddr{Net: "unix"}
	for cidr, want := range map[string]bool{"127.0.0.1/32": true, "192.0.2.0/24": false} {
		cfg := listenerConfig{
			ProxyTrustedSources: []netip.Prefix{netip.MustParsePrefix(cidr)},
		}
		checkProxyPeer(t, cfg, peer, want)
	}
}

func unixProxyListener(t *testing.T) listenerConfig {
	t.Helper()
	base := listenerConfig{
		Listen:              "unix:/run/sniferry/proxy.sock",
		ProxyTrustedSources: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
		ClientACL: &backendACL{
			Allow: []netip.Prefix{netip.MustParsePrefix("192.0.2.1/32")},
		},
	}
	web, secure := base, base
	web.protocol = "http"
	web.AllowedHosts = []string{"*:80"}
	secure.protocol = "tls"
	secure.AllowedHosts = []string{"*:443"}
	secure.Routes = []hostRoute{
		{
			Match:   "fixed.test",
			Backend: "192.0.2.1:7443",
		},
		{
			Match:   "pinned.test",
			Backend: "192.0.2.2",
		},
	}
	web = validatedListener(t, web)
	secure = validatedListener(t, secure)
	err := web.merge(secure)
	require.NoError(t, err)
	return web
}

func TestUnixProxyPort(t *testing.T) {
	cfg := unixProxyListener(t)
	for _, tc := range []struct {
		mode    string
		name    string
		want    string
		version byte
		port    int
	}{
		{
			mode:    "tls",
			name:    "origin.test",
			want:    "origin.test:443",
			version: 1,
			port:    443,
		},
		{
			mode:    "http",
			name:    "origin.test",
			want:    "origin.test:80",
			version: 2,
			port:    80,
		},
		{
			mode:    "http2",
			name:    "origin.test",
			want:    "origin.test:80",
			version: 1,
			port:    80,
		},
		{
			mode:    "tls",
			name:    "fixed.test",
			want:    "192.0.2.1:7443",
			version: 2,
			port:    443,
		},
		{
			mode:    "tls",
			name:    "pinned.test",
			want:    "192.0.2.2:443",
			version: 1,
			port:    443,
		},
	} {
		t.Run(tc.mode+"/"+tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			front := newListener(t)
			svc := newService(ctx)
			defer svc.close()
			policy := cfg
			socketPath := filepath.Join(t.TempDir(), "proxy.sock")
			policy.Listen = "unix:" + socketPath
			dialed := make(chan struct{}, 1)
			policy.dial = func(_ context.Context, _, addr string) (net.Conn, error) {
				if addr != tc.want {
					t.Errorf("dialed %s, want %s", addr, tc.want)
				}
				select {
				case dialed <- struct{}{}:
				default:
				}
				return nil, net.ErrClosed
			}

			listen := func(network, path string) (net.Listener, error) {
				if network != "unix" || path != socketPath {
					return nil, fmt.Errorf("unexpected bind %s %s", network, path)
				}
				err := os.WriteFile(path, nil, 0o600)
				return front, err
			}
			err := svc.apply([]listenerConfig{policy}, listen)
			require.NoError(t, err)

			client, server := net.Pipe()
			defer client.Close()
			err = client.SetDeadline(time.Now().Add(2 * time.Second))
			require.NoError(t, err)
			select {
			case front.conns <- endpointConn{
				Conn:   server,
				remote: &net.UnixAddr{},
				local: &net.UnixAddr{
					Name: socketPath,
					Net:  "unix",
				},
			}:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}

			src := net.TCPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.1:1234"))
			dst := &net.TCPAddr{
				IP:   net.IPv4(192, 0, 2, 2),
				Port: tc.port,
			}
			header, err := pp.HeaderProxyFromAddrs(tc.version, src, dst).Format()
			require.NoError(t, err)
			_, err = client.Write(header)
			require.NoError(t, err)

			if tc.mode == "tls" {
				tlsClient := tls.Client(client, &tls.Config{
					ServerName: tc.name,
				})
				err = tlsClient.HandshakeContext(ctx)
				require.Error(t, err)
			} else {
				protos := new(http.Protocols)
				protos.SetHTTP1(tc.mode == "http")
				protos.SetUnencryptedHTTP2(tc.mode == "http2")
				tr := http.Transport{
					Protocols: protos,
					DialContext: func(context.Context, string, string) (net.Conn, error) {
						return client, nil
					},
				}
				req, err := http.NewRequestWithContext(ctx, "GET", "http://origin.test:8080/", nil)
				require.NoError(t, err)
				resp, err := tr.RoundTrip(req)
				require.NoError(t, err)
				_ = resp.Body.Close()
				require.Equal(t, http.StatusBadGateway, resp.StatusCode)
				tr.CloseIdleConnections()
			}
			select {
			case <-dialed:
			case <-ctx.Done():
				t.Fatalf("no connection to %s", tc.want)
			}
		})
	}
}

func TestProxyPortRestrictions(t *testing.T) {
	cfg := unixProxyListener(t)
	cfg.dial = func(context.Context, string, string) (net.Conn, error) {
		t.Error("unexpected dial")
		return nil, net.ErrClosed
	}
	for _, port := range []string{"443", "8080"} {
		client, server := net.Pipe()
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		go func() {
			defer client.Close()
			header := "PROXY TCP4 192.0.2.1 192.0.2.2 5678 " + port + "\r\n"
			request := "GET / HTTP/1.1\r\nHost: example.org\r\n\r\n"
			_, _ = io.WriteString(client, header+request)
		}()
		err := forwardStream(ctx, endpointConn{
			Conn:   server,
			remote: &net.UnixAddr{},
			local:  &net.UnixAddr{},
		}, cfg)
		cancel()
		require.Error(t, err)
	}
}
