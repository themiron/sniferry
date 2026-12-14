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
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
)

func TestRouteTunnel(t *testing.T) {
	for _, tc := range []struct {
		name      string
		tunnel    string
		serve     func(net.Conn) error
		remoteDNS bool
	}{
		{
			name:   "SOCKS5",
			tunnel: "socks5://127.0.0.1:1080",
			serve: func(c net.Conn) error {
				return serveSOCKS5(c, []byte{1, 192, 0, 2, 88})
			},
		},
		{
			name:      "SOCKS5 remote DNS",
			tunnel:    "socks5h://127.0.0.1:1080",
			remoteDNS: true,
			serve: func(c net.Conn) error {
				addr := append([]byte{3, 11}, "origin.test"...)
				return serveSOCKS5(c, addr)
			},
		},
		{
			name:   "HTTP CONNECT",
			tunnel: "http://user:pass@127.0.0.1:1080",
			serve:  serveCONNECT,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := listenerConfig{
				Listen:              ":443",
				PreferAddressFamily: "ipv4",
				BackendACL: &backendACL{
					Allow: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
				},
				Routes: []hostRoute{
					{
						Match:   "*.test",
						Backend: "*:*",
						Tunnel:  tc.tunnel,
					},
				},
			}
			if tc.remoteDNS {
				err := cfg.validate()
				require.Error(t, err)
				cfg.BackendACL = nil
			}
			cfg = validatedListener(t, cfg)
			cfg.dns = &net.Resolver{
				PreferGo: true,
				Dial:     testDNSDial,
			}
			client, server := net.Pipe()
			defer client.Close()
			defer server.Close()
			err := server.SetDeadline(time.Now().Add(3 * time.Second))
			require.NoError(t, err)
			cfg.dial = func(_ context.Context, network, addr string) (net.Conn, error) {
				if network != "tcp" || addr != "127.0.0.1:1080" {
					return nil, fmt.Errorf("unexpected dial %s %s", network, addr)
				}
				return client, nil
			}
			done := make(chan error, 1)
			go func() {
				defer server.Close()
				done <- tc.serve(server)
			}()
			dest, err := cfg.target("origin.test")
			require.NoError(t, err)
			conn, err := cfg.dialOrigin(t.Context(), "tcp", dest, nil, nil)
			require.NoError(t, err)
			defer conn.Close()
			greeting := make([]byte, 5)
			_, err = io.ReadFull(conn, greeting)
			require.NoError(t, err)
			got := string(greeting)
			require.Equal(t, "hello", got)
			_, err = io.WriteString(conn, "world")
			require.NoError(t, err)
			err = <-done
			require.NoError(t, err)
		})
	}
}

func serveSOCKS5(c net.Conn, addr []byte) error {
	if err := expectBytes(c, []byte{5, 1, 0}); err != nil {
		return err
	}
	if _, err := c.Write([]byte{5, 0}); err != nil {
		return err
	}
	expected := append([]byte{5, 1, 0}, addr...)
	expected = append(expected, 1, 187) // Port 443.
	if err := expectBytes(c, expected); err != nil {
		return err
	}
	reply := []byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 80}
	if _, err := c.Write(append(reply, "hello"...)); err != nil {
		return err
	}
	return expectBytes(c, []byte("world"))
}

func serveCONNECT(c net.Conn) error {
	reader := bufio.NewReader(c)
	req, err := http.ReadRequest(reader)
	if err != nil {
		return err
	}
	if req.Method != "CONNECT" || req.RequestURI != "192.0.2.88:443" {
		return fmt.Errorf("unexpected request %s %s", req.Method, req.RequestURI)
	}
	if req.Header.Get("Proxy-Authorization") != "Basic dXNlcjpwYXNz" {
		return fmt.Errorf("missing proxy credentials")
	}
	if _, err := io.WriteString(c, "HTTP/1.1 200 OK\r\n\r\nhello"); err != nil {
		return err
	}
	return expectBytes(reader, []byte("world"))
}

func expectBytes(r io.Reader, want []byte) error {
	got := make([]byte, len(want))
	if _, err := io.ReadFull(r, got); err != nil {
		return err
	}
	if string(got) != string(want) {
		return fmt.Errorf("got %x, want %x", got, want)
	}
	return nil
}

func TestTunnelDenial(t *testing.T) {
	cfg := validatedListener(t, listenerConfig{
		Listen: ":443",
		Routes: []hostRoute{
			{
				Match:   "*",
				Backend: "192.0.2.1:443",
				Tunnel:  "http://127.0.0.1:3128",
			},
		},
	})
	dest, err := cfg.target("origin.test")
	require.NoError(t, err)
	cfg.dial = func(_ context.Context, _, addr string) (net.Conn, error) {
		if addr != "127.0.0.1:3128" || cfg.BackendACL != nil {
			t.Errorf("unexpected connection to %s", addr)
			return nil, net.ErrClosed
		}
		c, s := net.Pipe()
		go func() {
			defer s.Close()
			_, _ = http.ReadRequest(bufio.NewReader(s))
			_, _ = io.WriteString(s, "HTTP/1.1 403 Forbidden\r\n\r\n")
		}()
		return c, nil
	}
	_, err = cfg.dialOrigin(t.Context(), "tcp", dest, nil, nil)
	require.ErrorContains(t, err, "403")

	cfg.BackendACL = &backendACL{
		Deny: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
	}
	_, err = cfg.dialOrigin(t.Context(), "tcp", dest, nil, nil)
	require.Error(t, err)
}

func TestHTTPRoutesKeepTunnelsSeparate(t *testing.T) {
	cfg := validatedListener(t, listenerConfig{
		Listen:   ":80",
		protocol: "http",
		Routes: []hostRoute{
			{
				Match:   "direct.test",
				Backend: "192.0.2.1:80",
			},
			{
				Match:   "tunnel.test",
				Backend: "192.0.2.1:80",
				Tunnel:  "http://127.0.0.1:3128",
			},
		},
	})
	cfg.dial = func(_ context.Context, _, addr string) (net.Conn, error) {
		client, server := net.Pipe()
		go serveHTTPPath(server, addr)
		return client, nil
	}

	client, front := net.Pipe()
	defer client.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	go func() {
		_ = forwardStream(ctx, front, cfg)
	}()
	reader := bufio.NewReader(client)
	for _, host := range []string{"direct.test", "tunnel.test", "direct.test"} {
		req, err := http.NewRequest(http.MethodGet, "http://"+host+"/", nil)
		require.NoError(t, err)
		err = req.Write(client)
		require.NoError(t, err)
		resp, err := http.ReadResponse(reader, req)
		require.NoError(t, err)
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		require.NoError(t, err)
		got := string(body)
		require.Equal(t, host, got)
	}
}

// Reply with the path actually used, independently of the HTTP Host field.
func serveHTTPPath(c net.Conn, addr string) {
	defer c.Close()
	reader := bufio.NewReader(c)
	path := "direct.test"
	if addr == "127.0.0.1:3128" {
		req, err := http.ReadRequest(reader)
		if err != nil || req.Method != http.MethodConnect || req.Host != "192.0.2.1:80" {
			return
		}
		if _, err := io.WriteString(c, "HTTP/1.1 200 OK\r\n\r\n"); err != nil {
			return
		}
		path = "tunnel.test"
	}
	for {
		if _, err := http.ReadRequest(reader); err != nil {
			return
		}
		if _, err := fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(path), path); err != nil {
			return
		}
	}
}

func TestHTTP2Tunnel(t *testing.T) {
	for _, scheme := range []string{"h2c", "https"} {
		t.Run(scheme, func(t *testing.T) {
			cfg := validatedListener(t, listenerConfig{
				Listen: ":443",
				Routes: []hostRoute{
					{
						Match:   "*",
						Backend: "192.0.2.88:443",
						Tunnel:  scheme + "://user:pass@proxy.test:8080",
					},
				},
			})
			dest, err := cfg.target("origin.test")
			require.NoError(t, err)
			client, server := net.Pipe()
			defer client.Close()
			defer server.Close()
			err = server.SetDeadline(time.Now().Add(4 * time.Second))
			require.NoError(t, err)
			if scheme == "https" {
				cert, roots := testCertificate(t, "proxy.test")
				dest.tunnel.tlsConfig.RootCAs = roots
				server = tls.Server(server, &tls.Config{
					Certificates: []tls.Certificate{cert},
					NextProtos:   []string{"h2"},
				})
			}
			handler := func(w http.ResponseWriter, r *http.Request) {
				auth := r.Header.Get("Proxy-Authorization")
				if r.Method != http.MethodConnect || r.Host != "192.0.2.88:443" || auth != "Basic dXNlcjpwYXNz" {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				w.WriteHeader(http.StatusOK)
				flush := w.(http.Flusher).Flush
				flush()
				if _, err := io.CopyN(w, r.Body, 5); err == nil {
					flush()
					_, _ = io.Copy(w, r.Body)
				}
			}
			h2 := &http2.Server{}
			go func() {
				if secure, ok := server.(*tls.Conn); ok {
					if err := secure.Handshake(); err != nil {
						t.Errorf("proxy handshake: %v", err)
						return
					}
				}
				h2.ServeConn(server, &http2.ServeConnOpts{Handler: http.HandlerFunc(handler)})
			}()
			cfg.dial = func(context.Context, string, string) (net.Conn, error) {
				return client, nil
			}
			first, err := cfg.dialOrigin(t.Context(), "tcp", dest, nil, nil)
			require.NoError(t, err)
			defer first.Close()
			cfg.dial = func(context.Context, string, string) (net.Conn, error) {
				return nil, fmt.Errorf("expected multiplexed tunnel")
			}
			// A reusable proxy connection must still enforce the destination ACL.
			cfg.BackendACL = &backendACL{
				Deny: []netip.Prefix{netip.MustParsePrefix("192.0.2.88/32")},
			}
			_, err = cfg.dialOrigin(t.Context(), "tcp", dest, nil, nil)
			require.Error(t, err)
			cfg.BackendACL = nil

			second, err := cfg.dialOrigin(t.Context(), "tcp", dest, nil, nil)
			require.NoError(t, err)
			defer second.Close()

			err = first.SetDeadline(time.Now())
			require.NoError(t, err)
			_, err = first.Read(make([]byte, 1))
			require.Error(t, err)
			_, err = io.WriteString(second, "hello")
			require.NoError(t, err)
			err = expectBytes(second, []byte("hello"))
			require.NoError(t, err)

			err = closeWrite(second)
			require.NoError(t, err)
			_, err = second.Read(make([]byte, 1))
			require.ErrorIs(t, err, io.EOF)
		})
	}
}

func TestHTTPSProxyVerification(t *testing.T) {
	cert, roots := testCertificate(t, "proxy.test")
	for _, host := range []string{"proxy.test", "wrong.test"} {
		t.Run(host, func(t *testing.T) {
			cfg := validatedListener(t, listenerConfig{
				Listen: ":443",
				Routes: []hostRoute{
					{
						Match:   "*",
						Backend: "192.0.2.88:443",
						Tunnel:  "https://user:pass@" + host + ":8080",
					},
				},
			})
			dest, err := cfg.target("origin.test")
			require.NoError(t, err)
			dest.tunnel.tlsConfig.RootCAs = roots
			client, server := net.Pipe()
			defer client.Close()
			defer server.Close()
			err = server.SetDeadline(time.Now().Add(3 * time.Second))
			require.NoError(t, err)
			cfg.dial = func(context.Context, string, string) (net.Conn, error) {
				return client, nil
			}
			done := make(chan error, 1)
			go func() {
				defer server.Close()
				secure := tls.Server(server, &tls.Config{
					Certificates: []tls.Certificate{cert},
					NextProtos:   []string{"http/1.1"},
				})
				done <- serveCONNECT(secure)
			}()
			conn, err := cfg.dialOrigin(t.Context(), "tcp", dest, nil, nil)
			if host == "wrong.test" {
				var verification *tls.CertificateVerificationError
				require.ErrorAs(t, err, &verification)
				return
			}
			require.NoError(t, err)
			defer conn.Close()
			err = expectBytes(conn, []byte("hello"))
			require.NoError(t, err)
			_, err = io.WriteString(conn, "world")
			require.NoError(t, err)
			err = <-done
			require.NoError(t, err)
		})
	}
}

func TestConcurrentTunnelStartup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := validatedListener(t, listenerConfig{
			Listen: ":443",
			Routes: []hostRoute{
				{
					Match:   "*",
					Backend: "192.0.2.88",
					Tunnel:  "h2c://proxy.test:8080",
				},
			},
		})
		dest, err := cfg.target("origin.test")
		require.NoError(t, err)

		// Keep the first proxy dial pending while additional callers arrive.
		ready := make(chan struct{})
		var dials atomic.Int32
		cfg.dial = func(ctx context.Context, _, _ string) (net.Conn, error) {
			dials.Add(1)
			select {
			case <-ready:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			client, server := net.Pipe()
			t.Cleanup(func() {
				client.Close()
			})
			handler := func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
				w.(http.Flusher).Flush()
				<-r.Context().Done()
			}
			h2 := &http2.Server{}
			go h2.ServeConn(server, &http2.ServeConnOpts{Handler: http.HandlerFunc(handler)})
			return client, nil
		}

		results := make(chan error, 2)
		open := func(ctx context.Context) {
			conn, err := cfg.dialOrigin(ctx, "tcp", dest, nil, nil)
			if err == nil {
				conn.Close()
			}
			results <- err
		}
		go open(t.Context())
		synctest.Wait()
		ctx, cancel := context.WithCancel(t.Context())
		go open(ctx)
		go open(t.Context())
		synctest.Wait()

		cancel()
		waiterErr := <-results
		require.ErrorIs(t, waiterErr, context.Canceled)

		close(ready)
		for range 2 {
			err := <-results
			require.NoError(t, err)
		}
		count := dials.Load()
		require.Equal(t, int32(1), count)
	})
}
