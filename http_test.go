package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestHTTPProtocols(t *testing.T) {
	for _, tc := range []struct {
		name      string
		protocol  string
		plainHTTP string
	}{
		{
			name:     "HTTP",
			protocol: "http",
		},
		{
			name:     "h2c",
			protocol: "http2",
		},
		{
			name:      "HTTP on mixed listener",
			protocol:  "tls",
			plainHTTP: "http",
		},
		{
			name:      "h2c on mixed listener",
			protocol:  "tls",
			plainHTTP: "http2",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			address := ":80"
			if tc.plainHTTP != "" {
				address = "unix:/tmp/mixed.sock"
			}
			cfg := validatedListener(t, listenerConfig{
				Listen:       address,
				protocol:     tc.protocol,
				plainHTTP:    tc.plainHTTP,
				AllowedHosts: []string{"*.example.test"},
				AccessLog:    true,
			})
			var logs bytes.Buffer
			defer log.SetOutput(log.Writer())
			log.SetOutput(&logs)
			h2 := tc.protocol == "http2" || tc.plainHTTP == "http2"
			protocols := new(http.Protocols)
			protocols.SetUnencryptedHTTP2(h2)
			protocols.SetHTTP1(!h2)
			origin := newListener(t)
			srv := http.Server{
				Protocols: protocols,
				Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					_, _ = fmt.Fprintf(w, "%d %s %s", r.ProtoMajor, r.Host, r.URL.RequestURI())
				}),
			}
			go func() {
				if err := srv.Serve(origin); err != nil && err != http.ErrServerClosed {
					t.Errorf("serve: %v", err)
				}
			}()
			defer srv.Close()
			cfg.dial = func(ctx context.Context, _, addr string) (net.Conn, error) {
				if addr != "a.example.test:80" {
					return nil, fmt.Errorf("unexpected dial %s", addr)
				}
				conn, err := origin.connect(ctx)
				if err != nil {
					return nil, err
				}
				return endpointConn{
					Conn: conn,
					remote: &net.TCPAddr{
						IP:   net.ParseIP("2001:db8::1"),
						Port: 80,
					},
					local: conn.LocalAddr(),
				}, nil
			}
			raw, front := net.Pipe()
			defer raw.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() {
				done <- forwardStream(ctx, front, cfg)
			}()
			tr := http.Transport{
				Protocols: protocols,
				DialContext: func(context.Context, string, string) (net.Conn, error) {
					return raw, nil
				},
			}
			defer tr.CloseIdleConnections()
			for _, name := range []string{"a.example.test:8088", "a.example.test:8088", "denied.test"} {
				req, err := http.NewRequestWithContext(ctx, "GET", "http://front.test/path?q=1", nil)
				require.NoError(t, err)
				req.Host = name
				resp, err := tr.RoundTrip(req)
				require.NoError(t, err)
				b, err := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				require.NoError(t, err)
				if name == "denied.test" {
					require.Equal(t, http.StatusForbidden, resp.StatusCode)
				} else {
					require.Equal(t, http.StatusOK, resp.StatusCode)
					want := fmt.Sprintf("%d %s /path?q=1", resp.ProtoMajor, name)
					body := string(b)
					require.Equal(t, want, body)
				}
			}
			raw.Close()
			select {
			case err := <-done:
				require.NoError(t, err)
			case <-ctx.Done():
				t.Fatal("server did not stop")
			}
			checkAccessLog(t, logs.String(), "a.example.test:80", "[2001:db8::1]:80", 2)
		})
	}
}
