package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync"

	"golang.org/x/net/proxy"
)

type routeTunnel struct {
	*url.URL
	tlsConfig *tls.Config

	mu      sync.Mutex
	pending chan struct{}
	session *h2Session
	http1   bool
}

func (t *routeTunnel) remoteDNS(host string) bool {
	return t != nil && t.Scheme == "socks5h" && net.ParseIP(host) == nil
}

func parseTunnelURL(raw string) (*routeTunnel, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid proxy URL")
	}
	switch u.Scheme {
	case "socks5", "socks5h", "http", "https", "h2c":
	default:
		return nil, fmt.Errorf("expected socks5, socks5h, http, https or h2c")
	}
	if !validPort(u.Port()) || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
		(u.Path != "" && u.Path != "/") {
		return nil, fmt.Errorf("expected a proxy host and port without path, query or fragment")
	}
	host := u.Hostname()
	if net.ParseIP(host) == nil {
		var ok bool
		host, ok = canonicalHost(host)
		if !ok {
			return nil, fmt.Errorf("invalid proxy hostname")
		}
	}
	u.Host = net.JoinHostPort(host, u.Port())
	t := &routeTunnel{URL: u}
	if u.Scheme == "https" {
		t.tlsConfig = &tls.Config{
			ServerName: host,
			NextProtos: []string{"h2", "http/1.1"},
		}
	}
	return t, nil
}

func (t *routeTunnel) dial(ctx context.Context, forward dialFunc, target string) (net.Conn, error) {
	if t.Scheme == "socks5" || t.Scheme == "socks5h" {
		c, err := forward(ctx, "tcp", t.Host)
		if err != nil {
			return nil, err
		}
		if err := socksTunnel(ctx, c, t.URL, target); err != nil {
			c.Close()
			return nil, err
		}
		return c, nil
	}

	c, session, err := t.httpConnection(ctx, forward)
	if err != nil {
		return nil, err
	}
	req := connectRequest(t.URL, target)
	if session != nil {
		return session.connect(ctx, req)
	}
	conn, err := httpTunnel(ctx, c, req)
	if err != nil {
		c.Close()
	}
	return conn, err
}

// Return either a dedicated HTTP/1 connection or a shared HTTP/2 session.
// Only the initial connection setup is shared. Each CONNECT has its own deadline.
func (t *routeTunnel) httpConnection(ctx context.Context, forward dialFunc) (net.Conn, *h2Session, error) {
	if t.Scheme == "http" {
		c, err := forward(ctx, "tcp", t.Host)
		return c, nil, err
	}
	for {
		t.mu.Lock()
		if err := ctx.Err(); err != nil {
			t.mu.Unlock()
			return nil, nil, err
		}
		if session := t.session; session != nil {
			if session.client.ReserveNewRequest() {
				t.mu.Unlock()
				return nil, session, nil
			}
			t.session = nil
		}
		if pending := t.pending; pending != nil {
			t.mu.Unlock()
			select {
			case <-pending:
				continue
			case <-ctx.Done():
				return nil, nil, ctx.Err()
			}
		}

		// Once ALPN selects HTTP/1.1, subsequent dials can proceed in parallel.
		var pending chan struct{}
		if !t.http1 {
			pending = make(chan struct{})
			t.pending = pending
		}
		t.mu.Unlock()

		c, session, err := t.openHTTP(ctx, forward)
		t.mu.Lock()
		if session != nil {
			t.session = session
			t.http1 = false
		} else if c != nil && t.session == nil {
			t.http1 = true
		}
		if pending != nil {
			t.pending = nil
			close(pending)
		}
		t.mu.Unlock()
		return c, session, err
	}
}

func (t *routeTunnel) openHTTP(ctx context.Context, forward dialFunc) (net.Conn, *h2Session, error) {
	c, err := forward(ctx, "tcp", t.Host)
	if err != nil {
		return nil, nil, err
	}
	if t.Scheme == "https" {
		secure := tls.Client(c, t.tlsConfig)
		if err := secure.HandshakeContext(ctx); err != nil {
			c.Close()
			return nil, nil, err
		}
		if secure.ConnectionState().NegotiatedProtocol != "h2" {
			return secure, nil, nil
		}
		c = secure
	}
	session, err := newH2Session(ctx, c)
	return nil, session, err
}

// x/net/proxy performs the SOCKS handshake on the connection we already
// opened. Keep the underlying connection so TCP half-closes still work.
type connectedProxy struct{ net.Conn }

func (p connectedProxy) Dial(_, _ string) (net.Conn, error) {
	return p.Conn, nil
}

func (p connectedProxy) DialContext(context.Context, string, string) (net.Conn, error) {
	return p.Conn, nil
}

func socksTunnel(ctx context.Context, c net.Conn, u *url.URL, target string) error {
	d, err := proxy.FromURL(u, connectedProxy{Conn: c})
	if err != nil {
		return err
	}
	socks, ok := d.(proxy.ContextDialer)
	if !ok {
		return fmt.Errorf("SOCKS5 dialer requires context support")
	}
	_, err = socks.DialContext(ctx, "tcp", target)
	return err
}

func connectRequest(u *url.URL, target string) *http.Request {
	req := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Host: target},
		Host:   target,
		Header: make(http.Header),
	}
	if u.User != nil {
		password, _ := u.User.Password()
		token := base64.StdEncoding.EncodeToString([]byte(u.User.Username() + ":" + password))
		req.Header.Set("Proxy-Authorization", "Basic "+token)
	}
	return req
}

func httpTunnel(ctx context.Context, c net.Conn, req *http.Request) (net.Conn, error) {
	stop := context.AfterFunc(ctx, func() {
		c.Close()
	})
	defer stop()

	if err := req.Write(c); err != nil {
		return nil, err
	}
	limited := &io.LimitedReader{
		R: c,
		N: 64 << 10,
	}
	reader := bufio.NewReader(limited)
	resp, err := http.ReadResponse(reader, req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("HTTP CONNECT failed with status %d", resp.StatusCode)
	}
	if !stop() {
		return nil, ctx.Err()
	}
	if reader.Buffered() == 0 {
		return c, nil
	}
	// Replay origin bytes received alongside the proxy response headers.
	buffered := io.LimitReader(reader, int64(reader.Buffered()))
	return &proxyConn{
		Conn:        c,
		reader:      io.MultiReader(buffered, c),
		source:      c.RemoteAddr(),
		destination: c.LocalAddr(),
	}, nil
}
