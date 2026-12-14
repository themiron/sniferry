package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/http/httputil"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// Serve one admitted stream with net/http so HTTP/2 streams and HTTP/1
// keep-alive requests each receive an independent hostname decision.
type httpConn struct {
	net.Conn
	done chan struct{}
	once sync.Once
}

func (c *httpConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() {
		close(c.done)
	})
	return err
}

type httpListener struct {
	conn      *httpConn
	delivered bool
}

func (l *httpListener) Accept() (net.Conn, error) {
	if !l.delivered {
		l.delivered = true
		return l.conn, nil
	}
	<-l.conn.done
	return nil, net.ErrClosed
}

func (l *httpListener) Close() error   { return l.conn.Close() }
func (l *httpListener) Addr() net.Addr { return l.conn.LocalAddr() }

func httpAuthority(raw string) (string, bool) {
	host, port := raw, ""
	if strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]") {
		host = raw[1 : len(raw)-1]
	} else if strings.Contains(raw, ":") {
		var err error
		host, port, err = net.SplitHostPort(raw)
		if err != nil || !validPort(port) {
			return "", false
		}
	}
	if addr, err := netip.ParseAddr(host); err == nil && addr.Zone() == "" {
		return addr.String(), true
	}
	if strings.ContainsAny(raw, "[]") {
		return "", false
	}
	return wireHost(host)
}

func serveHTTPConn(ctx context.Context, c net.Conn, cfg listenerConfig) error {
	if cfg.originalPort == "" { // Direct Unix stream.
		cfg.originalPort = "80"
	}
	tracked := &httpConn{
		Conn: c,
		done: make(chan struct{}),
	}
	ln := &httpListener{conn: tracked}
	inProtocols := new(http.Protocols)
	inProtocols.SetHTTP1(cfg.protocol == "http")
	inProtocols.SetUnencryptedHTTP2(true)
	newTransport := func(h2 bool) *http.Transport {
		protos := new(http.Protocols)
		protos.SetHTTP1(!h2)
		protos.SetUnencryptedHTTP2(h2)
		return &http.Transport{
			Protocols:          protos,
			DisableCompression: true,
			IdleConnTimeout:    90 * time.Second,
			MaxIdleConns:       8,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				dest, ok := ctx.Value(httpDestinationKey{}).(destination)
				if !ok {
					return nil, fmt.Errorf("missing backend for %s", addr)
				}
				return cfg.dialOrigin(ctx, network, dest, c.RemoteAddr(), c.LocalAddr())
			},
		}
	}
	h1, h2 := newTransport(false), newTransport(true)
	defer h1.CloseIdleConnections()
	defer h2.CloseIdleConnections()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect || r.URL.IsAbs() {
			http.Error(w, "expected an origin request", http.StatusBadRequest)
			return
		}
		host, ok := httpAuthority(r.Host)
		if !ok {
			http.Error(w, "invalid authority", http.StatusBadRequest)
			return
		}
		dest, err := cfg.target(host)
		if err != nil {
			http.Error(w, "host denied", http.StatusForbidden)
			return
		}
		if cfg.AccessLog {
			// A pooled connection may serve many requests without another dial.
			trace := &httptrace.ClientTrace{
				GotConn: func(info httptrace.GotConnInfo) {
					log.Printf("http peer=%s name=%s backend=%s upstream=%s",
						c.RemoteAddr(), host, dest.address, info.Conn.RemoteAddr(),
					)
				},
			}
			r = r.WithContext(httptrace.WithClientTrace(r.Context(), trace))
		}
		// Pool only connections with the same backend, tunnel and PROXY mode.
		r = r.WithContext(context.WithValue(r.Context(), httpDestinationKey{}, dest))
		key := dest.address
		if dest.tunnel != nil {
			key += "\x00" + dest.tunnel.String()
		}
		sum := sha256.Sum256([]byte(key))
		addr := fmt.Sprintf("%x.%x.v%d.invalid:80", sum[:16], sum[16:], dest.proxyVersion)
		tr := h1
		if r.ProtoMajor == 2 {
			tr = h2
		}
		p := httputil.ReverseProxy{
			Transport: tr,
			Rewrite: func(pr *httputil.ProxyRequest) {
				pr.Out.URL.Scheme = "http"
				pr.Out.URL.Host = addr
				pr.Out.Host = pr.In.Host
				pr.Out.URL.RawQuery = pr.In.URL.RawQuery
			},
		}
		p.ServeHTTP(w, r)
	})
	maxHeader := 64 << 10
	if cfg.MaxHelloBytes > 0 {
		maxHeader = cfg.MaxHelloBytes
	}
	srv := &http.Server{
		Handler:                      handler,
		Protocols:                    inProtocols,
		ReadHeaderTimeout:            cfg.HelloTimeout,
		IdleTimeout:                  cfg.IdleTimeout,
		MaxHeaderBytes:               maxHeader,
		DisableGeneralOptionsHandler: true,
		BaseContext: func(net.Listener) context.Context {
			return ctx
		},
	}
	if err := c.SetReadDeadline(time.Time{}); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() {
		srv.Close()
		_ = ln.Close()
	})
	defer stop()
	err := srv.Serve(ln)
	if err == net.ErrClosed || err == http.ErrServerClosed {
		return nil
	}
	return err
}

type httpDestinationKey struct{}
