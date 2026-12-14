package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	pp "github.com/pires/go-proxyproto"
)

type proxyConn struct {
	net.Conn
	reader      io.Reader
	source      net.Addr
	destination net.Addr
}

func (c *proxyConn) Read(p []byte) (int, error) { return c.reader.Read(p) }
func (c *proxyConn) LocalAddr() net.Addr        { return c.destination }
func (c *proxyConn) RemoteAddr() net.Addr       { return c.source }
func (c *proxyConn) CloseWrite() error          { return closeWrite(c.Conn) }

func acceptProxy(c net.Conn, cfg listenerConfig) (net.Conn, error) {
	if len(cfg.ProxyTrustedSources) == 0 {
		return c, nil
	}
	if !containsIP(cfg.ProxyTrustedSources, filterIP(c.RemoteAddr())) {
		return nil, fmt.Errorf("untrusted PROXY peer")
	}
	r := bufio.NewReader(c)
	// The v1 parser expects the line in its buffer; TCP may split it.
	first, err := r.Peek(1)
	if err != nil {
		return nil, err
	}
	if first[0] == 'P' {
		for size := 2; size <= 107; size++ {
			line, err := r.Peek(size)
			if err != nil {
				return nil, err
			}
			if line[size-1] == '\n' {
				break
			}
			if size == 107 {
				return nil, fmt.Errorf("PROXY v1 line too long")
			}
		}
	}
	h, err := pp.Read(r)
	if err != nil {
		return nil, err
	}
	src, dst, ok := h.TCPAddrs()
	if h.Command != pp.PROXY || !ok || src == nil || dst == nil {
		return nil, fmt.Errorf("PROXY header requires TCP addresses")
	}
	return &proxyConn{
		Conn:        c,
		reader:      r,
		source:      src,
		destination: dst,
	}, nil
}

func (cfg listenerConfig) preferredNetwork(dst net.Addr) string {
	switch cfg.PreferAddressFamily {
	case "ipv4":
		return "tcp4"
	case "ipv6":
		return "tcp6"
	case "any":
		return ""
	}
	ip := addressIP(dst)
	if ip.Is4() {
		return "tcp4"
	}
	if ip.Is6() {
		return "tcp6"
	}
	return ""
}

func (cfg *listenerConfig) dialOrigin(
	ctx context.Context,
	network string,
	dest destination,
	src, dst net.Addr,
) (net.Conn, error) {
	dialCtx, cancel := context.WithTimeout(ctx, initialTimeout)
	defer cancel()
	conn, err := cfg.connectBackend(dialCtx, network, dest, src, dst)
	if err != nil {
		return nil, err
	}
	if dest.proxyVersion != 0 {
		if err := conn.SetWriteDeadline(time.Now().Add(initialTimeout)); err != nil {
			conn.Close()
			return nil, err
		}
		_, err = pp.HeaderProxyFromAddrs(byte(dest.proxyVersion), src, dst).WriteTo(conn)
		if err != nil {
			conn.Close()
			return nil, err
		}
		if err := conn.SetWriteDeadline(time.Time{}); err != nil {
			conn.Close()
			return nil, err
		}
	}
	return conn, nil
}

func (cfg *listenerConfig) connectBackend(
	ctx context.Context,
	network string,
	dest destination,
	src, dst net.Addr,
) (net.Conn, error) {
	target := dest.address
	if path, unix := strings.CutPrefix(target, "unix:"); unix {
		if cfg.guard != nil {
			if err := cfg.guard("unix", path); err != nil {
				return nil, err
			}
		}
		return (&net.Dialer{}).DialContext(ctx, "unix", path)
	}

	host, port, _ := net.SplitHostPort(target)
	hostname := network == "tcp" && net.ParseIP(host) == nil
	preferred := cfg.preferredNetwork(dst)
	var dial dialFunc
	if t := dest.tunnel; t != nil {
		forward := cfg.tcpDialer(cfg.guard)
		if t.remoteDNS(host) {
			return t.dial(ctx, forward, target)
		}
		dial = func(ctx context.Context, network, address string) (net.Conn, error) {
			if err := cfg.checkBackend(network, address); err != nil {
				return nil, err
			}
			return t.dial(ctx, forward, address)
		}
	} else {
		dial = cfg.tcpDialer(cfg.checkBackend)
	}
	if !hostname {
		return dial(ctx, network, target)
	}
	if cfg.lookups != nil || dest.tunnel != nil {
		ips, err := cfg.lookup(ctx, host, addressIP(src))
		if err != nil {
			return nil, err
		}
		return dialResolved(ctx, dial, ips, port, preferred)
	}
	if cfg.Resolver != nil {
		target = absoluteDNS(target)
	}
	if preferred == "" {
		return dial(ctx, network, target)
	}
	attempt, finish := dialAttempt(ctx, 2)
	conn, err := dial(attempt, preferred, target)
	finish()
	if err == nil || ctx.Err() != nil {
		return conn, err
	}
	fallback := "tcp6"
	if preferred == "tcp6" {
		fallback = "tcp4"
	}
	return dial(ctx, fallback, target)
}

func dialResolved(ctx context.Context, dial dialFunc, ips []netip.Addr, port, preferred string) (net.Conn, error) {
	if preferred != "" && len(ips) > 1 {
		// Cache entries are shared by clients of both families.
		ips = slices.Clone(ips)
		slices.SortStableFunc(ips, func(a, b netip.Addr) int {
			if a.Is4() == b.Is4() {
				return 0
			}
			if a.Is4() == (preferred == "tcp4") {
				return -1
			}
			return 1
		})
	}
	var lastErr error
	for i, ip := range ips {
		address := net.JoinHostPort(ip.String(), port)
		attempt, finish := dialAttempt(ctx, len(ips)-i)
		conn, err := dial(attempt, "tcp", address)
		finish()
		if err == nil || ctx.Err() != nil {
			return conn, err
		}
		lastErr = err
	}
	return nil, lastErr
}

func closeWrite(c net.Conn) error {
	if w, ok := c.(interface{ CloseWrite() error }); ok {
		return w.CloseWrite()
	}
	return io.ErrClosedPipe
}

type activeConn struct {
	net.Conn
	touch func()
}

func (c activeConn) Read(p []byte) (int, error) {
	n, e := c.Conn.Read(p)
	if n > 0 {
		c.touch()
	}
	return n, e
}

func (c activeConn) Write(p []byte) (int, error) {
	n, e := c.Conn.Write(p)
	if n > 0 {
		c.touch()
	}
	return n, e
}

func (c activeConn) CloseWrite() error { return closeWrite(c.Conn) }

func relay(a, b net.Conn, idle time.Duration) {
	if idle > 0 {
		left, right := a, b
		var mu sync.Mutex
		touch := func() {
			mu.Lock()
			defer mu.Unlock()
			d := time.Now().Add(idle)
			_ = left.SetDeadline(d)
			_ = right.SetDeadline(d)
		}
		touch()
		a, b = activeConn{
			Conn:  a,
			touch: touch,
		}, activeConn{
			Conn:  b,
			touch: touch,
		}
	}
	done := make(chan struct{})
	go func() {
		copyStream(b, a)
		close(done)
	}()
	copyStream(a, b)
	<-done
}
