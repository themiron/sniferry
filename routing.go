package main

import (
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

type hostRoute struct {
	SendProxy *int `mapstructure:"send_proxy"`
	Match     string
	Backend   string
	Tunnel    string
	tunnel    *routeTunnel
	pattern   *regexp.Regexp
}

func (l *listenerConfig) validateRoutes() error {
	// Each listener owns its tunnel sessions. Its port policies share them.
	l.Routes = slices.Clone(l.Routes)
	for i := range l.Routes {
		r := &l.Routes[i]
		if err := r.compile(); err != nil {
			return err
		}
		if r.SendProxy != nil && (*r.SendProxy < 0 || *r.SendProxy > 2) {
			return fmt.Errorf("invalid send_proxy on route %q", r.Match)
		}
		backend, ok := canonicalTarget(r.Backend)
		if !ok {
			return fmt.Errorf("invalid backend %q for route %q", r.Backend, r.Match)
		}
		r.Backend = backend
		r.tunnel = nil
		if r.Tunnel == "" {
			continue
		}
		if strings.HasPrefix(backend, "unix:") {
			return fmt.Errorf("tunnel requires a TCP backend on route %q", r.Match)
		}
		tunnel, err := parseTunnelURL(r.Tunnel)
		if err != nil {
			return fmt.Errorf("invalid tunnel on route %q: %w", r.Match, err)
		}
		host, _, _ := net.SplitHostPort(backend)
		if tunnel.remoteDNS(host) && l.BackendACL != nil {
			return fmt.Errorf("socks5h cannot enforce backend_acl for hostname destinations on route %q", r.Match)
		}
		r.tunnel = tunnel
	}
	return nil
}

// compile anchors the complete hostname for glob and RE2 matches alike.
func (r *hostRoute) compile() error {
	var pattern string
	if expr, ok := strings.CutPrefix(r.Match, "~"); ok && expr != "" {
		pattern = expr
	} else if r.Match == "*" {
		pattern = ".+"
	} else {
		name, wildcard := strings.CutPrefix(r.Match, "*.")
		name, ok := canonicalHost(name)
		if !ok {
			return fmt.Errorf("invalid route match %q", r.Match)
		}
		pattern = regexp.QuoteMeta(name)
		if wildcard {
			pattern = ".+\\." + pattern
		}
	}
	var err error
	r.pattern, err = regexp.Compile("^(?i:" + pattern + ")$")
	return err
}

func splitTarget(target string) (string, string, error) {
	if !strings.Contains(target, ":") || net.ParseIP(target) != nil {
		return target, "*", nil
	}
	return net.SplitHostPort(target)
}

func canonicalTarget(target string) (string, bool) {
	if path, ok := strings.CutPrefix(target, "unix:"); ok {
		return target, filepath.IsAbs(path)
	}
	host, port, err := splitTarget(target)
	if err != nil || (port != "*" && !validPort(port)) {
		return "", false
	}
	if host != "*" && net.ParseIP(host) == nil {
		var ok bool
		host, ok = canonicalHost(host)
		if !ok {
			return "", false
		}
	}
	return net.JoinHostPort(host, port), true
}

// An asterisk in the host takes the requested name. In the port it takes
// the original destination port.
func (cfg listenerConfig) expandTarget(target, requestedHost string) string {
	if strings.HasPrefix(target, "unix:") {
		return target
	}
	host, port, _ := net.SplitHostPort(target) // Normalized by canonicalTarget.
	if host == "*" {
		host = requestedHost
	}
	if port == "*" {
		port = cfg.originalPort
	}
	return net.JoinHostPort(host, port)
}

type destination struct {
	address      string
	proxyVersion int
	tunnel       *routeTunnel
}

func (cfg listenerConfig) target(host string) (destination, error) {
	if host != "" {
		for _, r := range cfg.Routes {
			if !r.pattern.MatchString(host) {
				continue
			}
			version := cfg.SendProxy
			if r.SendProxy != nil {
				version = *r.SendProxy
			}
			return destination{
				address:      cfg.expandTarget(r.Backend, host),
				proxyVersion: version,
				tunnel:       r.tunnel,
			}, nil
		}
		if cfg.allows(host) {
			return destination{
				address:      net.JoinHostPort(host, cfg.originalPort),
				proxyVersion: cfg.SendProxy,
			}, nil
		}
	}
	return destination{}, fmt.Errorf("host %q denied", host)
}

func addressIP(addr net.Addr) netip.Addr {
	if a, ok := addr.(*net.TCPAddr); ok {
		return a.AddrPort().Addr().Unmap()
	}
	return netip.Addr{}
}
