package main

import (
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"regexp"
	"strings"
)

type hostRoute struct {
	SendProxy *int `mapstructure:"send_proxy"`
	Match     string
	Backend   string
	pattern   *regexp.Regexp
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
