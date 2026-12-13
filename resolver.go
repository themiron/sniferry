package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"time"
)

type dnsEndpoint struct {
	Address    string
	ServerName string `mapstructure:"tls_server_name"`
}

type resolverConfig struct {
	Address    string
	ServerName string `mapstructure:"tls_server_name"`
	CAFile     string `mapstructure:"ca_file"`
	Servers    []dnsEndpoint
	CacheTTL   time.Duration `mapstructure:"cache_ttl"`
	MaxQueries int           `mapstructure:"max_queries"`
	MaxPerIP   int           `mapstructure:"max_queries_per_ip"`
}

func (r resolverConfig) build() (*net.Resolver, error) {
	d := &net.Dialer{
		Timeout: initialTimeout,
	}
	return r.buildWithDial(d.DialContext)
}

func (r resolverConfig) buildWithDial(dial dialFunc) (*net.Resolver, error) {
	if r.CacheTTL < 0 || r.MaxQueries < 0 || r.MaxPerIP < 0 {
		return nil, fmt.Errorf("resolver limits must be nonnegative")
	}
	servers := slices.Clone(r.Servers)
	if r.Address != "" || r.ServerName != "" {
		if len(servers) > 0 {
			return nil, fmt.Errorf("set resolver.address or resolver.servers")
		}
		servers = []dnsEndpoint{
			{
				Address:    r.Address,
				ServerName: r.ServerName,
			},
		}
	}
	if r.CAFile != "" && (len(servers) == 0 || servers[0].ServerName == "") {
		return nil, fmt.Errorf("resolver.ca_file requires encrypted DNS")
	}
	if len(servers) == 0 {
		return net.DefaultResolver, nil
	}
	secure := servers[0].ServerName != ""
	for i, s := range servers {
		ap, err := netip.ParseAddrPort(s.Address)
		if err != nil || ap.Port() == 0 {
			return nil, fmt.Errorf("resolver requires a numeric IP and port")
		}
		if (s.ServerName != "") != secure {
			return nil, fmt.Errorf("resolver.servers must use the same transport security")
		}
		if secure {
			name, ok := canonicalHost(s.ServerName)
			if !ok {
				return nil, fmt.Errorf("invalid resolver TLS name")
			}
			servers[i].ServerName = name
		}
	}
	var roots *x509.CertPool
	if r.CAFile != "" {
		p, err := os.ReadFile(r.CAFile)
		if err != nil {
			return nil, err
		}
		roots = x509.NewCertPool()
		if !roots.AppendCertsFromPEM(p) {
			return nil, fmt.Errorf("resolver.ca_file contains no certificates")
		}
	}
	var next atomic.Uint64
	resolver := &net.Resolver{PreferGo: true}
	resolver.Dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
		start := int((next.Add(1) - 1) % uint64(len(servers)))
		var err error
		for i := range servers {
			s := servers[(start+i)%len(servers)]
			attempt, finish := dialAttempt(ctx, len(servers)-i)
			var c net.Conn
			transport := network
			if secure {
				transport = "tcp"
			}
			c, err = dial(attempt, transport, s.Address)
			if err == nil && secure {
				wrapped := tls.Client(c, &tls.Config{
					ServerName: s.ServerName,
					RootCAs:    roots,
					MinVersion: tls.VersionTLS12,
				})
				err = wrapped.HandshakeContext(attempt)
				if err != nil {
					c.Close()
				} else {
					c = wrapped
				}
			}
			finish()
			if err == nil {
				return c, nil
			}
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
		}
		return nil, err
	}
	return resolver, nil
}

func absoluteDNS(address string) string {
	name, port, err := net.SplitHostPort(address)
	if err != nil || net.ParseIP(name) != nil || strings.HasSuffix(name, ".") {
		return address
	}
	return net.JoinHostPort(name+".", port)
}

func dialAttempt(ctx context.Context, remaining int) (context.Context, context.CancelFunc) {
	if deadline, ok := ctx.Deadline(); ok && remaining > 1 {
		return context.WithTimeout(ctx, time.Until(deadline)/time.Duration(remaining))
	}
	return context.WithTimeout(ctx, initialTimeout)
}
