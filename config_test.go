package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func loadTestConfig(t *testing.T, yaml string) ([]listenerConfig, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	err := os.WriteFile(path, []byte(yaml), 0600)
	require.NoError(t, err)
	return loadConfig(path)
}

func TestConfigDecoding(t *testing.T) {
	listeners, err := loadTestConfig(t, `max_connections: 20
tables:
  origins:
    - match: "*.example.test"
      backend: "*:9443"
listeners:
  - listen: [":80", ":8080"]
    protocol: http
    allowed_hosts: ["*:80", "*:8080"]
    client_limits: {ipv4_prefix_length: 0}
    resolver: {cache_ttl: 1m}
  - listen: ":443"
    protocol: tls, http
    table: origins
  - listen: ":9443"
    protocol: [proxy, tls, http]
    table: origins
    routes:
      - match: api.example.test
        backend: "unix:/tmp/origin.sock"
        send_proxy: 2
`)
	require.NoError(t, err)
	byAddress := make(map[string]listenerConfig)
	for _, cfg := range listeners {
		require.Equal(t, 20, cfg.globalLimit, cfg.Listen)
		byAddress[cfg.Listen] = cfg
	}

	allHosts := []string{"*"}
	for _, addr := range []string{":80", ":8080"} {
		cfg := byAddress[addr]
		require.Equal(t, "http", cfg.protocol, addr)
		require.Equal(t, allHosts, cfg.AllowedHosts, addr)
		require.NotNil(t, cfg.Resolver, addr)
		require.Equal(t, time.Minute, cfg.Resolver.CacheTTL, addr)
		require.NotNil(t, cfg.ClientLimits.IPv4PrefixLength, addr)
		prefixLength := *cfg.ClientLimits.IPv4PrefixLength
		require.Zero(t, prefixLength, addr)
	}
	for _, addr := range []string{":443", ":9443"} {
		cfg := byAddress[addr]
		require.Equal(t, "tls", cfg.protocol, addr)
		require.Equal(t, "http", cfg.plainHTTP, addr)
		require.NotEmpty(t, cfg.Routes, addr)
		shared := cfg.Routes[len(cfg.Routes)-1]
		require.Equal(t, "*:9443", shared.Backend, addr)
	}
	proxy := byAddress[":9443"]
	require.Len(t, proxy.Routes, 2)
	inline := proxy.Routes[0]
	require.Equal(t, "unix:/tmp/origin.sock", inline.Backend)
	require.NotNil(t, inline.SendProxy)
	version := *inline.SendProxy
	require.Equal(t, 2, version)

	localhost := []netip.Prefix{
		netip.MustParsePrefix("127.0.0.1/32"),
		netip.MustParsePrefix("::1/128"),
	}
	require.ElementsMatch(t, localhost, proxy.ProxyTrustedSources)
}

func TestProxySourceOverride(t *testing.T) {
	listeners, err := loadTestConfig(t, `listeners:
  - listen: ":443"
    protocol: [proxy, tls]
    proxy_trusted_sources: "192.0.2.0/24"
    allowed_hosts: ["*"]
`)
	require.NoError(t, err)
	require.Len(t, listeners, 1)
	want := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	got := listeners[0].ProxyTrustedSources
	require.Equal(t, want, got)
}

func TestUnixMode(t *testing.T) {
	const base = `listeners:
  - listen: unix:/tmp/proxy.sock
    allowed_hosts: ["*"]
    unix_mode: `
	listeners, err := loadTestConfig(t, base+`"0600"`)
	require.NoError(t, err)
	require.Len(t, listeners, 1)
	mode := listeners[0].socketMode
	require.Equal(t, os.FileMode(0o600), mode)

	for _, invalid := range []string{`"0680"`, `"1660"`, `""`, "0600"} {
		_, err := loadTestConfig(t, base+invalid)
		require.Error(t, err, invalid)
	}
}

func TestSharedSocketConflicts(t *testing.T) {
	const base = `listeners:
  - listen: unix:/tmp/proxy.sock
    protocol: [proxy, http]
    proxy_trusted_sources: localhost
    allowed_hosts: ["*:80"]
  - listen: unix:/tmp/proxy.sock
    protocol: [proxy, tls]
`
	_, err := loadTestConfig(t, base+`    unix_mode: "0600"
    proxy_trusted_sources: localhost
    allowed_hosts: ["*:443"]
`)
	require.Error(t, err)

	for _, tc := range []struct {
		name    string
		trusted string
		host    string
	}{
		{
			name:    "duplicate port",
			trusted: "localhost",
			host:    "*:80",
		},
		{
			name:    "unqualified host",
			trusted: "localhost",
			host:    "*",
		},
		{
			name:    "different peers",
			trusted: "192.0.2.1/32",
			host:    "*:443",
		},
		{
			name:    "invalid port",
			trusted: "localhost",
			host:    "*:65536",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			yaml := base + fmt.Sprintf("    proxy_trusted_sources: %s\n    allowed_hosts: [%q]\n", tc.trusted, tc.host)
			_, err := loadTestConfig(t, yaml)
			require.Error(t, err)
		})
	}
}

func TestInactiveListenerOptions(t *testing.T) {
	listeners, err := loadTestConfig(t, `listeners:
  - listen: [":8443", "unix:/tmp/direct.sock"]
    protocol: tls
    proxy_trusted_sources: localhost
    unix_mode: "0600"
    allowed_hosts: ["*"]
  - listen: "unix:/tmp/http.sock"
    protocol: http
    tcp_fast_open: true
    reuse_port: true
    allowed_hosts: ["*"]
`)
	require.NoError(t, err)
	require.Len(t, listeners, 3)
	for _, cfg := range listeners {
		require.Empty(t, cfg.ProxyTrustedSources)
	}

	tcp, unix, web := listeners[0], listeners[1], listeners[2]
	dest, err := tcp.target("example.test")
	require.NoError(t, err)
	require.Equal(t, "example.test:8443", dest.address)
	require.Equal(t, os.FileMode(0o600), unix.socketMode)
	require.False(t, web.FastOpen)
	require.False(t, web.ReusePort)
}

func TestInvalidListenerSettings(t *testing.T) {
	const base = `listeners:
  - listen: ":443"
    allowed_hosts: ["*"]
    `
	for _, tc := range []struct {
		name   string
		fields string
	}{
		{
			name:   "empty protocols",
			fields: "protocol: []",
		},
		{
			name:   "trailing comma",
			fields: "protocol: tls,",
		},
		{
			name:   "duplicate protocol",
			fields: "protocol: [tls, tls]",
		},
		{
			name:   "unknown protocol",
			fields: "protocol: [tls, udp]",
		},
		{
			name:   "invalid protocol type",
			fields: "protocol: [tls, 123]",
		},
		{
			name:   "empty proxy trust list",
			fields: "protocol: proxy, tls\n    proxy_trusted_sources: []",
		},
		{
			name:   "proxy alone",
			fields: "protocol: proxy\n    proxy_trusted_sources: localhost",
		},
		{
			name:   "invalid proxy CIDR",
			fields: "protocol: proxy, tls\n    proxy_trusted_sources: bad",
		},
		{
			name:   "invalid outgoing version",
			fields: "send_proxy: 3",
		},
		{
			name:   "negative connection limit",
			fields: "max_connections: -1",
		},
		{
			name:   "negative client limit",
			fields: "client_limits: {max_connections: -1}",
		},
		{
			name:   "negative client rate",
			fields: "client_limits: {connections_per_second: -1}",
		},
		{
			name:   "negative prefix",
			fields: "client_limits: {ipv4_prefix_length: -1}",
		},
		{
			name:   "IPv4 prefix",
			fields: "client_limits: {ipv4_prefix_length: 33}",
		},
		{
			name:   "IPv6 prefix",
			fields: "client_limits: {ipv6_prefix_length: 129}",
		},
		{
			name:   "bad CIDR",
			fields: "backend_acl: {allow: [bad-cidr]}",
		},
		{
			name:   "empty ACL",
			fields: "backend_acl: {allow: []}",
		},
		{
			name:   "null ACL entry",
			fields: "backend_acl: {allow: [null]}",
		},
		{
			name:   "mapped IPv6 CIDR",
			fields: "backend_acl: {deny: ['::ffff:192.0.2.0/120']}",
		},
		{
			name:   "invalid backend port",
			fields: "routes: [{match: exact.test, backend: '*:invalid'}]",
		},
		{
			name:   "unknown route key",
			fields: "routes: [{match: exact.test, backend: '*', backends: ['*:443']}]",
		},
		{
			name:   "unknown listener key",
			fields: "alow: ['*']",
		},
		{
			name:   "unknown client key",
			fields: "client_limits: {connections: 20}",
		},
		{
			name:   "invalid address preference",
			fields: "prefer_address_family: bogus",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadTestConfig(t, base+tc.fields)
			require.Error(t, err)
		})
	}
}

func TestInvalidHostRules(t *testing.T) {
	for _, hosts := range []string{"[]", "['*test']", "[127.0.0.1]"} {
		_, err := loadTestConfig(t, "listeners:\n  - listen: ':443'\n    allowed_hosts: "+hosts)
		require.Error(t, err)
	}
}

func TestDuplicateDirectListener(t *testing.T) {
	_, err := loadTestConfig(t, `listeners:
  - {listen: ":443", protocol: [tls, http], allowed_hosts: ["*"]}
  - {listen: ":443", protocol: tls, allowed_hosts: ["*"]}
`)
	require.Error(t, err)
}

func TestReloadFromFile(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	path := filepath.Join(t.TempDir(), "proxy.yaml")
	write := func(address string) {
		t.Helper()
		yaml := fmt.Sprintf(`listeners:
  - listen: %q
    allowed_hosts: ["*"]
`, address)
		err := os.WriteFile(path, []byte(yaml), 0600)
		require.NoError(t, err)
	}
	first, second := newListener(t), newListener(t)
	listeners := map[string]net.Listener{":8443": first, ":9443": second}
	write(":8443")
	reload := make(chan os.Signal)
	done := make(chan error, 1)
	go func() {
		done <- serve(ctx, path, reload, func(_, addr string) (net.Listener, error) {
			return listeners[addr], nil
		})
	}()
	conn, err := first.connect(ctx)
	require.NoError(t, err)
	defer conn.Close()
	write(":9443")
	select {
	case reload <- syscall.SIGHUP:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	newConn, err := second.connect(ctx)
	require.NoError(t, err)
	defer newConn.Close()
	select {
	case <-first.ctx.Done():
	case <-ctx.Done():
		t.Fatal("old listener still open")
	}
	cancel()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatal("shutdown stalled with open connections")
	}
}
