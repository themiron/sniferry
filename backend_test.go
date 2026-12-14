package main

import (
	"errors"
	"net"
	"net/netip"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestBackendACL(t *testing.T) {
	acl := backendACL{
		Allow: []netip.Prefix{
			netip.MustParsePrefix("192.0.2.0/24"),
			netip.MustParsePrefix("2001:db8::/32"),
			netip.MustParsePrefix("fe80::/10"),
		},
		Deny: []netip.Prefix{
			netip.MustParsePrefix("192.0.2.9/32"),
			netip.MustParsePrefix("2001:db8:aa::/48"),
		},
	}
	for _, tc := range []struct {
		endpoint string
		allowed  bool
	}{
		{
			endpoint: "192.0.2.1:443",
			allowed:  true,
		},
		{
			endpoint: "192.0.2.9:443",
			allowed:  false,
		},
		{
			endpoint: "192.0.3.1:443",
			allowed:  false,
		},
		{
			endpoint: "[::ffff:192.0.2.9]:443",
			allowed:  false,
		},
		{
			endpoint: "[::ffff:192.0.2.1]:443",
			allowed:  true,
		},
		{
			endpoint: "[2001:db8:aa::1]:443",
			allowed:  false,
		},
		{
			endpoint: "[2001:db8:bb::1]:443",
			allowed:  true,
		},
		{
			endpoint: "[fe80::1%lo]:443",
			allowed:  true,
		},
		{
			endpoint: "host.test:443",
			allowed:  false,
		},
	} {
		err := acl.check(tc.endpoint)
		if tc.allowed {
			require.NoError(t, err, "%v", tc)
		} else {
			require.Error(t, err, "%v", tc)
		}
	}
}

func TestBackendDialTCP(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
		t.Skipf("loopback TCP unavailable: %v", err)
	}
	require.NoError(t, err)
	defer ln.Close()
	cfg := listenerConfig{
		BackendACL: &backendACL{
			Deny: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")},
		},
	}
	_, port, err := net.SplitHostPort(ln.Addr().String())
	require.NoError(t, err)
	addr := net.JoinHostPort("127.0.0.1", port)
	dest := destination{address: addr}
	conn, err := cfg.dialOrigin(t.Context(), "tcp", dest, nil, nil)
	if conn != nil {
		conn.Close()
	}
	require.Error(t, err)
	cfg.BackendACL = nil
	conn, err = cfg.dialOrigin(t.Context(), "tcp", dest, nil, nil)
	require.NoError(t, err)
	conn.Close()
}
