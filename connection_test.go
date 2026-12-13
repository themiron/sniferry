package main

import (
	"context"
	"io"
	"net"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

func TestRelayIdleTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, left := net.Pipe()
		right, origin := net.Pipe()
		defer client.Close()
		defer origin.Close()
		done := make(chan struct{})
		go func() {
			relay(left, right, time.Minute)
			close(done)
		}()
		for range 6 {
			go func() {
				_, _ = client.Write([]byte{1})
			}()
			err := origin.SetReadDeadline(time.Now().Add(time.Second))
			require.NoError(t, err)
			var b [1]byte
			_, err = io.ReadFull(origin, b[:])
			require.NoError(t, err)
			time.Sleep(15 * time.Second)
		}
		select {
		case <-done:
		case <-time.After(time.Minute):
			t.Fatal("idle relay still running")
		}
	})
}

// Simulate a dual-stack origin with IPv4 first when the caller has no preference.
func originDialer(unavailable string) dialFunc {
	return func(_ context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		if host == "origin.test" {
			host = "192.0.2.88"
			if network == "tcp6" || network == "tcp" && host == unavailable {
				host = "2001:db8::88"
			}
		}
		if host == unavailable {
			return nil, net.ErrClosed
		}
		endpoint, err := netip.ParseAddrPort(net.JoinHostPort(host, port))
		if err != nil {
			return nil, err
		}
		a, b := net.Pipe()
		b.Close()
		return endpointConn{
			Conn:   a,
			remote: net.TCPAddrFromAddrPort(endpoint),
		}, nil
	}
}

func TestAddressFamilyPreference(t *testing.T) {
	const ipv4 = "192.0.2.88"
	const ipv6 = "2001:db8::88"
	v4 := &net.TCPAddr{
		IP: net.ParseIP("192.0.2.1"),
	}
	v6 := &net.TCPAddr{
		IP: net.ParseIP("2001:db8::1"),
	}
	for _, tc := range []struct {
		name        string
		mode        string
		dst         net.Addr
		unavailable string
		want        string
	}{
		{
			name: "default",
			dst:  v4,
			want: ipv4,
		},
		{
			name: "original IPv6",
			mode: "auto",
			dst:  v6,
			want: ipv6,
		},
		{
			name: "Unix uses resolver order",
			mode: "auto",
			dst:  &net.UnixAddr{},
			want: ipv4,
		},
		{
			name: "prefer IPv4",
			mode: "ipv4",
			dst:  v6,
			want: ipv4,
		},
		{
			name: "prefer IPv6",
			mode: "ipv6",
			dst:  v4,
			want: ipv6,
		},
		{
			name:        "IPv4 unavailable",
			mode:        "ipv4",
			dst:         v4,
			unavailable: ipv4,
			want:        ipv6,
		},
		{
			name:        "IPv6 unavailable",
			mode:        "auto",
			dst:         v6,
			unavailable: ipv6,
			want:        ipv4,
		},
		{
			name: "any uses resolver order",
			mode: "any",
			dst:  v6,
			want: ipv4,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := listenerConfig{
				PreferAddressFamily: tc.mode,
				dial:                originDialer(tc.unavailable),
			}
			assertOrigin(t, cfg, tc.dst, "origin.test", tc.want)
		})
	}
}

func TestExplicitBackendAddress(t *testing.T) {
	cfg := listenerConfig{
		dial: originDialer(""),
	}
	assertOrigin(t, cfg, &net.TCPAddr{
		IP: net.IPv4(192, 0, 2, 1),
	}, "2001:db8::2", "2001:db8::2")
	assertOrigin(t, cfg, &net.TCPAddr{
		IP: net.ParseIP("2001:db8::1"),
	}, "192.0.2.2", "192.0.2.2")
}

func assertOrigin(t *testing.T, cfg listenerConfig, dst net.Addr, host, wantIP string) {
	t.Helper()
	dest := destination{
		address: net.JoinHostPort(host, "80"),
	}
	conn, err := cfg.dialOrigin(t.Context(), "tcp", dest, nil, dst)
	require.NoError(t, err)
	defer conn.Close()
	want := net.JoinHostPort(wantIP, "80")
	got := conn.RemoteAddr().String()
	require.Equal(t, want, got)
}

func TestCachedAddressFamilyPreference(t *testing.T) {
	cfg := validatedListener(t, listenerConfig{
		Listen:       ":80",
		AllowedHosts: []string{"*"},
		Resolver: &resolverConfig{
			CacheTTL: time.Minute,
		},
	})
	cfg.dns = &net.Resolver{
		PreferGo: true,
		Dial:     testDNSDial,
	}
	cfg.dial = originDialer("")
	for _, ip := range []string{"2001:db8::88", "192.0.2.88", "2001:db8::88"} {
		assertOrigin(t, cfg, &net.TCPAddr{IP: net.ParseIP(ip)}, "origin.test", ip)
	}
}
