package main

import (
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestClientConnectionAndRateLimits(t *testing.T) {
	zero := 0
	cfg := listenerConfig{
		ClientLimits: clientQuota{
			MaxConnections:       1,
			ConnectionsPerSecond: 2,
			IPv4PrefixLength:     &zero,
		},
	}
	ip := netip.MustParseAddr("192.0.2.8")
	var limits peerLimits
	now := time.Now()
	release, ok := limits.admit(ip, cfg, now)
	require.True(t, ok, "first denied")
	_, ok = limits.admit(netip.MustParseAddr("198.51.100.1"), cfg, now)
	require.False(t, ok, "IPv4 /0 should share one connection limit")
	release()
	release, ok = limits.admit(ip, cfg, now)
	require.True(t, ok, "second denied")
	release()
	_, ok = limits.admit(ip, cfg, now)
	require.False(t, ok, "rate")
	release, ok = limits.admit(ip, cfg, now.Add(time.Second))
	require.True(t, ok, "refill")
	release()
}

func TestClientQuotaPrefixes(t *testing.T) {
	v4, v6 := 24, 128
	for _, tc := range []struct {
		quota clientQuota
		first string
		same  string
		other string
	}{
		{
			quota: clientQuota{},
			first: "192.0.2.1",
			same:  "::ffff:192.0.2.1",
			other: "192.0.2.2",
		},
		{
			quota: clientQuota{},
			first: "2001:db8::1",
			same:  "2001:db8::2",
			other: "2001:db8:0:1::1",
		},
		{
			quota: clientQuota{IPv4PrefixLength: &v4},
			first: "192.0.2.1",
			same:  "192.0.2.254",
			other: "192.0.3.1",
		},
		{
			quota: clientQuota{IPv6PrefixLength: &v6},
			first: "2001:db8::1",
			same:  "2001:db8::1",
			other: "2001:db8::2",
		},
	} {
		var limits peerLimits
		cfg := listenerConfig{
			ClientLimits: tc.quota,
		}
		cfg.ClientLimits.MaxConnections = 1
		cfg.ClientLimits.ConnectionsPerSecond = 1
		now := time.Now()
		admit := func(addr string, want bool) func() {
			t.Helper()
			release, ok := limits.admit(netip.MustParseAddr(addr), cfg, now)
			require.Equal(t, want, ok, "%s after %s", addr, tc.first)
			return release
		}
		release := admit(tc.first, true)
		now = now.Add(time.Second)
		admit(tc.same, false)
		admit(tc.other, true)()
		release()
		admit(tc.same, true)()
		admit(tc.first, false)
		now = now.Add(time.Second)
		admit(tc.first, true)()
	}
}

func TestRateLimitSurvivesOlderConnectionClose(t *testing.T) {
	var limits peerLimits
	cfg := listenerConfig{
		ClientLimits: clientQuota{MaxConnections: 2},
	}
	ip := netip.MustParseAddr("192.0.2.1")
	now := time.Now()

	closeOld, ok := limits.admit(ip, cfg, now)
	require.True(t, ok)

	// A reload enables rate limiting while the original connection is open.
	cfg.ClientLimits.ConnectionsPerSecond = 1
	now = now.Add(time.Second)
	closeNew, ok := limits.admit(ip, cfg, now)
	require.True(t, ok)
	closeNew()
	closeOld()

	_, ok = limits.admit(ip, cfg, now)
	require.False(t, ok, "closing the old connection must not restore the burst")

	release, ok := limits.admit(ip, cfg, now.Add(time.Second))
	require.True(t, ok)
	release()
}
