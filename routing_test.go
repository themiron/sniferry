package main

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDomainRules(t *testing.T) {
	cfg := listenerConfig{
		Listen:       ":443",
		AllowedHosts: []string{"*.Example.TEST.", "single.test"},
	}
	err := cfg.validate()
	require.NoError(t, err)

	for host, want := range map[string]bool{
		"example.test": false, "badexample.test": false, "a.b.example.test": true,
		"a.example.test.other": false, "single.test": true, "a.single.test": false,
	} {
		allowed := cfg.allows(host)
		require.Equal(t, want, allowed, host)
	}
}

func TestRegexRouteMatchesWholeName(t *testing.T) {
	cfg := listenerConfig{
		Routes: []hostRoute{
			{
				Match:   `~api[0-9]+\.test`,
				Backend: "a.test:80",
			},
		},
	}
	err := cfg.validateRoutes()
	require.NoError(t, err)

	dest, err := cfg.target("api1.test")
	require.NoError(t, err)
	require.Equal(t, "a.test:80", dest.address)
	_, err = cfg.target("not-api1.test")
	require.Error(t, err)
}

func TestRouteProxyVersionOverride(t *testing.T) {
	v1, off := 1, 0
	cfg := validatedListener(t, listenerConfig{
		Listen:    ":443",
		SendProxy: 2,
		Routes: []hostRoute{
			{
				Match:   "app.test",
				Backend: "origin.test",
			},
			{
				Match:     "legacy.test",
				Backend:   "192.0.2.20:9000",
				SendProxy: &v1,
			},
			{
				Match:     "local.test",
				Backend:   "unix:/tmp/web.sock",
				SendProxy: &off,
			},
		},
	})
	for host, want := range map[string]destination{
		"app.test": {
			address:      "origin.test:443",
			proxyVersion: 2,
		},
		"legacy.test": {
			address:      "192.0.2.20:9000",
			proxyVersion: 1,
		},
		"local.test": {
			address:      "unix:/tmp/web.sock",
			proxyVersion: 0,
		},
	} {
		got, err := cfg.target(host)
		require.NoError(t, err, host)
		require.Equal(t, want, got, host)
	}
}

func TestInternationalHostnames(t *testing.T) {
	cfg := validatedListener(t, listenerConfig{
		Listen:       ":443",
		AllowedHosts: []string{"BÜCHER.example.:443", "*.bücher.example"},
		Routes: []hostRoute{
			{
				Match:   "*.bücher.test",
				Backend: "bücher.example:8443",
			},
			{
				Match:   "bücher.test",
				Backend: "bücher.example",
			},
		},
	})

	for host, want := range map[string]string{
		"xn--bcher-kva.example":   "xn--bcher-kva.example:443",
		"a.xn--bcher-kva.example": "a.xn--bcher-kva.example:443",
		"xn--bcher-kva.test":      "xn--bcher-kva.example:443",
		"a.xn--bcher-kva.test":    "xn--bcher-kva.example:8443",
	} {
		dest, err := cfg.target(host)
		require.NoError(t, err, host)
		require.Equal(t, want, dest.address, host)
	}
}

func TestHostnameRules(t *testing.T) {
	cfg := validatedListener(t, listenerConfig{
		Listen:       ":443",
		AllowedHosts: []string{"XN--BCHER-KVA.example."},
	})
	allowed := cfg.allows("xn--bcher-kva.example")
	require.True(t, allowed)

	for _, host := range []string{
		"１２７.０.０.１", "xn--.example", "ab--cd.example", "bad-.example",
		"bad_name.example", "a..example", "example..", strings.Repeat("a", 64) + ".example",
	} {
		listener := listenerConfig{
			Listen:       ":443",
			AllowedHosts: []string{host},
		}
		err := listener.validate()
		require.Error(t, err, host)
	}
}

func TestInvalidTunnel(t *testing.T) {
	for _, raw := range []string{
		"ftp://proxy.test:443",
		"socks5://proxy.test",
		"http://proxy.test:0",
		"socks5://proxy.test:1080/path",
		"http://user:secret@proxy.test:bad",
		"http://:80",
	} {
		cfg := listenerConfig{
			Routes: []hostRoute{
				{
					Match:   "*",
					Backend: "*:*",
					Tunnel:  raw,
				},
			},
		}
		err := cfg.validateRoutes()
		require.Error(t, err)
		message := err.Error()
		require.NotContains(t, message, "secret")
	}
}
