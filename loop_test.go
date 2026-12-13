package main

import (
	"net"
	"testing"

	"github.com/stretchr/testify/require"
)

type boundTestListener struct {
	net.Listener
	address *net.TCPAddr
}

func (l boundTestListener) Addr() net.Addr { return l.address }

func TestLoopCheck(t *testing.T) {
	s := newService(t.Context())
	defer s.close()
	cfg := []listenerConfig{
		{Listen: ":443"},
		{Listen: "192.0.2.10:8443"},
	}
	listen := func(network, addr string) (net.Listener, error) {
		address, err := net.ResolveTCPAddr(network, addr)
		if err != nil {
			return nil, err
		}
		if address.IP == nil {
			address.IP = net.IPv4zero
		}
		return boundTestListener{
			Listener: newListener(t),
			address:  address,
		}, nil
	}
	err := s.apply(cfg, listen)
	require.NoError(t, err)

	for _, tc := range []struct {
		network string
		address string
		allowed bool
	}{
		{
			network: "tcp4",
			address: "192.0.2.10:8443",
			allowed: false,
		},
		{
			network: "tcp4",
			address: "192.0.2.10:8080",
			allowed: true,
		},
		{
			network: "tcp4",
			address: "192.0.2.11:443",
			allowed: true,
		},
		{
			network: "tcp4",
			address: "127.0.0.2:443",
			allowed: false,
		},
	} {
		err := s.checkEndpoint(tc.network, tc.address)
		if tc.allowed {
			require.NoError(t, err, "%v", tc)
		} else {
			require.Error(t, err, "%v", tc)
		}
	}
}
