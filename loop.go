package main

import (
	"fmt"
	"net"
	"net/netip"
)

// Check the resolved endpoint, including other active listeners on this service.
func (s *service) checkEndpoint(network, address string) error {
	if network == "unix" {
		s.mu.RLock()
		defer s.mu.RUnlock()
		if _, ok := s.routes["unix:"+address]; ok {
			return fmt.Errorf("upstream is a proxy listener")
		}
		return nil
	}
	end, err := netip.ParseAddrPort(address)
	if err != nil {
		return err
	}
	ip := end.Addr().Unmap().WithZone("")
	if ip.IsUnspecified() || ip.IsMulticast() {
		return fmt.Errorf("invalid upstream address %s", ip)
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, r := range s.routes {
		addr, ok := r.socket.Addr().(*net.TCPAddr)
		if !ok || addr.Port != int(end.Port()) {
			continue
		}
		bound := addr.AddrPort()
		bindIP := bound.Addr().Unmap().WithZone("")
		if bindIP == ip || bindIP.IsUnspecified() && (ip.IsLoopback() || s.localIPs[ip]) {
			return fmt.Errorf("upstream %s is a proxy listener", address)
		}
	}
	return nil
}
