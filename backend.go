package main

import (
	"fmt"
	"net"
	"net/netip"
	"syscall"
)

type backendACL struct {
	Allow []netip.Prefix
	Deny  []netip.Prefix
}

func (acl *backendACL) validate() error {
	if len(acl.Allow)+len(acl.Deny) == 0 || (acl.Allow != nil && len(acl.Allow) == 0) {
		return fmt.Errorf("address policy requires nonempty CIDR rules")
	}
	for _, list := range [][]netip.Prefix{acl.Allow, acl.Deny} {
		for _, prefix := range list {
			if !prefix.IsValid() || prefix.Addr().Is4In6() {
				return fmt.Errorf("invalid policy network %v, use native IPv4 or IPv6 CIDRs", prefix)
			}
		}
	}
	return nil
}

func (acl *backendACL) check(address string) error {
	endpoint, err := netip.ParseAddrPort(address)
	if err != nil {
		return err
	}
	ip := endpoint.Addr().Unmap().WithZone("")
	if !acl.permits(ip) {
		return fmt.Errorf("backend_acl denied %s", ip)
	}
	return nil
}

func containsIP(networks []netip.Prefix, ip netip.Addr) bool {
	for _, network := range networks {
		if network.Contains(ip) {
			return true
		}
	}
	return false
}

// Control sees each resolved address before net.Dialer attempts a connection.
// Direct dials enforce the backend ACL. Proxy dials only check for loops.
func (cfg *listenerConfig) tcpDialer(check func(string, string) error) dialFunc {
	if cfg.dial != nil {
		return cfg.dial
	}
	d := &net.Dialer{
		Timeout:  initialTimeout,
		Resolver: cfg.dns,
	}
	if check != nil {
		d.Control = func(network, address string, _ syscall.RawConn) error {
			return check(network, address)
		}
	}
	return d.DialContext
}

func (cfg *listenerConfig) checkBackend(network, address string) error {
	if cfg.BackendACL != nil {
		if err := cfg.BackendACL.check(address); err != nil {
			return err
		}
	}
	if cfg.guard != nil {
		return cfg.guard(network, address)
	}
	return nil
}

func (acl *backendACL) permits(ip netip.Addr) bool {
	if !ip.IsValid() || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	if containsIP(acl.Deny, ip) {
		return false
	}
	return len(acl.Allow) == 0 || containsIP(acl.Allow, ip)
}
