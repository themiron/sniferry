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

// net.Dialer invokes Control for each resolved IP endpoint, before connect.
// Checking that endpoint keeps DNS selection, retries and dual-stack racing
// within one dial operation.
func (acl *backendACL) control(_, address string, _ syscall.RawConn) error {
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

func (cfg listenerConfig) newDialer() *net.Dialer {
	dialer := &net.Dialer{
		Timeout:  initialTimeout,
		Resolver: cfg.dns,
	}
	dialer.Control = func(n, a string, c syscall.RawConn) error {
		if cfg.BackendACL != nil {
			if err := cfg.BackendACL.control(n, a, c); err != nil {
				return err
			}
		}
		if cfg.guard != nil {
			return cfg.guard(n, a)
		}
		return nil
	}
	return dialer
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
