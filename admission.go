package main

import (
	"net"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// Unix peers share one loopback identity for access checks and limits.
func filterIP(addr net.Addr) netip.Addr {
	if _, ok := addr.(*net.UnixAddr); ok {
		return netip.AddrFrom4([4]byte{127, 0, 0, 1})
	}
	return addressIP(addr)
}

type clientQuota struct {
	MaxConnections       int `mapstructure:"max_connections"`
	ConnectionsPerSecond int `mapstructure:"connections_per_second"`
	// Pointers distinguish an omitted prefix from an explicit /0.
	IPv4PrefixLength *int `mapstructure:"ipv4_prefix_length"`
	IPv6PrefixLength *int `mapstructure:"ipv6_prefix_length"`
}

func (q clientQuota) ipv4Bits() int {
	if q.IPv4PrefixLength == nil {
		return 32
	}
	return *q.IPv4PrefixLength
}

func (q clientQuota) ipv6Bits() int {
	if q.IPv6PrefixLength == nil {
		return 64
	}
	return *q.IPv6PrefixLength
}

type peerCount struct {
	active  int
	limiter *rate.Limiter
	last    time.Time
}

type peerLimits struct {
	mu    sync.Mutex
	peers map[netip.Prefix]*peerCount
	swept time.Time
}

func (p *peerLimits) admit(ip netip.Addr, cfg listenerConfig, now time.Time) (func(), bool) {
	if cfg.ClientACL != nil && !cfg.ClientACL.permits(ip) {
		return nil, false
	}
	quota := cfg.ClientLimits
	if quota.MaxConnections == 0 && quota.ConnectionsPerSecond == 0 {
		return nil, true
	}
	if !ip.IsValid() {
		return nil, false
	}
	ip = ip.Unmap()
	bits := quota.ipv4Bits()
	if ip.Is6() {
		bits = quota.ipv6Bits()
	}
	key := netip.PrefixFrom(ip, bits).Masked()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.peers == nil {
		p.peers = make(map[netip.Prefix]*peerCount)
	}
	if now.Sub(p.swept) >= time.Second {
		for k, v := range p.peers {
			if v.active == 0 && now.Sub(v.last) >= time.Second {
				delete(p.peers, k)
			}
		}
		p.swept = now
	}
	entry := p.peers[key]
	if entry == nil {
		if len(p.peers) >= 65536 {
			return nil, false
		}
		entry = new(peerCount)
		p.peers[key] = entry
	}
	if quota.MaxConnections > 0 && entry.active >= quota.MaxConnections {
		return nil, false
	}
	if limit := quota.ConnectionsPerSecond; limit > 0 {
		if entry.limiter == nil {
			entry.limiter = rate.NewLimiter(rate.Limit(limit), limit)
		} else if entry.limiter.Burst() != limit {
			// A reload changes the refill rate and burst without resetting spent tokens.
			entry.limiter.SetLimitAt(now, rate.Limit(limit))
			entry.limiter.SetBurstAt(now, limit)
		}
		if !entry.limiter.AllowN(now, 1) {
			return nil, false
		}
		entry.last = now
	}
	entry.active++
	return func() {
		p.mu.Lock()
		entry.active--
		if entry.active == 0 && entry.limiter == nil {
			delete(p.peers, key)
		}
		p.mu.Unlock()
	}, true
}
