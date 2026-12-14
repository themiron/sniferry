package main

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/golang-lru/v2/simplelru"
)

type cacheEntry struct {
	ips   []netip.Addr
	until time.Time
}

type lookupState struct {
	mu      sync.Mutex
	cache   *simplelru.LRU[string, cacheEntry]
	active  int
	perPeer map[netip.Addr]int
}

func (cfg *listenerConfig) lookup(ctx context.Context, host string, peer netip.Addr) ([]netip.Addr, error) {
	name := strings.TrimSuffix(host, ".") + "."
	resolve := func() ([]netip.Addr, error) {
		ips, err := cfg.dns.LookupNetIP(ctx, "ip", name)
		if err != nil {
			return nil, err
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("no addresses for %s", host)
		}
		for i := range ips {
			ips[i] = ips[i].Unmap()
		}
		return ips, nil
	}

	s, r := cfg.lookups, cfg.Resolver
	if s == nil {
		return resolve()
	}
	s.mu.Lock()
	if s.cache != nil {
		if hit, ok := s.cache.Get(host); ok && time.Now().Before(hit.until) {
			s.mu.Unlock()
			return hit.ips, nil
		}
	}
	if (r.MaxQueries > 0 && s.active >= r.MaxQueries) || (r.MaxPerIP > 0 && s.perPeer[peer] >= r.MaxPerIP) {
		s.mu.Unlock()
		return nil, fmt.Errorf("resolver query limit reached")
	}
	s.active++
	if s.perPeer == nil {
		s.perPeer = make(map[netip.Addr]int)
	}
	s.perPeer[peer]++
	s.mu.Unlock()

	ips, err := resolve()

	s.mu.Lock()
	defer s.mu.Unlock()
	s.active--
	s.perPeer[peer]--
	if s.perPeer[peer] == 0 {
		delete(s.perPeer, peer)
	}
	if err != nil {
		return nil, err
	}
	if r.CacheTTL > 0 {
		if s.cache == nil {
			s.cache, err = simplelru.NewLRU[string, cacheEntry](4096, nil)
			if err != nil {
				return nil, err
			}
		}
		s.cache.Add(host, cacheEntry{
			ips:   ips,
			until: time.Now().Add(r.CacheTTL),
		})
	}
	return ips, nil
}
