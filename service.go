package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// A binding survives policy changes while the listen address is in use.
type binding struct {
	net.Listener
	active atomic.Int64
	peers  peerLimits
}

type route struct {
	socket *binding
	config listenerConfig
}

type acceptError struct {
	socket *binding
	addr   string
	err    error
}

type listenFunc func(string, string) (net.Listener, error)

type service struct {
	ctx      context.Context
	cancel   context.CancelFunc
	mu       sync.RWMutex
	routes   map[string]route
	localIPs map[netip.Addr]bool
	total    atomic.Int64
	workers  sync.WaitGroup
	failures chan acceptError
}

func newService(parent context.Context) *service {
	ctx, cancel := context.WithCancel(parent)
	return &service{
		ctx:      ctx,
		cancel:   cancel,
		failures: make(chan acceptError),
	}
}

func (s *service) close() {
	s.cancel()
	for _, r := range s.routes {
		r.socket.Close()
	}
	s.workers.Wait()
}

func (s *service) bind(cfg listenerConfig, listen listenFunc) (*binding, error) {
	var err error
	socket := &binding{}
	if path, unix := strings.CutPrefix(cfg.Listen, "unix:"); unix {
		socket.Listener, err = listen("unix", path)
		if err == nil {
			if err = os.Chmod(path, cfg.socketMode); err != nil {
				socket.Close()
			}
		}
	} else if cfg.ReusePort || cfg.FastOpen {
		lc := net.ListenConfig{
			Control: socketOptions(cfg.ReusePort, cfg.FastOpen),
		}
		socket.Listener, err = lc.Listen(s.ctx, "tcp", cfg.Listen)
	} else {
		socket.Listener, err = listen("tcp", cfg.Listen)
	}
	if err != nil {
		return nil, fmt.Errorf("bind %s: %w", cfg.Listen, err)
	}
	return socket, nil
}

// The service loop is the only writer. Published maps and configs are immutable.
func (s *service) apply(configs []listenerConfig, listen listenFunc) error {
	old := s.routes
	next := make(map[string]route, len(configs))
	var added []route
	for _, cfg := range configs {
		cfg.guard = s.checkEndpoint
		if cfg.dial == nil && cfg.byPort == nil {
			cfg.dial = cfg.newDialer().DialContext
		}
		key := cfg.Listen
		socket := old[key].socket
		var err error
		if socket == nil {
			socket, err = s.bind(cfg, listen)
		} else if !old[key].config.sameSocketOptions(cfg) {
			err = fmt.Errorf("restart to change socket options on %s", cfg.Listen)
		}
		if err != nil {
			for _, staged := range added {
				staged.socket.Close()
			}
			return err
		}
		next[key] = route{
			socket: socket,
			config: cfg,
		}
		if old[key].socket == nil {
			added = append(added, next[key])
		}
	}

	ips := map[netip.Addr]bool{}
	addrs, _ := net.InterfaceAddrs()
	for _, addr := range addrs {
		if a, ok := addr.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(a.IP); ok {
				ips[ip.Unmap()] = true
			}
		}
	}
	s.mu.Lock()
	s.localIPs = ips
	s.routes = next
	s.mu.Unlock()
	for _, r := range added {
		log.Printf("listening on %s", r.config.Listen)
		s.workers.Go(func() {
			s.accept(r.config.Listen, r.socket)
		})
	}
	for addr, r := range old {
		if _, keep := next[addr]; !keep {
			r.socket.Close()
		}
	}
	return nil
}

func retryableAcceptError(err error) bool {
	var e net.Error
	return (errors.As(err, &e) && e.Timeout()) ||
		errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE) ||
		errors.Is(err, syscall.ECONNABORTED) || errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.EINTR) || errors.Is(err, syscall.EAGAIN)
}

func (s *service) accept(addr string, socket *binding) {
	var retryDelay time.Duration
	for {
		client, err := socket.Accept()
		if err != nil {
			// Back off on resource exhaustion or a connection lost during accept.
			if retryableAcceptError(err) {
				retryDelay = min(max(5*time.Millisecond, 2*retryDelay), time.Second)
				select {
				case <-time.After(retryDelay):
					continue
				case <-s.ctx.Done():
					return
				}
			}
			select {
			case s.failures <- acceptError{
				socket: socket,
				addr:   addr,
				err:    err,
			}:
			case <-s.ctx.Done():
			}
			return
		}
		retryDelay = 0
		s.mu.RLock()
		r := s.routes[addr]
		s.mu.RUnlock()
		// A connection racing listener removal may have just left Accept.
		limit := int64(r.config.MaxConnections)
		full := limit > 0 && socket.active.Load() >= limit
		if r.socket != socket || full {
			client.Close()
			continue
		}
		var release func()
		ip := filterIP(client.RemoteAddr())
		var admitted bool
		if len(r.config.ProxyTrustedSources) > 0 {
			admitted = containsIP(r.config.ProxyTrustedSources, ip)
			r.config.admission = &socket.peers
		} else {
			release, admitted = socket.peers.admit(ip, r.config, time.Now())
		}
		if !admitted {
			client.Close()
			continue
		}
		if !s.reserve(r.config.globalLimit) {
			if release != nil {
				release()
			}
			client.Close()
			continue
		}
		socket.active.Add(1)
		s.workers.Go(func() {
			defer socket.active.Add(-1)
			defer s.total.Add(-1)
			if release != nil {
				defer release()
			}
			if err := forwardStream(s.ctx, client, r.config); err != nil && s.ctx.Err() == nil {
				log.Printf("connection from %s: %v", client.RemoteAddr(), err)
			}
		})
	}
}

func serve(parent context.Context, configPath string, reload <-chan os.Signal, listen listenFunc) error {
	s := newService(parent)
	defer s.close()
	applyFile := func() error {
		configs, err := loadConfig(configPath)
		if err != nil {
			return err
		}
		return s.apply(configs, listen)
	}
	if err := applyFile(); err != nil {
		return err
	}
	for {
		select {
		case <-s.ctx.Done():
			return nil
		case failure := <-s.failures:
			if s.routes[failure.addr].socket == failure.socket {
				return fmt.Errorf("accept on %s: %w", failure.addr, failure.err)
			}
		case <-reload:
			if err := applyFile(); err != nil {
				log.Printf("reload rejected: %v", err)
			} else {
				log.Printf("reloaded %s", configPath)
			}
		}
	}
}

func (s *service) reserve(limit int) bool {
	n := s.total.Add(1)
	if limit > 0 && n > int64(limit) {
		s.total.Add(-1)
		return false
	}
	return true
}
