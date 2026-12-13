package main

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-viper/mapstructure/v2"
	"github.com/spf13/viper"
	"golang.org/x/net/idna"
)

type listenerConfig struct {
	Listen              string         `mapstructure:"-"`
	UnixMode            *string        `mapstructure:"unix_mode"`
	ReusePort           bool           `mapstructure:"reuse_port"`
	FastOpen            bool           `mapstructure:"tcp_fast_open"`
	ProxyTrustedSources []netip.Prefix `mapstructure:"-"`

	ClientACL      *backendACL   `mapstructure:"client_acl"`
	ClientLimits   clientQuota   `mapstructure:"client_limits"`
	MaxConnections int           `mapstructure:"max_connections"`
	MaxHelloBytes  int           `mapstructure:"max_hello_bytes"`
	HelloTimeout   time.Duration `mapstructure:"hello_timeout"`
	IdleTimeout    time.Duration `mapstructure:"idle_timeout"`

	AllowedHosts        []string `mapstructure:"allowed_hosts"`
	Table               string
	Routes              []hostRoute
	SendProxy           int         `mapstructure:"send_proxy"`
	BackendACL          *backendACL `mapstructure:"backend_acl"`
	PreferAddressFamily string      `mapstructure:"prefer_address_family"`
	Resolver            *resolverConfig
	AccessLog           bool `mapstructure:"access_log"`

	protocol     string
	plainHTTP    string // Cleartext mode when TLS and HTTP share a stream socket.
	socketMode   os.FileMode
	originalPort string
	byPort       map[int]listenerConfig
	domains      map[string]bool

	globalLimit int
	admission   *peerLimits

	dns     *net.Resolver
	lookups *lookupState
	guard   func(string, string) error
	dial    dialFunc
}

// A definition supplies one policy for all of its bound sockets.
type listenerDefinition struct {
	listenerConfig `mapstructure:",squash"`
	Addresses      stringList `mapstructure:"listen"`
	Protocol       stringList
	ProxySources   stringList `mapstructure:"proxy_trusted_sources"`
}

func loadConfig(path string) ([]listenerConfig, error) {
	v := viper.New()
	v.SetConfigFile(path)
	v.SetConfigType("yaml")
	if err := v.ReadInConfig(); err != nil {
		return nil, err
	}
	var cfg struct {
		Tables         map[string][]hostRoute
		Listeners      []listenerDefinition
		MaxConnections int `mapstructure:"max_connections"`
	}
	if err := v.UnmarshalExact(&cfg, func(d *mapstructure.DecoderConfig) {
		d.WeaklyTypedInput = false
		d.DecodeHook = mapstructure.ComposeDecodeHookFunc(
			mapstructure.StringToTimeDurationHookFunc(),
			mapstructure.TextUnmarshallerHookFunc(),
		)
	}); err != nil {
		return nil, err
	}
	if len(cfg.Listeners) == 0 {
		return nil, fmt.Errorf("configure at least one listener")
	}
	if cfg.MaxConnections < 0 {
		return nil, fmt.Errorf("global max_connections must be nonnegative")
	}
	for name, rules := range cfg.Tables {
		if len(rules) == 0 {
			return nil, fmt.Errorf("table %q is empty", name)
		}
		table := listenerConfig{Routes: rules}
		if err := table.validateRoutes(); err != nil {
			return nil, fmt.Errorf("table %q: %w", name, err)
		}
	}
	seen := make(map[string]int)
	var listeners []listenerConfig
	for i := range cfg.Listeners {
		l := &cfg.Listeners[i]
		l.globalLimit = cfg.MaxConnections
		if l.Table != "" {
			rules, ok := cfg.Tables[strings.ToLower(l.Table)]
			if !ok || len(rules) == 0 {
				return nil, fmt.Errorf("listeners[%d]: unknown or empty table %q", i, l.Table)
			}
			l.Routes = append(l.Routes, rules...)
		}
		sockets, err := l.sockets()
		if err != nil {
			return nil, fmt.Errorf("listeners[%d]: %w", i, err)
		}
		for _, socket := range sockets {
			if index, exists := seen[socket.Listen]; exists {
				if err := listeners[index].merge(socket); err != nil {
					return nil, fmt.Errorf("listeners[%d] %s: %w", i, socket.Listen, err)
				}
				continue
			}
			seen[socket.Listen] = len(listeners)
			listeners = append(listeners, socket)
		}
	}
	return listeners, nil
}

// Viper decodes YAML sequences directly and uses UnmarshalText for scalars.
type stringList []string

func (p *stringList) UnmarshalText(text []byte) error {
	names := strings.Split(string(text), ",")
	for i := range names {
		names[i] = strings.TrimSpace(names[i])
	}
	*p = names
	return nil
}

func (l listenerDefinition) sockets() ([]listenerConfig, error) {
	if len(l.Addresses) == 0 {
		return nil, fmt.Errorf("listen requires at least one address")
	}
	if l.Protocol == nil {
		l.Protocol = stringList{"tls"}
	}
	enabled := make(map[string]bool)
	for _, name := range l.Protocol {
		switch name {
		case "tls", "http", "http2", "proxy":
		default:
			return nil, fmt.Errorf("unknown protocol %q", name)
		}
		if enabled[name] {
			return nil, fmt.Errorf("duplicate protocol %q", name)
		}
		enabled[name] = true
	}
	if !enabled["proxy"] {
		l.ProxySources = nil
	} else if l.ProxySources == nil {
		l.ProxySources = stringList{"localhost"}
	} else if len(l.ProxySources) == 0 {
		return nil, fmt.Errorf("proxy_trusted_sources cannot be empty")
	}
	for _, source := range l.ProxySources {
		if strings.EqualFold(source, "localhost") {
			l.ProxyTrustedSources = append(l.ProxyTrustedSources,
				netip.MustParsePrefix("127.0.0.1/32"),
				netip.MustParsePrefix("::1/128"),
			)
			continue
		}
		prefix, err := netip.ParsePrefix(source)
		if err != nil || prefix.Addr().Is4In6() {
			return nil, fmt.Errorf("invalid proxy_trusted_sources entry %q, expected localhost or CIDR", source)
		}
		l.ProxyTrustedSources = append(l.ProxyTrustedSources, prefix)
	}
	httpMode := ""
	if enabled["http"] {
		httpMode = "http"
	} else if enabled["http2"] {
		httpMode = "http2"
	}
	l.protocol = httpMode
	if enabled["tls"] {
		l.protocol, l.plainHTTP = "tls", httpMode
	}
	if l.protocol == "" {
		return nil, fmt.Errorf("choose an application protocol")
	}
	var sockets []listenerConfig
	for _, address := range l.Addresses {
		cfg := l.listenerConfig
		cfg.Listen = address
		if err := cfg.validate(); err != nil {
			return nil, fmt.Errorf("%s (%s): %w", address, cfg.protocol, err)
		}
		sockets = append(sockets, cfg)
	}
	return sockets, nil
}

func (l listenerConfig) sameSocketOptions(other listenerConfig) bool {
	return l.ReusePort == other.ReusePort && l.FastOpen == other.FastOpen && l.socketMode == other.socketMode
}

// Before reading the PROXY header we only know the socket and immediate peer.
func (l *listenerConfig) merge(other listenerConfig) error {
	if len(l.byPort) == 0 || len(other.byPort) == 0 ||
		l.byPort[0].Listen != "" || other.byPort[0].Listen != "" {
		return fmt.Errorf("shared sockets require distinct PROXY destination ports in allowed_hosts")
	}
	if !slices.Equal(l.ProxyTrustedSources, other.ProxyTrustedSources) ||
		l.HelloTimeout != other.HelloTimeout ||
		l.MaxConnections != other.MaxConnections ||
		!l.sameSocketOptions(other) ||
		l.ClientLimits.MaxConnections != other.ClientLimits.MaxConnections ||
		l.ClientLimits.ConnectionsPerSecond != other.ClientLimits.ConnectionsPerSecond ||
		l.ClientLimits.ipv4Bits() != other.ClientLimits.ipv4Bits() ||
		l.ClientLimits.ipv6Bits() != other.ClientLimits.ipv6Bits() {
		return fmt.Errorf("shared sockets require matching proxy_trusted_sources, hello_timeout, socket options and admission limits")
	}
	for port, policy := range other.byPort {
		if _, exists := l.byPort[port]; exists {
			return fmt.Errorf("overlapping allowed_hosts on port %d", port)
		}
		l.byPort[port] = policy
	}
	return nil
}

func (l *listenerConfig) validate() error {
	_, port, err := net.SplitHostPort(l.Listen)
	if path, unix := strings.CutPrefix(l.Listen, "unix:"); unix {
		if !filepath.IsAbs(path) {
			return fmt.Errorf("invalid Unix stream address %q", l.Listen)
		}
		l.FastOpen, l.ReusePort = false, false
		l.socketMode = 0o660
		if l.UnixMode != nil {
			mode := *l.UnixMode
			bits, err := strconv.ParseUint(mode, 8, 9)
			if err != nil || len(mode) != 4 || mode[0] != '0' {
				return fmt.Errorf("unix_mode must be a quoted octal mode such as \"0660\"")
			}
			l.socketMode = os.FileMode(bits)
		}
	} else if err != nil || !validPort(port) {
		return fmt.Errorf("invalid listen address %q, expected host:port", l.Listen)
	} else if len(l.ProxyTrustedSources) == 0 {
		l.originalPort = port
	}
	if len(l.AllowedHosts) == 0 && len(l.Routes) == 0 {
		return fmt.Errorf("configure allowed_hosts, routes or a table")
	}
	if l.MaxConnections < 0 {
		return fmt.Errorf("max_connections must be zero or positive")
	}
	if l.BackendACL != nil {
		if err := l.BackendACL.validate(); err != nil {
			return err
		}
	}
	if bits := l.ClientLimits.ipv4Bits(); bits < 0 || bits > 32 {
		return fmt.Errorf("client_limits.ipv4_prefix_length must be between 0 and 32")
	}
	if bits := l.ClientLimits.ipv6Bits(); bits < 0 || bits > 128 {
		return fmt.Errorf("client_limits.ipv6_prefix_length must be between 0 and 128")
	}
	if l.ClientLimits.MaxConnections < 0 || l.ClientLimits.ConnectionsPerSecond < 0 ||
		l.IdleTimeout < 0 || l.HelloTimeout < 0 {
		return fmt.Errorf("limits and timeouts must be nonnegative")
	}
	if l.MaxHelloBytes != 0 && (l.MaxHelloBytes < 512 || l.MaxHelloBytes > 256<<10) {
		return fmt.Errorf("max_hello_bytes must be 512 through 262144")
	}
	if l.HelloTimeout == 0 {
		l.HelloTimeout = initialTimeout
	}
	if l.ClientACL != nil {
		if err := l.ClientACL.validate(); err != nil {
			return fmt.Errorf("client_acl: %w", err)
		}
	}
	if l.SendProxy < 0 || l.SendProxy > 2 {
		return fmt.Errorf("send_proxy must be 0, 1 or 2")
	}
	if (l.ReusePort || l.FastOpen) && runtime.GOOS != "linux" {
		return fmt.Errorf("invalid native socket options for %s", l.Listen)
	}
	switch l.PreferAddressFamily {
	case "", "auto", "any", "ipv4", "ipv6":
	default:
		return fmt.Errorf("prefer_address_family must be auto, any, ipv4 or ipv6")
	}
	l.dns = net.DefaultResolver
	if l.Resolver != nil {
		var err error
		l.dns, err = l.Resolver.build()
		if err != nil {
			return err
		}
	}
	r := l.Resolver
	if r != nil && (r.CacheTTL > 0 || r.MaxQueries > 0 || r.MaxPerIP > 0) {
		l.lookups = new(lookupState)
	}
	return l.validateHosts(port)
}

// A qualified allowlist selects both the original port and its host rules.
func (l *listenerConfig) validateHosts(listenerPort string) error {
	groups := make(map[int][]string)
	for _, pattern := range l.AllowedHosts {
		host, port, qualified := strings.Cut(pattern, ":")
		if !qualified {
			groups[0] = append(groups[0], host)
			continue
		}
		if _, ok := canonicalHost(strings.TrimPrefix(host, "*.")); !validPort(port) || host != "*" && !ok {
			return fmt.Errorf("invalid allowed_hosts entry %q", pattern)
		}
		n, _ := strconv.Atoi(port)
		groups[n] = append(groups[n], host)
	}
	if len(groups) == 0 || len(groups) == 1 && groups[0] != nil {
		return l.validateRoutes()
	}
	if len(l.ProxyTrustedSources) == 0 {
		if strings.HasPrefix(l.Listen, "unix:") {
			return fmt.Errorf("port-qualified allowed_hosts requires an IP listener or PROXY header")
		}
		local, _ := strconv.Atoi(listenerPort)
		l.AllowedHosts = append(groups[0], groups[local]...)
		if len(l.AllowedHosts) == 0 {
			return fmt.Errorf("no allowed_hosts match listener port %d", local)
		}
		return l.validateRoutes()
	}
	policies := make(map[int]listenerConfig)
	for port, hosts := range groups {
		policy := *l
		policy.AllowedHosts = hosts
		if port != 0 {
			policy.AllowedHosts = append(hosts, groups[0]...)
		}
		if err := policy.validateRoutes(); err != nil {
			return err
		}
		policies[port] = policy
	}
	l.byPort = policies
	return nil
}

func (l *listenerConfig) validateRoutes() error {
	for i := range l.Routes {
		r := &l.Routes[i]
		if err := r.compile(); err != nil {
			return err
		}
		if r.SendProxy != nil && (*r.SendProxy < 0 || *r.SendProxy > 2) {
			return fmt.Errorf("invalid send_proxy on route %q", r.Match)
		}
		backend, ok := canonicalTarget(r.Backend)
		if !ok {
			return fmt.Errorf("invalid backend %q for route %q", r.Backend, r.Match)
		}
		r.Backend = backend
	}
	l.domains = make(map[string]bool, len(l.AllowedHosts))
	for _, pattern := range l.AllowedHosts {
		if pattern == "*" {
			l.domains["*"] = true
			continue
		}
		suffix, wildcard := strings.CutPrefix(pattern, "*.")
		name, ok := canonicalHost(suffix)
		if !ok {
			return fmt.Errorf("invalid domain pattern %q", pattern)
		}
		if wildcard {
			name = "." + name
		}
		l.domains[name] = true
	}
	return nil
}

func validPort(s string) bool {
	port, err := strconv.ParseUint(s, 10, 16)
	return err == nil && port > 0
}

var hostnameProfile = idna.New(idna.MapForLookup(), idna.BidiRule(), idna.VerifyDNSLength(true))

func canonicalHost(raw string) (string, bool) {
	raw = strings.TrimSuffix(raw, ".")
	name, err := hostnameProfile.ToASCII(raw)
	if err != nil || strings.HasSuffix(name, ".") || net.ParseIP(name) != nil {
		return "", false
	}
	return name, true
}

// Only configuration accepts Unicode. Clients send IDNs as ASCII A-labels.
func wireHost(raw string) (string, bool) {
	if len(raw) > 254 {
		return "", false
	}
	for _, c := range raw {
		if c >= utf8.RuneSelf {
			return "", false
		}
	}
	return canonicalHost(raw)
}

func (l listenerConfig) allows(host string) bool {
	if l.domains["*"] || l.domains[host] {
		return true
	}
	// Wildcards are indexed by their suffix including the label boundary.
	for i := range len(host) {
		if host[i] == '.' && l.domains[host[i:]] {
			return true
		}
	}
	return false
}
