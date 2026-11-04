// Package ipintel derives IP-type intelligence for proxy egress addresses.
//
// Two independent questions are answered:
//
//  1. Native vs broadcast — purely local. An address is "native" when the
//     country in which the network is registered matches the country GeoIP
//     observes for it, and "broadcast" when they differ. This is the same
//     heuristic used by IP-quality tooling in the proxy market. It needs no
//     external service: MaxMind-compatible databases expose both
//     `country.iso_code` and `registered_country.iso_code`.
//
//  2. Proxy annotation — requires an external reputation provider. Providers
//     are pluggable and disabled by default because every lookup consumes a
//     quota. See data sources comparison in doc/IP-INTELLIGENCE.md.
package ipintel

import (
	"context"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// IP type values (kept in sync with internal/node).
const (
	TypeUnknown   = ""
	TypeNative    = "native"
	TypeBroadcast = "broadcast"
)

// Proxy flag tri-state.
const (
	ProxyUnknown int32 = iota
	ProxyYes
	ProxyNo
)

// Result is the derived intelligence for one address.
type Result struct {
	IP                netip.Addr
	Type              string
	ObservedCountry   string
	RegisteredCountry string

	ProxyFlag   int32
	ProxyKind   string // "proxy", "vpn", "tor", "hosting" ...
	ProxySource string
	RiskScore   *int

	ObservedAt time.Time
}

// Verdict is the provider-level answer.
type Verdict struct {
	// IsProxy is the headline answer: "has this address been flagged as a
	// proxy/VPN/Tor/anonymizer/hosting address". Nil means unknown.
	IsProxy *bool
	Kind    string
	// Detail flags, optional.
	IsVPN        *bool
	IsTor        *bool
	IsDatacenter *bool
	IsHosting    *bool
	IsAbuser     *bool
	RiskScore    *int
	Source       string
}

// Provider looks up reputation data for an address.
type Provider interface {
	// Name identifies the provider in results and logs.
	Name() string
	// Lookup returns a verdict. Implementations should honour ctx.
	Lookup(ctx context.Context, ip netip.Addr) (Verdict, error)
}

// GeoLookup returns (observed country, registered country) for an address.
// Both values are lowercase ISO codes; empty means unknown.
type GeoLookup func(ip netip.Addr) (observed, registered string)

// Config configures the classification service.
type Config struct {
	GeoLookup GeoLookup
	// Provider may be nil; then only the local native/broadcast heuristic runs.
	Provider Provider
	// CacheTTL bounds how long a provider verdict is reused for the same IP.
	// Defaults to 24h when zero.
	CacheTTL time.Duration
	// Now is injectable for tests.
	Now func() time.Time
}

// Service classifies egress IPs.
type Service struct {
	geo      GeoLookup
	provider Provider
	cacheTTL time.Duration
	now      func() time.Time

	mu    sync.Mutex
	cache map[netip.Addr]cacheEntry
}

type cacheEntry struct {
	result  Result
	expires time.Time
	err     error
}

// NewService creates a classifier.
func NewService(cfg Config) *Service {
	ttl := cfg.CacheTTL
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	return &Service{
		geo:      cfg.GeoLookup,
		provider: cfg.Provider,
		cacheTTL: ttl,
		now:      now,
		cache:    make(map[netip.Addr]cacheEntry),
	}
}

// ProviderName returns the configured provider name ("" when disabled).
func (s *Service) ProviderName() string {
	if s == nil || s.provider == nil {
		return ""
	}
	return s.provider.Name()
}

// Classify returns the full profile for an address. Provider failures are
// non-fatal: the native/broadcast part is still returned and the proxy flag
// stays unknown. Errors are deliberately not surfaced to callers — probe
// workers only log at a coarse level — but they are cached to avoid hammering
// a failing endpoint.
func (s *Service) Classify(ctx context.Context, ip netip.Addr) Result {
	res := Result{IP: ip, ObservedAt: s.now()}
	if !ip.IsValid() {
		return res
	}

	var observed, registered string
	if s != nil && s.geo != nil {
		observed, registered = s.geo(ip)
	}
	res.Type, res.ObservedCountry, res.RegisteredCountry = classify(observed, registered)

	if s == nil || s.provider == nil {
		return res
	}
	if cached, ok := s.loadCache(ip); ok {
		cached.IP = ip
		return cached
	}

	verdict, err := s.provider.Lookup(ctx, ip)
	now := s.now()
	if err != nil {
		s.storeCache(ip, res, err, now)
		return res
	}
	applyVerdict(&res, verdict, now)
	s.storeCache(ip, res, nil, now)
	return res
}

func (s *Service) loadCache(ip netip.Addr) (Result, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.cache[ip]
	if !ok || s.now().After(entry.expires) {
		if ok {
			delete(s.cache, ip)
		}
		return Result{}, false
	}
	return entry.result, true
}

func (s *Service) storeCache(ip netip.Addr, res Result, err error, now time.Time) {
	// Do not cache in a way that would grow without bound on huge pools:
	// sweep expired entries opportunistically.
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.cache) > 100_000 {
		for k, v := range s.cache {
			if now.After(v.expires) {
				delete(s.cache, k)
			}
		}
	}
	s.cache[ip] = cacheEntry{result: res, expires: now.Add(s.cacheTTL), err: err}
}

func applyVerdict(res *Result, v Verdict, now time.Time) {
	res.ObservedAt = now
	switch {
	case v.IsProxy == nil:
		res.ProxyFlag = ProxyUnknown
	case *v.IsProxy:
		res.ProxyFlag = ProxyYes
		res.ProxyKind = normalizeKind(v.Kind, v)
		res.ProxySource = strings.TrimSpace(v.Source)
	default:
		res.ProxyFlag = ProxyNo
		res.ProxySource = strings.TrimSpace(v.Source)
	}
	if res.ProxySource == "" && res.ProxyFlag != ProxyUnknown {
		res.ProxySource = "provider"
	}
	if v.RiskScore != nil {
		score := *v.RiskScore
		res.RiskScore = &score
	}
}

func normalizeKind(kind string, v Verdict) string {
	if kind = strings.TrimSpace(strings.ToLower(kind)); kind != "" {
		return kind
	}
	switch {
	case v.IsTor != nil && *v.IsTor:
		return "tor"
	case v.IsVPN != nil && *v.IsVPN:
		return "vpn"
	case v.IsDatacenter != nil && *v.IsDatacenter:
		return "datacenter"
	case v.IsHosting != nil && *v.IsHosting:
		return "hosting"
	default:
		return "proxy"
	}
}

func classify(observed, registered string) (ipType, observedOut, registeredOut string) {
	observedOut = strings.ToLower(strings.TrimSpace(observed))
	registeredOut = strings.ToLower(strings.TrimSpace(registered))
	switch {
	case observedOut == "" || registeredOut == "":
		return TypeUnknown, observedOut, registeredOut
	case observedOut == registeredOut:
		return TypeNative, observedOut, registeredOut
	default:
		return TypeBroadcast, observedOut, registeredOut
	}
}
