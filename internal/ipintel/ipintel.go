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
	"sync/atomic"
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

// Settings is the hot-updatable provider selection. Provider "" or "none"
// disables external lookups while keeping local native/broadcast
// classification.
type Settings struct {
	Provider string
	Timeout  time.Duration
	CacheTTL time.Duration
}

// Config configures the classification service.
type Config struct {
	GeoLookup GeoLookup
	// Provider is the static provider; used only when Settings is nil.
	// Provider may be nil, then only the local native/broadcast heuristic runs.
	Provider Provider
	// CacheTTL bounds how long a provider verdict is reused for the same IP.
	// Defaults to 24h when zero.
	CacheTTL time.Duration
	// Settings, when non-nil, is read on every classification so that runtime
	// config changes (provider / TTL / timeout) take effect without a restart.
	// It takes precedence over Provider.
	Settings func() Settings
	// KeyFor resolves the API key for a provider name (typically from env).
	// The key is deliberately kept out of the runtime config and the API.
	KeyFor func(provider string) string
	// NewProvider builds a provider by name. Defaults to NewProvider.
	// Injectable for tests.
	NewProvider func(name, apiKey string, timeout time.Duration) (Provider, error)
	// Now is injectable for tests.
	Now func() time.Time
}

// DefaultCacheTTL mirrors the documented default for the verdict cache.
const DefaultCacheTTL = 24 * time.Hour

// Service classifies egress IPs.
type Service struct {
	geo GeoLookup
	now func() time.Time

	settings    func() Settings
	keyFor      func(string) string
	newProvider func(string, string, time.Duration) (Provider, error)

	static  atomic.Pointer[lookupState]
	dynamic atomic.Pointer[lookupState]
	buildMu sync.Mutex
}

// lookupState is one immutable provider selection plus its verdict cache.
// Rebuilding on a config change starts from a clean cache so a verdict from
// one source is never attributed to another.
type lookupState struct {
	name     string
	provider Provider
	ttl      time.Duration
	timeout  time.Duration
	buildErr string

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
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	newProvider := cfg.NewProvider
	if newProvider == nil {
		newProvider = NewProvider
	}
	s := &Service{
		geo:         cfg.GeoLookup,
		now:         now,
		settings:    cfg.Settings,
		keyFor:      cfg.KeyFor,
		newProvider: newProvider,
	}
	if cfg.Settings == nil {
		name := ""
		if cfg.Provider != nil {
			name = cfg.Provider.Name()
		}
		s.static.Store(newLookupState(name, cfg.Provider, cfg.CacheTTL, 0, ""))
	}
	return s
}

func newLookupState(name string, p Provider, ttl, timeout time.Duration, buildErr string) *lookupState {
	if ttl <= 0 {
		ttl = DefaultCacheTTL
	}
	return &lookupState{
		name:     name,
		provider: p,
		ttl:      ttl,
		timeout:  timeout,
		buildErr: buildErr,
		cache:    make(map[netip.Addr]cacheEntry),
	}
}

// active returns the provider selection for the current configuration,
// rebuilding it when the runtime settings changed.
func (s *Service) active() *lookupState {
	if s == nil {
		return nil
	}
	if s.settings == nil {
		return s.static.Load()
	}

	want := s.settings()
	name := normalizeProviderName(want.Provider)
	ttl := want.CacheTTL
	if ttl <= 0 {
		ttl = DefaultCacheTTL
	}
	if cur := s.dynamic.Load(); cur != nil && cur.name == name && cur.ttl == ttl && cur.timeout == want.Timeout {
		return cur
	}

	s.buildMu.Lock()
	defer s.buildMu.Unlock()
	if cur := s.dynamic.Load(); cur != nil && cur.name == name && cur.ttl == ttl && cur.timeout == want.Timeout {
		return cur
	}
	next := s.buildState(name, ttl, want.Timeout)
	s.dynamic.Store(next)
	return next
}

func (s *Service) buildState(name string, ttl, timeout time.Duration) *lookupState {
	if name == "" || name == ProviderNone {
		return newLookupState(name, nil, ttl, timeout, "")
	}
	key := ""
	if s.keyFor != nil {
		key = strings.TrimSpace(s.keyFor(name))
	}
	// A provider that needs a key but has none would only produce 401s and
	// burn quota, so treat it as "configured but inactive" instead.
	if RequiresAPIKey(name) && key == "" {
		return newLookupState(name, nil, ttl, timeout, "API key not configured")
	}
	p, err := s.newProvider(name, key, timeout)
	if err != nil {
		return newLookupState(name, nil, ttl, timeout, err.Error())
	}
	return newLookupState(name, p, ttl, timeout, "")
}

func normalizeProviderName(name string) string {
	return strings.ToLower(strings.TrimSpace(name))
}

// ProviderName returns the configured provider name ("" when disabled).
func (s *Service) ProviderName() string {
	if s == nil {
		return ""
	}
	st := s.active()
	if st == nil {
		return ""
	}
	return st.name
}

// Status describes the active provider selection. Active is false when no
// external lookups run — either because the provider is "none" or because it
// could not be built (Error then explains why).
type Status struct {
	Provider string
	Active   bool
	CacheTTL time.Duration
	Error    string
}

// Status reports the currently active provider selection.
func (s *Service) Status() Status {
	if s == nil {
		return Status{}
	}
	st := s.active()
	if st == nil {
		return Status{}
	}
	return Status{
		Provider: st.name,
		Active:   st.provider != nil,
		CacheTTL: st.ttl,
		Error:    st.buildErr,
	}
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

	st := s.active()
	if st == nil || st.provider == nil {
		return res
	}
	if cached, ok := st.loadCache(ip, s.now()); ok {
		cached.IP = ip
		return cached
	}

	verdict, err := st.provider.Lookup(ctx, ip)
	now := s.now()
	if err != nil {
		st.storeCache(ip, res, err, now)
		return res
	}
	applyVerdict(&res, verdict, now)
	st.storeCache(ip, res, nil, now)
	return res
}

func (st *lookupState) loadCache(ip netip.Addr, now time.Time) (Result, bool) {
	st.mu.Lock()
	defer st.mu.Unlock()
	entry, ok := st.cache[ip]
	if !ok || now.After(entry.expires) {
		if ok {
			delete(st.cache, ip)
		}
		return Result{}, false
	}
	return entry.result, true
}

func (st *lookupState) storeCache(ip netip.Addr, res Result, err error, now time.Time) {
	// Do not cache in a way that would grow without bound on huge pools:
	// sweep expired entries opportunistically.
	st.mu.Lock()
	defer st.mu.Unlock()
	if len(st.cache) > 100_000 {
		for k, v := range st.cache {
			if now.After(v.expires) {
				delete(st.cache, k)
			}
		}
	}
	st.cache[ip] = cacheEntry{result: res, expires: now.Add(st.ttl), err: err}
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
