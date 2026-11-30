package ipintel

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseNetworkType(t *testing.T) {
	cases := []struct {
		raw  string
		want string
	}{
		{"(DCH) - Data Center", TypeDatacenter},
		{"(CDN) - Content Delivery Network", TypeCDN},
		{"(ISP) - Fixed Line ISP", TypeISP},
		{"(MOB) - Mobile ISP", TypeMobile},
		{"(RES) - Residential", TypeResidential},
		{"(COM) - Commercial", TypeCommercial},
		{"(ORG) - Organization", TypeOrganization},
		{"(EDU) - Education", TypeEducation},
		{"(GOV) - Government", TypeGovernment},
		{"(MIL) - Military", TypeMilitary},
		{"(SES) - Search Engine Spider", TypeSearchEngine},
		{"(CPN) - Corporate Proxy", TypeCorporateProxy},
		{"(SAT) - Satellite ISP", TypeSatellite},
		// No usage code: fall back to keywords.
		{"Data Center/Web Hosting/Transit", TypeDatacenter},
		{"Content Delivery Network", TypeCDN},
		{"University/College/School", TypeEducation},
		// Unknown / empty.
		{"", TypeUnknown},
		{"something odd", TypeUnknown},
	}
	for _, tc := range cases {
		if got := ParseNetworkType(tc.raw); got != tc.want {
			t.Errorf("ParseNetworkType(%q): got %q want %q", tc.raw, got, tc.want)
		}
	}
}

type fakeProvider struct {
	name     string
	calls    int
	v        Verdict
	err      error
	seenDoer Doer
	seenCtx  context.Context
}

func (f *fakeProvider) Name() string { return f.name }
func (f *fakeProvider) Lookup(ctx context.Context, _ netip.Addr, do Doer) (Verdict, error) {
	f.calls++
	f.seenDoer = do
	f.seenCtx = ctx
	return f.v, f.err
}

func TestService_LocalOnlyWhenProviderDisabled(t *testing.T) {
	svc := NewService(Config{
		GeoLookup: func(netip.Addr) (string, string) { return "hk", "us" },
	})
	res := svc.Classify(context.Background(), netip.MustParseAddr("203.0.113.9"))
	// Network type comes from the provider only; without one it stays unknown.
	if res.Type != TypeUnknown {
		t.Fatalf("type: got %q want unknown", res.Type)
	}
	if res.ObservedCountry != "hk" || res.RegisteredCountry != "us" {
		t.Fatalf("geo countries: got %q/%q", res.ObservedCountry, res.RegisteredCountry)
	}
	if res.ProxyFlag != ProxyUnknown {
		t.Fatalf("proxy flag: got %d want unknown", res.ProxyFlag)
	}
	if res.ObservedAt.IsZero() {
		t.Fatal("observed_at should be set")
	}
}

func TestService_ProviderVerdictAndCache(t *testing.T) {
	proxy := true
	risk := 77
	fp := &fakeProvider{name: "fake", v: Verdict{
		IsProxy:     &proxy,
		Kind:        "vpn",
		NetworkType: TypeDatacenter,
		RiskScore:   &risk,
		Source:      "fake",
	}}
	svc := NewService(Config{
		GeoLookup: func(netip.Addr) (string, string) { return "hk", "hk" },
		Provider:  fp,
		CacheTTL:  time.Hour,
	})
	ip := netip.MustParseAddr("203.0.113.10")
	res := svc.Classify(context.Background(), ip)
	if res.Type != TypeDatacenter {
		t.Fatalf("type: got %q want datacenter", res.Type)
	}
	if res.ProxyFlag != ProxyYes || res.ProxyKind != "vpn" || res.ProxySource != "fake" {
		t.Fatalf("unexpected verdict: %+v", res)
	}
	if res.RiskScore == nil || *res.RiskScore != 77 {
		t.Fatalf("risk score: %+v", res.RiskScore)
	}

	// Second lookup must be served from cache.
	svc.Classify(context.Background(), ip)
	if fp.calls != 1 {
		t.Fatalf("provider calls: got %d want 1", fp.calls)
	}
}

func TestService_ProviderErrorKeepsProxyUnknown(t *testing.T) {
	fp := &fakeProvider{name: "fake", err: context.DeadlineExceeded}
	svc := NewService(Config{
		GeoLookup: func(netip.Addr) (string, string) { return "hk", "hk" },
		Provider:  fp,
	})
	res := svc.Classify(context.Background(), netip.MustParseAddr("203.0.113.11"))
	if res.ProxyFlag != ProxyUnknown {
		t.Fatalf("proxy flag: got %d want unknown", res.ProxyFlag)
	}
	// A failed lookup yields no network type rather than a guess.
	if res.Type != TypeUnknown {
		t.Fatalf("type should stay unknown on provider failure, got %q", res.Type)
	}
}

func TestIPAPIISProvider_ParsesFlags(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("q"); got != "203.0.113.12" {
			t.Fatalf("q: got %q", got)
		}
		if got := r.URL.Query().Get("key"); got != "test-key" {
			t.Fatalf("key: got %q", got)
		}
		_, _ = w.Write([]byte(`{"is_proxy":false,"is_vpn":true,"is_tor":false,"is_datacenter":true,"asn":{"type":"hosting"},"location":{"country_code":"HK"}}`))
	}))
	defer srv.Close()

	p := newIPAPIISProvider("test-key", time.Second)
	p.endpoint = srv.URL
	v, err := p.Lookup(context.Background(), netip.MustParseAddr("203.0.113.12"), nil)
	if err != nil {
		t.Fatalf("lookup: %v", err)
	}
	if v.IsProxy == nil || !*v.IsProxy {
		t.Fatalf("vpn should imply proxy: %+v", v)
	}
	if v.Kind != "vpn" {
		t.Fatalf("kind: got %q want vpn", v.Kind)
	}
	if v.NetworkType != TypeDatacenter {
		t.Fatalf("network type: got %q want %q", v.NetworkType, TypeDatacenter)
	}
}

func TestIPInfoProvider_NoPrivacyBlockMeansUnknown(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ip":"203.0.113.13","country":"HK","company":{"type":"isp"}}`))
	}))
	defer srv.Close()

	p := newIPInfoProvider("", time.Second)
	p.endpoint = srv.URL
	v, err := p.Lookup(context.Background(), netip.MustParseAddr("203.0.113.13"), nil)
	if err != nil {
		t.Fatalf("lookup: %v", err)
	}
	if v.IsProxy != nil {
		t.Fatalf("privacy absent should mean unknown, got %+v", v.IsProxy)
	}
	// Network type comes from company.type, which is available without the
	// privacy add-on.
	if v.NetworkType != TypeISP {
		t.Fatalf("network type: got %q want %q", v.NetworkType, TypeISP)
	}
}

func TestProxyCheckProvider_ParsesVerdict(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"status":"ok","203.0.113.14":{"proxy":"yes","type":"VPN","risk":82}}`))
	}))
	defer srv.Close()

	p := newProxyCheckProvider("k", time.Second)
	p.endpoint = srv.URL
	v, err := p.Lookup(context.Background(), netip.MustParseAddr("203.0.113.14"), nil)
	if err != nil {
		t.Fatalf("lookup: %v", err)
	}
	if v.IsProxy == nil || !*v.IsProxy || v.Kind != "vpn" {
		t.Fatalf("unexpected verdict: %+v", v)
	}
	if v.RiskScore == nil || *v.RiskScore != 82 {
		t.Fatalf("risk score: %+v", v.RiskScore)
	}
	// proxy=yes: the type field describes the proxy kind, not a network type.
	if v.NetworkType != TypeUnknown {
		t.Fatalf("network type: got %q want empty for a proxy entry", v.NetworkType)
	}
}

func TestProxyCheckProvider_ProxyNoMapsNetworkType(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"status":"ok","203.0.113.15":{"proxy":"no","type":"Business","risk":0}}`))
	}))
	defer srv.Close()

	p := newProxyCheckProvider("k", time.Second)
	p.endpoint = srv.URL
	v, err := p.Lookup(context.Background(), netip.MustParseAddr("203.0.113.15"), nil)
	if err != nil {
		t.Fatalf("lookup: %v", err)
	}
	if v.IsProxy == nil || *v.IsProxy {
		t.Fatalf("expected clean verdict: %+v", v.IsProxy)
	}
	if v.NetworkType != TypeCommercial {
		t.Fatalf("network type: got %q want %q", v.NetworkType, TypeCommercial)
	}
}

func TestNewProvider(t *testing.T) {
	if p, err := NewProvider("none", "", time.Second); err != nil || p != nil {
		t.Fatalf("none: p=%v err=%v", p, err)
	}
	if p, err := NewProvider("", "", time.Second); err != nil || p != nil {
		t.Fatalf("empty: p=%v err=%v", p, err)
	}
	if _, err := NewProvider("bogus", "", time.Second); err == nil {
		t.Fatal("bogus provider should fail")
	}
}

// --- dynamic (hot-updatable) settings ---

func TestService_SettingsHotSwapRebuildsProvider(t *testing.T) {
	proxy := true
	first := &fakeProvider{name: "first", v: Verdict{IsProxy: &proxy, Source: "first"}}
	second := &fakeProvider{name: "second", v: Verdict{IsProxy: &proxy, Source: "second"}}

	var active atomic.Pointer[Settings]
	active.Store(&Settings{Provider: "first", Timeout: time.Second, CacheTTL: time.Hour})
	built := map[string]int{}
	svc := NewService(Config{
		GeoLookup: func(netip.Addr) (string, string) { return "hk", "hk" },
		Settings:  func() Settings { return *active.Load() },
		KeyFor:    func(string) string { return "test-key" },
		NewProvider: func(name, _ string, _ time.Duration) (Provider, error) {
			built[name]++
			switch name {
			case "first":
				return first, nil
			case "second":
				return second, nil
			}
			return nil, fmt.Errorf("unknown provider %q", name)
		},
	})

	ip := netip.MustParseAddr("203.0.113.20")
	if got := svc.Classify(context.Background(), ip); got.ProxySource != "first" {
		t.Fatalf("source: got %q want first", got.ProxySource)
	}
	// Unchanged settings: build once, verdict cached.
	svc.Classify(context.Background(), ip)
	if built["first"] != 1 || first.calls != 1 {
		t.Fatalf("expected one build and one lookup, builds=%v calls=%d", built, first.calls)
	}

	active.Store(&Settings{Provider: "second", Timeout: time.Second, CacheTTL: time.Hour})
	if got := svc.Classify(context.Background(), ip); got.ProxySource != "second" {
		t.Fatalf("after switch: got %q want second", got.ProxySource)
	}
	if second.calls != 1 {
		t.Fatalf("switching must drop the cache and query the new provider, calls=%d", second.calls)
	}
	if built["second"] != 1 {
		t.Fatalf("second provider builds: got %d want 1", built["second"])
	}
}

func TestService_SettingsRequiresKeyStaysInactive(t *testing.T) {
	builds := 0
	svc := NewService(Config{
		GeoLookup: func(netip.Addr) (string, string) { return "us", "us" },
		Settings:  func() Settings { return Settings{Provider: "ipapiis", CacheTTL: time.Hour} },
		KeyFor:    func(string) string { return "" },
		NewProvider: func(name, _ string, _ time.Duration) (Provider, error) {
			builds++
			return &fakeProvider{name: name}, nil
		},
	})

	res := svc.Classify(context.Background(), netip.MustParseAddr("203.0.113.21"))
	if res.ProxyFlag != ProxyUnknown {
		t.Fatalf("proxy flag: got %d want unknown", res.ProxyFlag)
	}
	if res.Type != TypeUnknown {
		t.Fatalf("type: got %q want unknown without a provider", res.Type)
	}
	if builds != 0 {
		t.Fatalf("provider must not be built without a key, builds=%d", builds)
	}
	st := svc.Status()
	if st.Provider != "ipapiis" || st.Active || st.Error == "" {
		t.Fatalf("unexpected status: %+v", st)
	}
	if svc.ProviderName() != "ipapiis" {
		t.Fatalf("provider name: got %q", svc.ProviderName())
	}
}

func TestService_SettingsNoneDisablesProvider(t *testing.T) {
	builds := 0
	svc := NewService(Config{
		GeoLookup: func(netip.Addr) (string, string) { return "hk", "us" },
		Settings:  func() Settings { return Settings{Provider: "none"} },
		KeyFor:    func(string) string { return "k" },
		NewProvider: func(name, _ string, _ time.Duration) (Provider, error) {
			builds++
			return &fakeProvider{name: name}, nil
		},
	})
	res := svc.Classify(context.Background(), netip.MustParseAddr("203.0.113.22"))
	if res.Type != TypeUnknown {
		t.Fatalf("type: got %q want unknown when the provider is disabled", res.Type)
	}
	if builds != 0 {
		t.Fatalf("provider must not be built for none, builds=%d", builds)
	}
	if st := svc.Status(); st.Active || st.Provider != "none" {
		t.Fatalf("unexpected status: %+v", st)
	}
}

// --- request path injection (node egress) ---

// stubDoer stands in for a node-backed HTTP client: it records requests and
// answers with a canned body, so a test can prove the provider used the
// supplied request path instead of its own endpoint.
type stubDoer struct {
	calls int
	body  string
	err   error
}

func (d *stubDoer) Do(*http.Request) (*http.Response, error) {
	d.calls++
	if d.err != nil {
		return nil, d.err
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader(d.body)),
	}, nil
}

func TestService_ClassifyViaRoutesLookupThroughDoer(t *testing.T) {
	p := newIPInfoProvider("", time.Second)
	// Unroutable endpoint: the provider's own client must never be used.
	p.endpoint = "http://127.0.0.1:1/"
	do := &stubDoer{body: `{"ip":"203.0.113.31","company":{"type":"isp"}}`}
	svc := NewService(Config{
		Provider:  p,
		CacheTTL:  time.Hour,
		GeoLookup: func(netip.Addr) (string, string) { return "hk", "hk" },
	})

	res := svc.ClassifyVia(context.Background(), netip.MustParseAddr("203.0.113.31"), do)
	if do.calls != 1 {
		t.Fatalf("provider requests through the doer: got %d want 1", do.calls)
	}
	if res.Type != TypeISP {
		t.Fatalf("type: got %q want %q", res.Type, TypeISP)
	}
}

// A repeated egress IP must reuse the cached verdict instead of re-querying the
// provider, which is what keeps steady-state probes free of lookup traffic.
func TestService_ClassifyViaReusesVerdictForRepeatedIP(t *testing.T) {
	proxy := true
	fp := &fakeProvider{name: "fake", v: Verdict{IsProxy: &proxy, Source: "fake"}}
	svc := NewService(Config{Provider: fp, CacheTTL: time.Hour})
	ip := netip.MustParseAddr("203.0.113.32")

	svc.ClassifyVia(context.Background(), ip, &stubDoer{})
	second := &stubDoer{}
	res := svc.ClassifyVia(context.Background(), ip, second)

	if fp.calls != 1 {
		t.Fatalf("provider calls for a repeated address: got %d want 1", fp.calls)
	}
	if second.calls != 0 {
		t.Fatalf("cached verdict must not issue a request, got %d", second.calls)
	}
	if res.ProxyFlag != ProxyYes {
		t.Fatalf("cached verdict lost the proxy flag: %+v", res)
	}
}

// The provider timeout lives in the provider's own client on the direct path;
// an injected request path has no such client, so the service bounds the
// context instead.
func TestService_ClassifyViaAppliesProviderTimeout(t *testing.T) {
	fp := &fakeProvider{name: "fake"}
	svc := NewService(Config{
		CacheTTL: time.Hour,
		KeyFor:   func(string) string { return "test-key" },
		Settings: func() Settings {
			return Settings{Provider: "fake", Timeout: 50 * time.Millisecond, CacheTTL: time.Hour}
		},
		NewProvider: func(string, string, time.Duration) (Provider, error) { return fp, nil },
	})

	svc.ClassifyVia(context.Background(), netip.MustParseAddr("203.0.113.33"), &stubDoer{})

	if fp.seenCtx == nil {
		t.Fatal("provider was never called")
	}
	if _, ok := fp.seenCtx.Deadline(); !ok {
		t.Fatal("ClassifyVia must bound the provider request when a timeout is configured")
	}
}
