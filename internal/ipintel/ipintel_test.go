package ipintel

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

func TestClassify(t *testing.T) {
	cases := []struct {
		observed, registered string
		wantType             string
	}{
		{"HK", "HK", TypeNative},
		{"us", "US", TypeNative},
		{"HK", "US", TypeBroadcast},
		{"", "US", TypeUnknown},
		{"US", "", TypeUnknown},
		{"", "", TypeUnknown},
	}
	for _, tc := range cases {
		got, _, _ := classify(tc.observed, tc.registered)
		if got != tc.wantType {
			t.Fatalf("classify(%q,%q): got %q want %q", tc.observed, tc.registered, got, tc.wantType)
		}
	}
}

type fakeProvider struct {
	name  string
	calls int
	v     Verdict
	err   error
}

func (f *fakeProvider) Name() string { return f.name }
func (f *fakeProvider) Lookup(_ context.Context, _ netip.Addr) (Verdict, error) {
	f.calls++
	return f.v, f.err
}

func TestService_LocalOnlyWhenProviderDisabled(t *testing.T) {
	svc := NewService(Config{
		GeoLookup: func(netip.Addr) (string, string) { return "hk", "us" },
	})
	res := svc.Classify(context.Background(), netip.MustParseAddr("203.0.113.9"))
	if res.Type != TypeBroadcast {
		t.Fatalf("type: got %q want broadcast", res.Type)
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
	fp := &fakeProvider{name: "fake", v: Verdict{IsProxy: &proxy, Kind: "vpn", RiskScore: &risk, Source: "fake"}}
	svc := NewService(Config{
		GeoLookup: func(netip.Addr) (string, string) { return "hk", "hk" },
		Provider:  fp,
		CacheTTL:  time.Hour,
	})
	ip := netip.MustParseAddr("203.0.113.10")
	res := svc.Classify(context.Background(), ip)
	if res.Type != TypeNative {
		t.Fatalf("type: got %q want native", res.Type)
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
	if res.Type != TypeNative {
		t.Fatalf("type should survive provider failure, got %q", res.Type)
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
		_, _ = w.Write([]byte(`{"is_proxy":false,"is_vpn":true,"is_tor":false,"is_datacenter":true,"location":{"country_code":"HK"}}`))
	}))
	defer srv.Close()

	p := newIPAPIISProvider("test-key", time.Second)
	p.endpoint = srv.URL
	v, err := p.Lookup(context.Background(), netip.MustParseAddr("203.0.113.12"))
	if err != nil {
		t.Fatalf("lookup: %v", err)
	}
	if v.IsProxy == nil || !*v.IsProxy {
		t.Fatalf("vpn should imply proxy: %+v", v)
	}
	if v.Kind != "vpn" {
		t.Fatalf("kind: got %q want vpn", v.Kind)
	}
}

func TestIPInfoProvider_NoPrivacyBlockMeansUnknown(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ip":"203.0.113.13","country":"HK"}`))
	}))
	defer srv.Close()

	p := newIPInfoProvider("", time.Second)
	p.endpoint = srv.URL
	v, err := p.Lookup(context.Background(), netip.MustParseAddr("203.0.113.13"))
	if err != nil {
		t.Fatalf("lookup: %v", err)
	}
	if v.IsProxy != nil {
		t.Fatalf("privacy absent should mean unknown, got %+v", v.IsProxy)
	}
}

func TestProxyCheckProvider_ParsesVerdict(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"status":"ok","203.0.113.14":{"proxy":"yes","type":"VPN","risk":82}}`))
	}))
	defer srv.Close()

	p := newProxyCheckProvider("k", time.Second)
	p.endpoint = srv.URL
	v, err := p.Lookup(context.Background(), netip.MustParseAddr("203.0.113.14"))
	if err != nil {
		t.Fatalf("lookup: %v", err)
	}
	if v.IsProxy == nil || !*v.IsProxy || v.Kind != "vpn" {
		t.Fatalf("unexpected verdict: %+v", v)
	}
	if v.RiskScore == nil || *v.RiskScore != 82 {
		t.Fatalf("risk score: %+v", v.RiskScore)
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
