package ipintel

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"testing"
	"time"
)

func buildIPLocationHTML(vpn, proxy, tor, fraud, networkType string) string {
	return `<html><body>
<div class="mt-5 site-stat-list site-stat-list-4">
  <div><p class="site-eyebrow">VPN</p><p class="mt-1">` + vpn + `</p></div>
  <div><p class="site-eyebrow">Proxy</p><p class="mt-1">` + proxy + `</p></div>
  <div><p class="site-eyebrow">TOR</p><p class="mt-1">` + tor + `</p></div>
  <div><p class="site-eyebrow">Fraud Score</p><p class="mt-1">` + fraud + `</p></div>
</div>
<div class="site-card"><p class="site-eyebrow">Network Type</p>
  <p class="mt-2"><span class="min-w-0 break-words">` + networkType + `</span></p>
</div>
</body></html>`
}

func TestParseIPLocationHTML_TorDetected(t *testing.T) {
	v, err := parseIPLocationHTML([]byte(buildIPLocationHTML(
		"Not detected", "Tor", "Detected", "99/100", "(DCH) - Data Center",
	)))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if v.IsProxy == nil || !*v.IsProxy {
		t.Fatalf("expected proxy yes: %+v", v)
	}
	if v.IsTor == nil || !*v.IsTor {
		t.Fatalf("expected tor yes: %+v", v)
	}
	if v.Kind != "tor" {
		t.Fatalf("kind: got %q want tor", v.Kind)
	}
	if v.RiskScore == nil || *v.RiskScore != 99 {
		t.Fatalf("risk score: %+v", v.RiskScore)
	}
	if v.IsDatacenter == nil || !*v.IsDatacenter {
		t.Fatalf("expected datacenter yes: %+v", v)
	}
	if v.NetworkType != TypeDatacenter {
		t.Fatalf("network type: got %q want %q", v.NetworkType, TypeDatacenter)
	}
	if v.Source != ProviderIPLocation {
		t.Fatalf("source: got %q", v.Source)
	}
}

func TestParseIPLocationHTML_DataCenterIsNotProxy(t *testing.T) {
	v, err := parseIPLocationHTML([]byte(buildIPLocationHTML(
		"Not detected", "Data Center", "Not detected", "0/100", "(CDN) - Content Delivery Network",
	)))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if v.IsProxy == nil || *v.IsProxy {
		t.Fatalf("data center alone must not be a proxy flag: %+v", v.IsProxy)
	}
	if v.IsDatacenter == nil || !*v.IsDatacenter {
		t.Fatalf("expected datacenter yes: %+v", v)
	}
	if v.Kind != "" {
		t.Fatalf("kind: got %q want empty", v.Kind)
	}
	if v.NetworkType != TypeCDN {
		t.Fatalf("network type: got %q want %q", v.NetworkType, TypeCDN)
	}
	if v.RiskScore == nil || *v.RiskScore != 0 {
		t.Fatalf("risk score: %+v", v.RiskScore)
	}
}

func TestParseIPLocationHTML_Clean(t *testing.T) {
	v, err := parseIPLocationHTML([]byte(buildIPLocationHTML(
		"Not detected", "Not detected", "Not detected", "0/100", "(ISP) - Fixed Line ISP",
	)))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if v.IsProxy == nil || *v.IsProxy {
		t.Fatalf("expected proxy no: %+v", v)
	}
	if v.IsDatacenter == nil || *v.IsDatacenter {
		t.Fatalf("expected datacenter no: %+v", v)
	}
}

func TestParseIPLocationHTML_ErrorNotice(t *testing.T) {
	body := `<html><body><div class="ip-lookup-result-notice ip-lookup-error-notice" role="alert" data-lookup-error-notice>
<p>Error: Invalid input address, not-an-ip.</p></div></body></html>`
	if _, err := parseIPLocationHTML([]byte(body)); err == nil {
		t.Fatal("expected error for error notice")
	}
}

func TestParseIPLocationHTML_NoCards(t *testing.T) {
	if _, err := parseIPLocationHTML([]byte(`<html><body>nothing</body></html>`)); err == nil {
		t.Fatal("expected error for empty page")
	}
}

func TestIPLocationProvider_RequestShape(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("query"); got != "203.0.113.30" {
			t.Fatalf("query: got %q", got)
		}
		if ua := r.Header.Get("User-Agent"); ua != iplocationBrowserUA {
			t.Fatalf("user-agent: got %q", ua)
		}
		_, _ = w.Write([]byte(buildIPLocationHTML("Detected", "VPN", "Not detected", "80/100", "(DCH) - Data Center")))
	}))
	defer srv.Close()

	p := newIPLocationProvider(time.Second)
	p.endpoint = srv.URL
	v, err := p.Lookup(context.Background(), netip.MustParseAddr("203.0.113.30"), nil)
	if err != nil {
		t.Fatalf("lookup: %v", err)
	}
	if v.IsProxy == nil || !*v.IsProxy || v.Kind != "vpn" {
		t.Fatalf("unexpected verdict: %+v", v)
	}
}

// TestIPLocationProvider_Live hits the real site. It is opt-in because it is
// an unofficial scrape: run with RESIN_LIVE_IPLOCATION_TEST=1.
func TestIPLocationProvider_Live(t *testing.T) {
	if os.Getenv("RESIN_LIVE_IPLOCATION_TEST") != "1" {
		t.Skip("set RESIN_LIVE_IPLOCATION_TEST=1 to run the live scrape test")
	}
	p := newIPLocationProvider(20 * time.Second)
	v, err := p.Lookup(context.Background(), netip.MustParseAddr("1.1.1.1"), nil)
	if err != nil {
		t.Fatalf("live lookup: %v", err)
	}
	if v.Source != ProviderIPLocation {
		t.Fatalf("source: got %q", v.Source)
	}
	if v.IsProxy == nil {
		t.Fatal("expected a proxy verdict from live page")
	}
	risk := -1
	if v.RiskScore != nil {
		risk = *v.RiskScore
	}
	t.Logf("live verdict: proxy=%v vpn=%v tor=%v datacenter=%v risk=%d",
		*v.IsProxy, boolValue(v.IsVPN), boolValue(v.IsTor), boolValue(v.IsDatacenter), risk)
}

func boolValue(v *bool) bool { return v != nil && *v }

func TestRequiresAPIKey(t *testing.T) {
	for _, name := range []string{"none", "", "iplocation"} {
		if RequiresAPIKey(name) {
			t.Fatalf("%q should not require a key", name)
		}
	}
	for _, name := range []string{"ipapiis", "ipinfo", "proxycheck"} {
		if !RequiresAPIKey(name) {
			t.Fatalf("%q should require a key", name)
		}
	}
}
