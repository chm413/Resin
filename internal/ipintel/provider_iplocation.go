package ipintel

import (
	"context"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// iplocation.net — endpoint: https://www.iplocation.net/ip-lookup?query=<ip>
//
// There is no public API for this page. The provider scrapes the
// server-rendered summary cards (VPN / Proxy / TOR / Fraud Score / Network
// Type). It is therefore marked experimental: markup changes, rate limiting or
// blocking can break it without notice, and it must stay disabled by default.
//
// Mapping rules (deliberately conservative):
//   - VPN/TOR "Detected" => proxy annotation yes.
//   - Proxy values such as "Tor", "VPN", "Public Proxy" => yes;
//     "Data Center" only sets IsDatacenter, because it describes network type
//     rather than confirmed proxy use.
//   - "Network Type" is normalized into the Type* network classification
//     (datacenter / cdn / isp / education / ...), which replaces the older
//     native/broadcast heuristic.
//   - Fraud Score is parsed as 0-100 when present.
const iplocationEndpoint = "https://www.iplocation.net/ip-lookup"

const (
	ProviderIPLocation = "iplocation"

	// iplocationBrowserUA is required: the site may reject non-browser agents.
	iplocationBrowserUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

type iplocationProvider struct {
	client   *http.Client
	endpoint string
}

func newIPLocationProvider(timeout time.Duration) *iplocationProvider {
	return &iplocationProvider{client: newHTTPClient(timeout), endpoint: iplocationEndpoint}
}

func (p *iplocationProvider) Name() string { return ProviderIPLocation }

// iplocationCardRE matches one summary card:
//
//	<p class="site-eyebrow">LABEL</p>
//	<p class="...">VALUE</p>
//
// Values may contain nested spans (e.g. Network Type).
var iplocationCardRE = regexp.MustCompile(`(?s)<p class="site-eyebrow">([^<]+)</p>\s*<p[^>]*>(.*?)</p>`)

var iplocationTagRE = regexp.MustCompile(`(?s)<[^>]*>`)

func (p *iplocationProvider) Lookup(ctx context.Context, ip netip.Addr, do Doer) (Verdict, error) {
	if !ip.IsValid() {
		return Verdict{}, fmt.Errorf("ipintel: invalid IP")
	}
	endpoint := p.endpoint + "?query=" + url.QueryEscape(ip.String())
	req, err := http.NewRequestWithContext(ctxOrBackground(ctx), http.MethodGet, endpoint, nil)
	if err != nil {
		return Verdict{}, err
	}
	req.Header.Set("User-Agent", iplocationBrowserUA)
	req.Header.Set("Accept", "text/html,application/xhtml+xml")

	resp, err := doRequest(do, p.client, req)
	if err != nil {
		return Verdict{}, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return Verdict{}, err
	}
	if resp.StatusCode != http.StatusOK {
		return Verdict{}, fmt.Errorf("ipintel: iplocation status %d", resp.StatusCode)
	}
	return parseIPLocationHTML(body)
}

func parseIPLocationHTML(body []byte) (Verdict, error) {
	page := string(body)
	if strings.Contains(page, "data-lookup-error-notice") {
		return Verdict{}, fmt.Errorf("ipintel: iplocation rejected the query")
	}

	cards := make(map[string]string, 16)
	for _, m := range iplocationCardRE.FindAllStringSubmatch(page, 64) {
		label := strings.TrimSpace(html.UnescapeString(m[1]))
		value := strings.TrimSpace(html.UnescapeString(iplocationTagRE.ReplaceAllString(m[2], " ")))
		value = strings.Join(strings.Fields(value), " ")
		if label != "" && value != "" {
			cards[strings.ToLower(label)] = value
		}
	}
	if len(cards) == 0 {
		return Verdict{}, fmt.Errorf("ipintel: iplocation response had no summary cards")
	}

	vpn := cards["vpn"]
	proxy := cards["proxy"]
	tor := cards["tor"]
	fraud := cards["fraud score"]
	networkType := ParseNetworkType(cards["network type"])

	if vpn == "" && proxy == "" && tor == "" {
		return Verdict{}, fmt.Errorf("ipintel: iplocation response missing security cards")
	}

	vpnDetected := iplocationDetected(vpn)
	torDetected := iplocationDetected(tor)
	proxyValue := strings.TrimSpace(proxy)
	proxyDetected := iplocationDetected(proxyValue)
	datacenter := networkType == TypeDatacenter || containsFold(proxyValue, "data center")

	isProxy := vpnDetected || torDetected || (proxyDetected && !containsFold(proxyValue, "data center"))

	verdict := Verdict{
		Source:       ProviderIPLocation,
		NetworkType:  networkType,
		IsVPN:        boolPtr(vpnDetected),
		IsTor:        boolPtr(torDetected),
		IsDatacenter: boolPtr(datacenter),
	}
	if vpnDetected || torDetected || proxyValue != "" {
		verdict.IsProxy = boolPtr(isProxy)
	}
	if isProxy {
		verdict.Kind = iplocationKind(proxyValue, vpnDetected, torDetected)
	}
	if score, ok := parseFraudScore(fraud); ok {
		verdict.RiskScore = &score
	}
	return verdict, nil
}

// iplocationDetected treats empty, "-", "not detected", "clean" and "no" as
// negative; any other non-empty label (Detected, Tor, Data Center, ...) counts
// as a positive signal.
func iplocationDetected(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "-", "n/a", "unknown", "not detected", "notdetected", "clean", "no", "none":
		return false
	default:
		return true
	}
}

func iplocationKind(proxyValue string, vpnDetected, torDetected bool) string {
	switch {
	case torDetected || containsFold(proxyValue, "tor"):
		return "tor"
	case vpnDetected || containsFold(proxyValue, "vpn"):
		return "vpn"
	case containsFold(proxyValue, "data center"), containsFold(proxyValue, "hosting"):
		return "datacenter"
	case containsFold(proxyValue, "residential"):
		return "residential-proxy"
	default:
		return "proxy"
	}
}

// parseFraudScore parses "0/100", "99 / 100" or a bare integer.
func parseFraudScore(raw string) (int, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, false
	}
	if idx := strings.IndexByte(raw, '/'); idx >= 0 {
		raw = raw[:idx]
	}
	raw = strings.TrimSpace(raw)
	score, err := strconv.Atoi(raw)
	if err != nil || score < 0 || score > 100 {
		return 0, false
	}
	return score, true
}

func containsFold(s, substr string) bool {
	return strings.Contains(strings.ToLower(s), strings.ToLower(substr))
}

func ctxOrBackground(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	return ctx
}
