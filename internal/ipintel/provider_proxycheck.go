package ipintel

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// proxycheck.io — endpoint: https://proxycheck.io/v2/<ip>?key=<key>&vpn=1&risk=1
// Free account: 1,000 lookups/day. Response is keyed by the queried IP.
//
// Docs: https://proxycheck.io/api/
const proxyCheckEndpoint = "https://proxycheck.io/v2/"

type proxyCheckProvider struct {
	apiKey   string
	client   *http.Client
	endpoint string
}

func newProxyCheckProvider(apiKey string, timeout time.Duration) *proxyCheckProvider {
	return &proxyCheckProvider{
		apiKey:   strings.TrimSpace(apiKey),
		client:   newHTTPClient(timeout),
		endpoint: proxyCheckEndpoint,
	}
}

func (p *proxyCheckProvider) Name() string { return ProviderProxyCheck }

type proxyCheckEntry struct {
	Proxy    string `json:"proxy"`
	Type     string `json:"type"`
	Risk     *int   `json:"risk"`
	IsProxy  string `json:"is_proxy"` // v3 alias, kept for forward compatibility
	Provider string `json:"provider"`
}

func (p *proxyCheckProvider) Lookup(ctx context.Context, ip netip.Addr, do Doer) (Verdict, error) {
	if !ip.IsValid() {
		return Verdict{}, fmt.Errorf("ipintel: invalid IP")
	}
	q := url.Values{
		"vpn":  {"1"},
		"risk": {"1"},
		"asn":  {"1"},
	}
	if p.apiKey != "" {
		q.Set("key", p.apiKey)
	}
	endpoint := strings.TrimSuffix(p.endpoint, "/") + "/" + ip.String()
	raw := make(map[string]json.RawMessage)
	if err := getJSON(ctx, p.client, do, buildURL(endpoint, q), &raw); err != nil {
		return Verdict{}, err
	}

	status := decodeString(raw["status"])
	if status != "" && (strings.EqualFold(status, "error") || strings.EqualFold(status, "denied")) {
		return Verdict{}, fmt.Errorf("ipintel: proxycheck status %q: %s", status, decodeString(raw["message"]))
	}

	entryRaw, ok := raw[ip.String()]
	if !ok {
		return Verdict{}, fmt.Errorf("ipintel: proxycheck response missing entry for %s", ip)
	}
	var entry proxyCheckEntry
	if err := json.Unmarshal(entryRaw, &entry); err != nil {
		return Verdict{}, fmt.Errorf("ipintel: proxycheck decode entry: %w", err)
	}

	proxyAnswer := strings.ToLower(strings.TrimSpace(entry.Proxy))
	if proxyAnswer == "" {
		proxyAnswer = strings.ToLower(strings.TrimSpace(entry.IsProxy))
	}
	verdict := Verdict{Source: ProviderProxyCheck, RiskScore: entry.Risk}
	switch proxyAnswer {
	case "yes":
		verdict.IsProxy = boolPtr(true)
		verdict.Kind = proxyCheckKind(entry.Type)
		if strings.EqualFold(verdict.Kind, "vpn") {
			verdict.IsVPN = boolPtr(true)
		}
		if strings.EqualFold(verdict.Kind, "tor") {
			verdict.IsTor = boolPtr(true)
		}
	case "no":
		verdict.IsProxy = boolPtr(false)
		// With proxy=no the type field describes the access class
		// (Business / Residential / Hosting ...), so it maps onto the network
		// classification. When proxy=yes the same field holds the proxy kind
		// (VPN / Tor), which is not a network type.
		verdict.NetworkType = ParseNetworkType(entry.Type)
	}
	return verdict, nil
}

func proxyCheckKind(raw string) string {
	kind := strings.ToLower(strings.TrimSpace(raw))
	switch {
	case kind == "":
		return "proxy"
	case strings.Contains(kind, "tor"):
		return "tor"
	case strings.Contains(kind, "vpn"):
		return "vpn"
	case strings.Contains(kind, "hosting"), strings.Contains(kind, "datacenter"):
		return "datacenter"
	default:
		return "proxy"
	}
}

func decodeString(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s
	}
	return ""
}
