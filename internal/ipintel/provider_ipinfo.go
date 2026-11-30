package ipintel

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// ipinfo.io — endpoint: https://ipinfo.io/<ip>/json?token=<token>
// Privacy Detection (`privacy.*`) requires a paid plan (Core and above).
//
// Docs: https://ipinfo.io/developers/privacy-detection-api
const ipinfoEndpoint = "https://ipinfo.io/"

type ipinfoProvider struct {
	apiKey   string
	client   *http.Client
	endpoint string
}

func newIPInfoProvider(apiKey string, timeout time.Duration) *ipinfoProvider {
	return &ipinfoProvider{
		apiKey:   strings.TrimSpace(apiKey),
		client:   newHTTPClient(timeout),
		endpoint: ipinfoEndpoint,
	}
}

func (p *ipinfoProvider) Name() string { return ProviderIPInfo }

type ipinfoResponse struct {
	Privacy *struct {
		VPN     bool `json:"vpn"`
		Proxy   bool `json:"proxy"`
		Tor     bool `json:"tor"`
		Relay   bool `json:"relay"`
		Hosting bool `json:"hosting"`
	} `json:"privacy"`
	Company *struct {
		Type string `json:"type"`
	} `json:"company"`
}

func (p *ipinfoProvider) Lookup(ctx context.Context, ip netip.Addr, do Doer) (Verdict, error) {
	if !ip.IsValid() {
		return Verdict{}, fmt.Errorf("ipintel: invalid IP")
	}
	q := url.Values{}
	if p.apiKey != "" {
		q.Set("token", p.apiKey)
	}
	var resp ipinfoResponse
	endpoint := strings.TrimSuffix(p.endpoint, "/") + "/" + ip.String() + "/json"
	if err := getJSON(ctx, p.client, do, buildURL(endpoint, q), &resp); err != nil {
		return Verdict{}, err
	}
	// Company type is available on every plan; privacy detection is not.
	verdict := Verdict{
		Source:      ProviderIPInfo,
		NetworkType: ParseNetworkType(resp.Company.Type),
	}
	if resp.Privacy == nil {
		// Plan does not include privacy detection: unknown, not "clean".
		return verdict, nil
	}

	v := resp.Privacy
	verdict.IsVPN = boolPtr(v.VPN)
	verdict.IsTor = boolPtr(v.Tor)
	verdict.IsHosting = boolPtr(v.Hosting)
	if verdict.NetworkType == "" && v.Hosting {
		verdict.NetworkType = TypeDatacenter
	}
	flagged := v.Proxy || v.VPN || v.Tor || v.Relay
	verdict.IsProxy = boolPtr(flagged)
	switch {
	case !flagged:
	case v.Tor:
		verdict.Kind = "tor"
	case v.VPN:
		verdict.Kind = "vpn"
	case v.Proxy:
		verdict.Kind = "proxy"
	case v.Relay:
		verdict.Kind = "relay"
	}
	return verdict, nil
}
