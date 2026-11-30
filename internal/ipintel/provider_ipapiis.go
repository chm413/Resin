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

// ipapi.is — endpoint: https://api.ipapi.is/?q=<ip>&key=<key>
// Free account: 1,000 lookups/day. Detection flags require an API key;
// anonymous requests only return ownership/location.
//
// Docs: https://ipapi.is/docs.html
const ipapiISEndpoint = "https://api.ipapi.is/"

type ipapiISProvider struct {
	apiKey   string
	client   *http.Client
	endpoint string
}

func newIPAPIISProvider(apiKey string, timeout time.Duration) *ipapiISProvider {
	return &ipapiISProvider{
		apiKey:   strings.TrimSpace(apiKey),
		client:   newHTTPClient(timeout),
		endpoint: ipapiISEndpoint,
	}
}

func (p *ipapiISProvider) Name() string { return ProviderIPAPIIS }

type ipapiISResponse struct {
	IsProxy      *bool `json:"is_proxy"`
	IsVPN        *bool `json:"is_vpn"`
	IsTor        *bool `json:"is_tor"`
	IsDatacenter *bool `json:"is_datacenter"`
	IsAbuser     *bool `json:"is_abuser"`
	Location     struct {
		CountryCode string `json:"country_code"`
	} `json:"location"`
	ASN struct {
		Country string `json:"country"`
		Type    string `json:"type"`
	} `json:"asn"`
	Company struct {
		Type string `json:"type"`
	} `json:"company"`
}

func (p *ipapiISProvider) Lookup(ctx context.Context, ip netip.Addr, do Doer) (Verdict, error) {
	if !ip.IsValid() {
		return Verdict{}, fmt.Errorf("ipintel: invalid IP")
	}
	q := url.Values{"q": {ip.String()}}
	if p.apiKey != "" {
		q.Set("key", p.apiKey)
	}
	var resp ipapiISResponse
	if err := getJSON(ctx, p.client, do, buildURL(p.endpoint, q), &resp); err != nil {
		return Verdict{}, err
	}

	verdict := Verdict{
		IsVPN:        resp.IsVPN,
		IsTor:        resp.IsTor,
		IsDatacenter: resp.IsDatacenter,
		IsAbuser:     resp.IsAbuser,
		Source:       ProviderIPAPIIS,
	}
	// ASN type is the coarse RIR classification; company type is more
	// specific. Prefer the ASN value and fall back to the company one.
	verdict.NetworkType = ParseNetworkType(resp.ASN.Type)
	if verdict.NetworkType == "" {
		verdict.NetworkType = ParseNetworkType(resp.Company.Type)
	}
	if verdict.NetworkType == "" && isTrue(resp.IsDatacenter) {
		verdict.NetworkType = TypeDatacenter
	}
	// A VPN exit or Tor node is, operationally, an anonymizing proxy.
	flagged := isTrue(resp.IsProxy) || isTrue(resp.IsVPN) || isTrue(resp.IsTor)
	if resp.IsProxy != nil || resp.IsVPN != nil || resp.IsTor != nil {
		verdict.IsProxy = boolPtr(flagged)
	}
	verdict.Kind = ipapiISKind(resp, flagged)
	return verdict, nil
}

func ipapiISKind(resp ipapiISResponse, flagged bool) string {
	switch {
	case !flagged:
		return ""
	case isTrue(resp.IsTor):
		return "tor"
	case isTrue(resp.IsVPN):
		return "vpn"
	case isTrue(resp.IsProxy):
		return "proxy"
	default:
		return "proxy"
	}
}

func isTrue(v *bool) bool { return v != nil && *v }
