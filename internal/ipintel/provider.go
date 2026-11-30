package ipintel

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// SupportedProviders lists the provider names accepted by NewProvider.
var SupportedProviders = []string{
	ProviderNone, ProviderIPAPIIS, ProviderIPInfo, ProviderProxyCheck, ProviderIPLocation,
}

const (
	ProviderNone       = "none"
	ProviderIPAPIIS    = "ipapiis"
	ProviderIPInfo     = "ipinfo"
	ProviderProxyCheck = "proxycheck"
)

// RequiresAPIKey reports whether the named provider needs a key.
func RequiresAPIKey(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "", ProviderNone, ProviderIPLocation:
		return false
	default:
		return true
	}
}

// DefaultTimeout bounds a single provider lookup.
const DefaultTimeout = 8 * time.Second

// NewProvider builds a provider by name. An unknown name is an error; an empty
// or "none" name returns (nil, nil) meaning "no reputation lookups".
func NewProvider(name, apiKey string, timeout time.Duration) (Provider, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "", ProviderNone:
		return nil, nil
	case ProviderIPAPIIS:
		return newIPAPIISProvider(apiKey, timeout), nil
	case ProviderIPInfo:
		return newIPInfoProvider(apiKey, timeout), nil
	case ProviderProxyCheck:
		return newProxyCheckProvider(apiKey, timeout), nil
	case ProviderIPLocation:
		return newIPLocationProvider(timeout), nil
	default:
		return nil, fmt.Errorf("ipintel: unknown provider %q (supported: %s)", name, strings.Join(SupportedProviders, ", "))
	}
}

func newHTTPClient(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	return &http.Client{Timeout: timeout}
}

// Doer executes a provider HTTP request. *http.Client satisfies it.
//
// A non-nil Doer replaces the provider's built-in direct client, which lets the
// caller send the lookup through a proxy node's egress — the same path the
// egress-IP probe already uses. Callers that must not use the node's network
// pass nil and keep the provider's own client.
type Doer interface {
	Do(req *http.Request) (*http.Response, error)
}

// doRequest runs req through do when a Doer is supplied, else through client.
func doRequest(do Doer, client *http.Client, req *http.Request) (*http.Response, error) {
	if do != nil {
		return do.Do(req)
	}
	return client.Do(req)
}

// getJSON performs a GET and decodes a JSON body into out.
func getJSON(ctx context.Context, client *http.Client, do Doer, rawURL string, out any) error {
	if ctx == nil {
		ctx = context.Background()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := doRequest(do, client, req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("ipintel: provider status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("ipintel: decode response: %w", err)
	}
	return nil
}

func buildURL(base string, query url.Values) string {
	if len(query) == 0 {
		return base
	}
	return base + "?" + query.Encode()
}

func boolPtr(v bool) *bool { return &v }
