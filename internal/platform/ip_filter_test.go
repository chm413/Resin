package platform

import (
	"testing"
	"time"

	"github.com/Resinat/Resin/internal/node"
)

func TestMatchProxyFilter(t *testing.T) {
	cases := []struct {
		flag   int32
		filter string
		want   bool
	}{
		{node.ProxyFlagYes, "", true},
		{node.ProxyFlagNo, "any", true},
		{node.ProxyFlagYes, "proxy", true},
		{node.ProxyFlagNo, "proxy", false},
		{node.ProxyFlagUnknown, "proxy", false},
		{node.ProxyFlagNo, "clean", true},
		{node.ProxyFlagYes, "clean", false},
		{node.ProxyFlagUnknown, "clean", false},
		{node.ProxyFlagUnknown, "unknown", true},
		{node.ProxyFlagYes, "unknown", false},
		// Case-insensitive input.
		{node.ProxyFlagYes, "PROXY", true},
	}
	for _, tc := range cases {
		if got := MatchProxyFilter(tc.flag, tc.filter); got != tc.want {
			t.Errorf("MatchProxyFilter(%d, %q): got %v want %v", tc.flag, tc.filter, got, tc.want)
		}
	}
}

func TestMatchIPTypeFilter(t *testing.T) {
	cases := []struct {
		ipType  string
		filters []string
		want    bool
	}{
		{"", nil, true},
		{"datacenter", nil, true},
		{"datacenter", []string{"datacenter"}, true},
		{"residential", []string{"datacenter"}, false},
		{"", []string{"datacenter"}, false},
		{"datacenter", []string{"!datacenter"}, false},
		{"isp", []string{"!datacenter"}, true},
		{"ISP", []string{"isp"}, true},
		{"datacenter", []string{"datacenter", "cdn"}, true},
		{"education", []string{"datacenter", "cdn"}, false},
		// Include and exclude together: exclusion wins.
		{"datacenter", []string{"datacenter", "!datacenter"}, false},
	}
	for _, tc := range cases {
		if got := MatchIPTypeFilter(tc.ipType, tc.filters); got != tc.want {
			t.Errorf("MatchIPTypeFilter(%q, %v): got %v want %v", tc.ipType, tc.filters, got, tc.want)
		}
	}
}

func TestValidateIPTypeFilters(t *testing.T) {
	if err := ValidateIPTypeFilters([]string{"datacenter", "!cdn", "ISP"}); err != nil {
		t.Fatalf("valid filters rejected: %v", err)
	}
	if err := ValidateIPTypeFilters([]string{"datacenter", "not-a-type"}); err == nil {
		t.Fatal("unknown type should be rejected")
	}
	if err := ValidateIPTypeFilters([]string{"!"}); err == nil {
		t.Fatal("empty negation target should be rejected")
	}
}

func TestValidateProxyFilter(t *testing.T) {
	for _, v := range []string{"", "any", "proxy", "clean", "unknown", "PROXY"} {
		if err := ValidateProxyFilter(v); err != nil {
			t.Errorf("ValidateProxyFilter(%q) unexpected error: %v", v, err)
		}
	}
	if err := ValidateProxyFilter("dirty"); err == nil {
		t.Fatal("unsupported value should be rejected")
	}
}

// TestPlatformMatch_IPProfileFilters exercises the full Match path: the two new
// conditions must be able to reject an otherwise routable node.
func TestPlatformMatch_IPProfileFilters(t *testing.T) {
	base := func(ipType string, flag int32) *node.NodeEntry {
		entry := makeFullyRoutableEntry(makeHash(`{"type":"ss"}`), "sub1")
		entry.SetIPProfile(node.IPProfile{
			Type:       ipType,
			ProxyFlag:  flag,
			ObservedAt: time.Now(),
		})
		return entry
	}

	newPlatform := func(proxyFilter string, ipFilters []string) *Platform {
		return NewConfiguredPlatform(
			"p1", "Test", node.TagFilter{}, nil,
			proxyFilter, ipFilters,
			int64(time.Hour), string(ReverseProxyMissActionTreatAsEmpty),
			string(ReverseProxyEmptyAccountBehaviorRandom), "", "", false,
		)
	}

	cases := []struct {
		name    string
		ipType  string
		flag    int32
		proxy   string
		types   []string
		matched bool
	}{
		{"no filters", "datacenter", node.ProxyFlagNo, "", nil, true},
		{"proxy filter rejects clean", "datacenter", node.ProxyFlagNo, "proxy", nil, false},
		{"proxy filter accepts flagged", "datacenter", node.ProxyFlagYes, "proxy", nil, true},
		{"clean filter accepts unflagged", "datacenter", node.ProxyFlagNo, "clean", nil, true},
		{"clean filter rejects unknown", "datacenter", node.ProxyFlagUnknown, "clean", nil, false},
		{"type include matches", "datacenter", node.ProxyFlagNo, "", []string{"datacenter"}, true},
		{"type include mismatches", "residential", node.ProxyFlagNo, "", []string{"datacenter"}, false},
		{"type excluded", "datacenter", node.ProxyFlagNo, "", []string{"!datacenter"}, false},
		{"type negation keeps others", "isp", node.ProxyFlagNo, "", []string{"!datacenter"}, true},
		{"unknown type blocked by include", "", node.ProxyFlagNo, "", []string{"datacenter"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := newPlatform(tc.proxy, tc.types)
			entry := base(tc.ipType, tc.flag)
			if got := p.evaluateNode(entry, alwaysLookup, usGeoLookup); got != tc.matched {
				t.Fatalf("Match: got %v want %v", got, tc.matched)
			}
		})
	}
}
