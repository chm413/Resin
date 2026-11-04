package node

import (
	"net/netip"
	"testing"
	"time"
)

func TestClassifyIPType(t *testing.T) {
	cases := []struct {
		observed, registered string
		want                 string
	}{
		{"HK", "hk", IPTypeNative},
		{"hk", "US", IPTypeBroadcast},
		{"", "US", IPTypeUnknown},
		{"HK", "", IPTypeUnknown},
	}
	for _, tc := range cases {
		got, _, _ := ClassifyIPType(tc.observed, tc.registered)
		if got != tc.want {
			t.Fatalf("ClassifyIPType(%q,%q): got %q want %q", tc.observed, tc.registered, got, tc.want)
		}
	}
}

func TestNodeEntryIPProfile(t *testing.T) {
	e := NewNodeEntry(Hash{}, nil, time.Now(), 0)
	ip := netip.MustParseAddr("203.0.113.20")
	e.SetEgressIP(ip)

	score := 42
	now := time.Now().Truncate(time.Second)
	e.SetIPProfile(IPProfile{
		Type:              IPTypeNative,
		ObservedCountry:   "hk",
		RegisteredCountry: "hk",
		ProxyFlag:         ProxyFlagYes,
		ProxyKind:         "vpn",
		ProxySource:       "test",
		RiskScore:         &score,
		ObservedAt:        now,
	})

	got := e.GetIPProfile()
	if got.IP != ip || got.Type != IPTypeNative || !got.IsProxy() {
		t.Fatalf("unexpected profile: %+v", got)
	}
	if got.RiskScore == nil || *got.RiskScore != 42 {
		t.Fatalf("risk score: %+v", got.RiskScore)
	}
	if !got.ObservedAt.Equal(now) {
		t.Fatalf("observed_at: got %v want %v", got.ObservedAt, now)
	}

	e.ClearIPProfile()
	cleared := e.GetIPProfile()
	if cleared.Type != "" || cleared.ProxyFlag != ProxyFlagUnknown || !cleared.ObservedAt.IsZero() {
		t.Fatalf("unexpected cleared profile: %+v", cleared)
	}
}
