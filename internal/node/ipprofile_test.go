package node

import (
	"net/netip"
	"testing"
	"time"
)

func TestIPTypeConstants(t *testing.T) {
	// Guard the wire values: they are persisted in cache.db and rendered by
	// the WebUI, so renaming them silently would break both.
	cases := map[string]string{
		IPTypeDatacenter:     "datacenter",
		IPTypeCDN:            "cdn",
		IPTypeISP:            "isp",
		IPTypeEducation:      "education",
		IPTypeGovernment:     "government",
		IPTypeOrganization:   "organization",
		IPTypeResidential:    "residential",
		IPTypeCorporateProxy: "corporate-proxy",
	}
	for got, want := range cases {
		if got != want {
			t.Errorf("IP type constant got %q want %q", got, want)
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
		Type:              IPTypeDatacenter,
		ObservedCountry:   "hk",
		RegisteredCountry: "hk",
		ProxyFlag:         ProxyFlagYes,
		ProxyKind:         "vpn",
		ProxySource:       "test",
		RiskScore:         &score,
		ObservedAt:        now,
	})

	got := e.GetIPProfile()
	if got.IP != ip || got.Type != IPTypeDatacenter || !got.IsProxy() {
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
