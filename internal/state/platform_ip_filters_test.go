package state

import (
	"testing"
	"time"

	"github.com/Resinat/Resin/internal/model"
)

func TestStateRepo_PlatformIPFiltersRoundTrip(t *testing.T) {
	repo := newTestStateRepo(t)

	want := model.Platform{
		ID:                               "11111111-1111-1111-1111-111111111111",
		Name:                             "Filtered",
		StickyTTLNs:                      int64(time.Hour),
		RegexFilters:                     []string{"香港"},
		RegionFilters:                    []string{"hk", "!us"},
		ProxyFilter:                      "clean",
		IPTypeFilters:                    []string{"datacenter", "!cdn"},
		ReverseProxyMissAction:           "TREAT_AS_EMPTY",
		ReverseProxyEmptyAccountBehavior: "RANDOM",
		AllocationPolicy:                 "BALANCED",
		UpdatedAtNs:                      time.Now().UnixNano(),
	}
	if err := repo.UpsertPlatform(want); err != nil {
		t.Fatalf("upsert: %v", err)
	}

	got, err := repo.GetPlatform(want.ID)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if got.ProxyFilter != "clean" {
		t.Fatalf("proxy_filter: got %q want clean", got.ProxyFilter)
	}
	if len(got.IPTypeFilters) != 2 || got.IPTypeFilters[0] != "datacenter" || got.IPTypeFilters[1] != "!cdn" {
		t.Fatalf("ip_type_filters: got %v", got.IPTypeFilters)
	}

	// List must decode the same columns.
	list, err := repo.ListPlatforms()
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(list) != 1 {
		t.Fatalf("list size: got %d want 1", len(list))
	}
	if list[0].ProxyFilter != "clean" || len(list[0].IPTypeFilters) != 2 {
		t.Fatalf("listed filters: proxy=%q types=%v", list[0].ProxyFilter, list[0].IPTypeFilters)
	}

	// Empty filters normalise to "any" and an empty slice.
	want.ID = "22222222-2222-2222-2222-222222222222"
	want.Name = "Plain"
	want.ProxyFilter = ""
	want.IPTypeFilters = nil
	if err := repo.UpsertPlatform(want); err != nil {
		t.Fatalf("upsert plain: %v", err)
	}
	plain, err := repo.GetPlatform(want.ID)
	if err != nil {
		t.Fatalf("get plain: %v", err)
	}
	if plain.ProxyFilter != "any" {
		t.Fatalf("empty proxy_filter should store as any, got %q", plain.ProxyFilter)
	}
	if len(plain.IPTypeFilters) != 0 {
		t.Fatalf("expected no ip type filters, got %v", plain.IPTypeFilters)
	}
}
