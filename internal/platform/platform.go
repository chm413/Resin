package platform

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"sync"

	"github.com/Resinat/Resin/internal/ipintel"
	"github.com/Resinat/Resin/internal/node"
)

// DefaultPlatformID is the well-known UUID of the built-in Default platform.
const DefaultPlatformID = "00000000-0000-0000-0000-000000000000"

// DefaultPlatformName is the built-in platform name.
const DefaultPlatformName = "Default"

// GeoLookupFunc resolves an IP address to a lowercase ISO country code.
type GeoLookupFunc func(netip.Addr) string

// PoolRangeFunc iterates all nodes in the global pool.
type PoolRangeFunc func(fn func(node.Hash, *node.NodeEntry) bool)

// GetEntryFunc retrieves a node entry from the global pool by hash.
type GetEntryFunc func(node.Hash) (*node.NodeEntry, bool)

// Platform represents a routing platform with its filtered routable view.
type Platform struct {
	ID   string
	Name string

	// Filter configuration.
	RegexFilters  node.TagFilter
	RegionFilters []string // lowercase ISO codes, supports negation "!xx"
	// ProxyFilter restricts nodes by proxy annotation: "" / "any", "proxy",
	// "clean" or "unknown".
	ProxyFilter string
	// IPTypeFilters restricts nodes by network type, supports negation "!type".
	IPTypeFilters []string

	// Other config fields.
	StickyTTLNs                      int64
	ReverseProxyMissAction           string
	ReverseProxyEmptyAccountBehavior string
	ReverseProxyFixedAccountHeader   string
	ReverseProxyFixedAccountHeaders  []string
	AllocationPolicy                 AllocationPolicy
	PassiveCircuitBreakerDisabled    bool

	// Routable view & its lock.
	// viewMu serializes both FullRebuild and NotifyDirty.
	view   *RoutableView
	viewMu sync.Mutex
}

// NewPlatform creates a Platform with an empty routable view.
// The regex slice is treated as MUST rules for compatibility with internal callers.
func NewPlatform(id, name string, regexFilters []*regexp.Regexp, regionFilters []string) *Platform {
	return NewPlatformWithTagFilter(id, name, node.TagFilter{Must: regexFilters}, regionFilters)
}

// NewPlatformWithTagFilter creates a Platform with compiled line-oriented tag rules.
func NewPlatformWithTagFilter(id, name string, regexFilters node.TagFilter, regionFilters []string) *Platform {
	return &Platform{
		ID:            id,
		Name:          name,
		RegexFilters:  regexFilters,
		RegionFilters: regionFilters,
		view:          NewRoutableView(),
	}
}

// View returns the platform's routable view as a read-only interface.
// External callers cannot Add/Remove/Clear — only FullRebuild and NotifyDirty can mutate.
func (p *Platform) View() ReadOnlyView {
	return p.view
}

// FullRebuild clears the routable view and re-evaluates all nodes from the pool.
// Acquires viewMu — any concurrent NotifyDirty calls block until rebuild completes.
func (p *Platform) FullRebuild(
	poolRange PoolRangeFunc,
	subLookup node.SubLookupFunc,
	geoLookup GeoLookupFunc,
) {
	p.viewMu.Lock()
	defer p.viewMu.Unlock()

	p.view.Clear()
	poolRange(func(h node.Hash, entry *node.NodeEntry) bool {
		if p.evaluateNode(entry, subLookup, geoLookup) {
			p.view.Add(h)
		}
		return true
	})
}

// NotifyDirty re-evaluates a single node and adds/removes it from the view.
// Acquires viewMu — serialized with FullRebuild.
func (p *Platform) NotifyDirty(
	h node.Hash,
	getEntry GetEntryFunc,
	subLookup node.SubLookupFunc,
	geoLookup GeoLookupFunc,
) {
	p.viewMu.Lock()
	defer p.viewMu.Unlock()

	entry, ok := getEntry(h)
	if !ok {
		// Node was deleted from pool.
		p.view.Remove(h)
		return
	}

	if p.evaluateNode(entry, subLookup, geoLookup) {
		p.view.Add(h)
	} else {
		p.view.Remove(h)
	}
}

// evaluateNode checks all filter conditions for platform routability.
func (p *Platform) evaluateNode(
	entry *node.NodeEntry,
	subLookup node.SubLookupFunc,
	geoLookup GeoLookupFunc,
) bool {
	// 0. Disabled nodes are never routable.
	if entry.IsDisabledBySubscriptions(subLookup) {
		return false
	}

	// 1. Healthy for routing (outbound ready + circuit not open).
	if !entry.IsHealthy() {
		return false
	}

	// 2. Tag regex match.
	if !entry.MatchTagFilter(p.RegexFilters, subLookup) {
		return false
	}

	// 3. Egress IP must be known.
	egressIP := entry.GetEgressIP()
	if !egressIP.IsValid() {
		return false
	}

	// 4. Proxy annotation filter.
	if !MatchProxyFilter(entry.ProxyFlag(), p.ProxyFilter) {
		return false
	}

	// 5. Network type filter.
	if !MatchIPTypeFilter(entry.IPType(), p.IPTypeFilters) {
		return false
	}

	// 6. Region filter (when configured).
	if len(p.RegionFilters) > 0 {
		region := entry.GetRegion(geoLookup)
		if !MatchRegionFilter(region, p.RegionFilters) {
			return false
		}
	}

	// 7. Has at least one latency record.
	if !entry.HasLatency() {
		return false
	}

	return true
}

// Proxy filter values accepted by ProxyFilter.
const (
	ProxyFilterAny     = "any"
	ProxyFilterProxy   = "proxy"
	ProxyFilterClean   = "clean"
	ProxyFilterUnknown = "unknown"
)

// NormalizeProxyFilter lowercases and validates a proxy filter value, mapping
// empty input to "any".
func NormalizeProxyFilter(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case ProxyFilterProxy:
		return ProxyFilterProxy
	case ProxyFilterClean:
		return ProxyFilterClean
	case ProxyFilterUnknown:
		return ProxyFilterUnknown
	default:
		return ProxyFilterAny
	}
}

// ValidateProxyFilter rejects values outside the supported set.
func ValidateProxyFilter(value string) error {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", ProxyFilterAny, ProxyFilterProxy, ProxyFilterClean, ProxyFilterUnknown:
		return nil
	default:
		return fmt.Errorf("proxy_filter: must be one of any, proxy, clean, unknown (got %q)", value)
	}
}

// MatchProxyFilter applies the proxy annotation filter. "any" matches all;
// the other values require an exact tri-state match, so "clean" never matches
// an unknown annotation.
func MatchProxyFilter(flag int32, filter string) bool {
	switch NormalizeProxyFilter(filter) {
	case ProxyFilterProxy:
		return flag == node.ProxyFlagYes
	case ProxyFilterClean:
		return flag == node.ProxyFlagNo
	case ProxyFilterUnknown:
		return flag == node.ProxyFlagUnknown
	default:
		return true
	}
}

// NormalizeIPTypeFilters lowercases and trims the filter entries, keeping the
// "!" negation prefix.
func NormalizeIPTypeFilters(filters []string) []string {
	out := make([]string, 0, len(filters))
	for _, f := range filters {
		v := strings.ToLower(strings.TrimSpace(f))
		if v == "" {
			continue
		}
		out = append(out, v)
	}
	return out
}

// ValidateIPTypeFilters rejects unknown network types.
func ValidateIPTypeFilters(filters []string) error {
	for i, f := range filters {
		value := strings.ToLower(strings.TrimSpace(f))
		if len(value) > 0 && value[0] == '!' {
			value = value[1:]
		}
		if value == "" {
			return fmt.Errorf("ip_type_filters[%d]: empty network type", i)
		}
		if !ipintel.IsKnownType(value) {
			return fmt.Errorf(
				"ip_type_filters[%d]: unknown network type %q (allowed: %s)",
				i, value, strings.Join(ipintel.KnownTypes(), ", "),
			)
		}
	}
	return nil
}

// MatchIPTypeFilter applies include/exclude network type filters.
// Positive entries build an include set, "!" entries build an exclude set.
// Nodes without a known type never match when an include set is configured.
func MatchIPTypeFilter(ipType string, filters []string) bool {
	if len(filters) == 0 {
		return true
	}
	ipType = strings.ToLower(strings.TrimSpace(ipType))
	if ipType == "" {
		return false
	}

	included := false
	hasInclude := false
	for _, f := range filters {
		value := strings.ToLower(strings.TrimSpace(f))
		if value == "" {
			continue
		}
		if value[0] == '!' {
			if ipType == value[1:] {
				return false
			}
			continue
		}
		hasInclude = true
		if ipType == value {
			included = true
		}
	}
	if hasInclude {
		return included
	}
	return true
}

// MatchRegionFilter applies include/exclude region filters.
// Positive entries (xx) build an include set; negative entries (!xx) build an exclude set.
// Unknown regions never match when region filters are configured.
// Final result is: region known AND (include empty OR region in include) AND (region not in exclude).
func MatchRegionFilter(region string, filters []string) bool {
	if len(filters) == 0 {
		return true
	}
	if region == "" {
		return false
	}

	included := false
	hasInclude := false

	for _, filter := range filters {
		if len(filter) > 0 && filter[0] == '!' {
			if region == filter[1:] {
				return false
			}
			continue
		}
		hasInclude = true
		if region == filter {
			included = true
		}
	}

	if hasInclude && !included {
		return false
	}
	return true
}
