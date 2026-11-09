package node

import (
	"net/netip"
	"strings"
	"time"
)

// IP type classification values.
//
// This describes how an address is actually used, as reported by the active
// reputation provider: data center, CDN, fixed-line ISP, education network and
// so on. It replaces the older native/broadcast heuristic, which only compared
// the registered country with the observed one and could not distinguish a
// hosting provider from a residential line.
const (
	IPTypeUnknown        = ""
	IPTypeDatacenter     = "datacenter"      // (DCH)
	IPTypeCDN            = "cdn"             // (CDN)
	IPTypeISP            = "isp"             // (ISP)
	IPTypeMobile         = "mobile"          // (MOB)
	IPTypeResidential    = "residential"     // (RES)
	IPTypeCommercial     = "commercial"      // (COM)
	IPTypeOrganization   = "organization"    // (ORG)
	IPTypeEducation      = "education"       // (EDU)
	IPTypeGovernment     = "government"      // (GOV)
	IPTypeMilitary       = "military"        // (MIL)
	IPTypeSearchEngine   = "search-engine"   // (SES)
	IPTypeCorporateProxy = "corporate-proxy" // (CPN)
	IPTypeSatellite      = "satellite"       // (SAT)
)

// ProxyFlag is a tri-state proxy annotation.
const (
	ProxyFlagUnknown int32 = 0
	ProxyFlagYes     int32 = 1
	ProxyFlagNo      int32 = 2
)

// IPProfile is the derived intelligence for a node's egress IP.
type IPProfile struct {
	IP                netip.Addr
	Type              string
	ObservedCountry   string
	RegisteredCountry string

	// ProxyFlag is ProxyFlagUnknown/Yes/No. IsProxy is true only when flagged.
	ProxyFlag   int32
	ProxyKind   string // e.g. "proxy", "vpn", "tor", "hosting"
	ProxySource string
	RiskScore   *int

	ObservedAt time.Time
}

// IsProxy reports whether the profile has a positive proxy annotation.
func (p IPProfile) IsProxy() bool {
	return p.ProxyFlag == ProxyFlagYes
}

// GetIPProfile returns a snapshot of the node's stored IP profile.
func (e *NodeEntry) GetIPProfile() IPProfile {
	if e == nil {
		return IPProfile{}
	}
	p := IPProfile{
		IP:        e.GetEgressIP(),
		ProxyFlag: e.ipProxyFlag.Load(),
	}
	if updated := e.ipProfileUpdated.Load(); updated != 0 {
		p.ObservedAt = time.Unix(0, updated)
	}
	if ptr := e.ipType.Load(); ptr != nil {
		p.Type = *ptr
	}
	if ptr := e.ipObservedCountry.Load(); ptr != nil {
		p.ObservedCountry = *ptr
	}
	if ptr := e.ipRegisteredCountry.Load(); ptr != nil {
		p.RegisteredCountry = *ptr
	}
	if ptr := e.ipProxyKind.Load(); ptr != nil {
		p.ProxyKind = *ptr
	}
	if ptr := e.ipProxySource.Load(); ptr != nil {
		p.ProxySource = *ptr
	}
	p.RiskScore = e.ipRiskScore.Load()
	return p
}

// SetIPProfile stores a derived IP profile on the node.
// Empty Type/Country values clear the corresponding fields.
func (e *NodeEntry) SetIPProfile(p IPProfile) {
	if e == nil {
		return
	}
	e.ipType.Store(stringPtrOrNil(p.Type))
	e.ipObservedCountry.Store(stringPtrOrNil(p.ObservedCountry))
	e.ipRegisteredCountry.Store(stringPtrOrNil(p.RegisteredCountry))
	e.ipProxyFlag.Store(p.ProxyFlag)
	e.ipProxyKind.Store(stringPtrOrNil(p.ProxyKind))
	e.ipProxySource.Store(stringPtrOrNil(p.ProxySource))
	if p.RiskScore != nil {
		score := *p.RiskScore
		e.ipRiskScore.Store(&score)
	} else {
		e.ipRiskScore.Store(nil)
	}
	observedAt := p.ObservedAt
	if observedAt.IsZero() {
		observedAt = time.Now()
	}
	e.ipProfileUpdated.Store(observedAt.UnixNano())
}

// ClearIPProfile wipes all derived IP intelligence (used when the egress IP
// changes and the old profile no longer applies).
func (e *NodeEntry) ClearIPProfile() {
	if e == nil {
		return
	}
	e.ipType.Store(nil)
	e.ipObservedCountry.Store(nil)
	e.ipRegisteredCountry.Store(nil)
	e.ipProxyFlag.Store(ProxyFlagUnknown)
	e.ipProxyKind.Store(nil)
	e.ipProxySource.Store(nil)
	e.ipRiskScore.Store(nil)
	e.ipProfileUpdated.Store(0)
}

// ProxyFlag returns the stored tri-state proxy annotation.
func (e *NodeEntry) ProxyFlag() int32 {
	if e == nil {
		return ProxyFlagUnknown
	}
	return e.ipProxyFlag.Load()
}

// IPType returns the stored network type (one of the IPType* constants), or ""
// when the provider has not classified the address yet.
func (e *NodeEntry) IPType() string {
	if e == nil {
		return ""
	}
	ptr := e.ipType.Load()
	if ptr == nil {
		return ""
	}
	return *ptr
}

func stringPtrOrNil(v string) *string {
	v = strings.TrimSpace(v)
	if v == "" {
		return nil
	}
	return &v
}
