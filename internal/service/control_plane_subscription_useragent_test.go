package service

import (
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/Resinat/Resin/internal/state"
	"github.com/Resinat/Resin/internal/topology"
)

func newUserAgentTestService(t *testing.T) *ControlPlaneService {
	t.Helper()
	dir := t.TempDir()
	engine, closer, err := state.PersistenceBootstrap(
		filepath.Join(dir, "state"),
		filepath.Join(dir, "cache"),
	)
	if err != nil {
		t.Fatalf("PersistenceBootstrap: %v", err)
	}
	t.Cleanup(func() { _ = closer.Close() })

	subMgr := topology.NewSubscriptionManager()
	pool := topology.NewGlobalNodePool(topology.PoolConfig{
		SubLookup:              subMgr.Lookup,
		GeoLookup:              func(netip.Addr) string { return "us" },
		MaxLatencyTableEntries: 16,
		MaxConsecutiveFailures: func() int { return 3 },
		LatencyDecayWindow:     func() time.Duration { return 10 * time.Minute },
	})
	return &ControlPlaneService{Engine: engine, Pool: pool, SubMgr: subMgr}
}

func TestCreateSubscription_UserAgent(t *testing.T) {
	cp := newUserAgentTestService(t)

	name := "ua-sub"
	sourceType := "remote"
	url := "https://example.com/sub"
	userAgent := "ClashforWindows/0.20.39"
	content := ""
	interval := "1h"
	resp, err := cp.CreateSubscription(CreateSubscriptionRequest{
		Name:           &name,
		SourceType:     &sourceType,
		URL:            &url,
		UserAgent:      &userAgent,
		Content:        &content,
		UpdateInterval: &interval,
	})
	if err != nil {
		t.Fatalf("CreateSubscription: %v", err)
	}
	if resp.UserAgent != userAgent {
		t.Fatalf("response user_agent: got %q want %q", resp.UserAgent, userAgent)
	}

	runtimeSub := cp.SubMgr.Lookup(resp.ID)
	if runtimeSub == nil {
		t.Fatal("subscription not registered")
	}
	if got := runtimeSub.UserAgent(); got != userAgent {
		t.Fatalf("runtime user_agent: got %q want %q", got, userAgent)
	}

	persisted, err := cp.Engine.ListSubscriptions()
	if err != nil {
		t.Fatalf("ListSubscriptions: %v", err)
	}
	found := false
	for _, s := range persisted {
		if s.ID == resp.ID {
			found = true
			if s.UserAgent != userAgent {
				t.Fatalf("persisted user_agent: got %q want %q", s.UserAgent, userAgent)
			}
		}
	}
	if !found {
		t.Fatal("subscription not persisted")
	}
}

func TestCreateSubscription_UserAgentRejectsControlChars(t *testing.T) {
	cp := newUserAgentTestService(t)

	name := "ua-sub"
	sourceType := "remote"
	url := "https://example.com/sub"
	badUA := "evil\r\nX-Injected: 1"
	_, err := cp.CreateSubscription(CreateSubscriptionRequest{
		Name:       &name,
		SourceType: &sourceType,
		URL:        &url,
		UserAgent:  &badUA,
	})
	if err == nil {
		t.Fatal("expected error for control characters in user_agent")
	}
	svcErr, ok := err.(*ServiceError)
	if !ok || svcErr.Code != "INVALID_ARGUMENT" {
		t.Fatalf("unexpected error: %#v", err)
	}
}

func TestCreateSubscription_UserAgentRejectedForLocal(t *testing.T) {
	cp := newUserAgentTestService(t)

	name := "ua-sub"
	sourceType := "local"
	content := `{"outbounds":[]}`
	userAgent := "clash.meta"
	_, err := cp.CreateSubscription(CreateSubscriptionRequest{
		Name:       &name,
		SourceType: &sourceType,
		Content:    &content,
		UserAgent:  &userAgent,
	})
	if err == nil {
		t.Fatal("expected error for user_agent on local subscription")
	}
}

func TestUpdateSubscription_UserAgentTooLong(t *testing.T) {
	cp := newUserAgentTestService(t)

	name := "ua-sub"
	sourceType := "remote"
	url := "https://example.com/sub"
	created, err := cp.CreateSubscription(CreateSubscriptionRequest{
		Name:       &name,
		SourceType: &sourceType,
		URL:        &url,
	})
	if err != nil {
		t.Fatalf("CreateSubscription: %v", err)
	}

	longUA := make([]byte, 600)
	for i := range longUA {
		longUA[i] = 'a'
	}
	patch := []byte(`{"user_agent":"` + string(longUA) + `"}`)
	if _, err := cp.UpdateSubscription(created.ID, patch); err == nil {
		t.Fatal("expected error for oversized user_agent")
	}
}
