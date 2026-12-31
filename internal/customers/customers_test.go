package customers

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCustomerLifecycleQuotaAndExpiry(t *testing.T) {
	st := Open(filepath.Join(t.TempDir(), "customers.json"))
	plan, err := st.Create("87.107.206.174", Plan{
		Name:           "Reseller Alpha",
		ControlPort:    19001,
		Ports:          []string{"2053=2053"},
		TrafficLimitGB: 1.0, // 1 GB = 1,000,000,000 bytes
		SpeedLimitMbps: 50,
		Days:           30,
	})
	if err != nil {
		t.Fatalf("create failed: %v", err)
	}
	if !strings.HasPrefix(plan.JoinKit, "vtk1_") {
		t.Fatalf("expected vtk1_ join kit, got %s", plan.JoinKit)
	}

	// Simulate 1.2 GB usage -> must suspend immediately!
	toStop := st.Enforce(map[string]uint64{plan.TunnelID: 1_200_000_000}, time.Now().UTC())
	if len(toStop) != 1 || toStop[0] != plan.TunnelID {
		t.Fatalf("expected %s to be suspended on quota exceed, got %v", plan.TunnelID, toStop)
	}
	if got := st.List()[0]; got.Status != "quota_exceeded" || got.Enabled {
		t.Fatalf("unexpected status after quota exceed: %+v", got)
	}

	// Reset usage & renew -> back to active
	renewed, err := st.Action(plan.ID, "reset_usage", 0, 0)
	if err != nil {
		t.Fatalf("reset_usage: %v", err)
	}
	renewed, err = st.Action(renewed.ID, "renew", 15, 2.0)
	if err != nil || renewed.Status != "active" || !renewed.Enabled {
		t.Fatalf("renew failed: err=%v plan=%+v", err, renewed)
	}
}
