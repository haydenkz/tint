package engine

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// revertFailDNS is a fakeDNS whose RevertLink always fails (e.g. systemd-resolved is
// not reachable) and records which links it was asked to revert.
type revertFailDNS struct {
	*fakeDNS
	reverted []string
}

func (d *revertFailDNS) RevertLink(iface string) error {
	d.reverted = append(d.reverted, iface)
	return errors.New("resolved unreachable")
}

// A DNS revert that fails is harmless once the link is gone (systemd-resolved drops a
// link's settings with the link), so Down must warn, finish and remove its state.
func TestDown_FailedDNSRevertIsNotFatalWhenLinkIsRemoved(t *testing.T) {
	r := newRig(t)
	if _, err := r.eng.Up(context.Background(), buildTestPlan(t), UpOptions{}); err != nil {
		t.Fatalf("Up: %v", err)
	}
	dns := &revertFailDNS{fakeDNS: r.dns}
	r.eng.DNS = dns
	if err := r.eng.Down(context.Background(), false, r.progress); err != nil {
		t.Fatalf("Down must succeed when the links are removed: %v", err)
	}
	if len(dns.reverted) != 2 {
		t.Errorf("expected a revert attempt on both tunnels, got %v", dns.reverted)
	}
	if !r.hasEvent("warn", "Could not revert DNS") {
		t.Errorf("expected a warning about the failed revert: %+v", r.events)
	}
	if r.stateExists(t) || len(r.nl.links) != 0 {
		t.Errorf("teardown incomplete: state=%v links=%v", r.stateExists(t), r.nl.links)
	}
}

// If the link cannot be removed either, the failed revert does matter and is reported.
func TestDown_FailedDNSRevertIsReportedWhenLinkRemains(t *testing.T) {
	r := newRig(t)
	if _, err := r.eng.Up(context.Background(), buildTestPlan(t), UpOptions{}); err != nil {
		t.Fatalf("Up: %v", err)
	}
	r.eng.DNS = &revertFailDNS{fakeDNS: r.dns}
	r.nl.delLinkErr = map[string]error{"tint-in": errors.New("device busy")}
	err := r.eng.Down(context.Background(), false, r.progress)
	if err == nil {
		t.Fatalf("expected an error")
	}
	for _, want := range []string{"delete link tint-in", "revert DNS on tint-in"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error should mention %q: %v", want, err)
		}
	}
	if strings.Contains(err.Error(), "revert DNS on tint-out") {
		t.Errorf("tint-out was removed, its failed revert must not be an error: %v", err)
	}
	if !r.stateExists(t) {
		t.Errorf("state must be kept after an incomplete teardown")
	}
}

// Tunnels that never had DNS configured are not reverted at all.
func TestDown_DoesNotRevertDNSItNeverConfigured(t *testing.T) {
	r := newRig(t)
	plan := buildTestPlan(t)
	plan.Outer.DNS, plan.Outer.DNSDomains = nil, nil
	plan.Inner.DNS, plan.Inner.DNSDomains = nil, nil
	if _, err := r.eng.Up(context.Background(), plan, UpOptions{}); err != nil {
		t.Fatalf("Up: %v", err)
	}
	dns := &revertFailDNS{fakeDNS: r.dns}
	r.eng.DNS = dns
	if err := r.eng.Down(context.Background(), false, r.progress); err != nil {
		t.Fatalf("Down: %v", err)
	}
	if len(dns.reverted) != 0 {
		t.Errorf("no DNS was configured, yet revert was attempted on %v", dns.reverted)
	}
	if r.hasEvent("warn", "Could not revert DNS") {
		t.Errorf("unexpected DNS warning: %+v", r.events)
	}
}
