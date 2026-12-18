package engine

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/haydenkz/tint/internal/netops"
	"github.com/haydenkz/tint/internal/planner"
)

func init() {
	handshakePollInterval = 5 * time.Millisecond
}

type testRig struct {
	wg     *fakeWG
	nl     *fakeNetlink
	fw     *fakeFirewall
	dns    *fakeDNS
	sys    *fakeSysctl
	res    *fakeResolver
	eng    *Engine
	events []ProgressEvent
}

func newRig(t *testing.T) *testRig {
	t.Helper()
	r := &testRig{
		wg:  newFakeWG(),
		nl:  newFakeNetlink(),
		fw:  &fakeFirewall{},
		dns: newFakeDNS(),
		sys: &fakeSysctl{val: 0},
		res: &fakeResolver{},
	}
	r.eng = &Engine{
		WG:       r.wg,
		Netlink:  r.nl,
		Firewall: r.fw,
		DNS:      r.dns,
		Sysctl:   r.sys,
		Resolver: r.res,
		State:    NewStateStore(t.TempDir()),
	}
	return r
}

func (r *testRig) progress(ev ProgressEvent) { r.events = append(r.events, ev) }

func (r *testRig) hasEvent(level, substr string) bool {
	for _, ev := range r.events {
		if ev.Level == level && strings.Contains(ev.Message, substr) {
			return true
		}
	}
	return false
}

func (r *testRig) stateExists(t *testing.T) bool {
	t.Helper()
	_, err := os.Stat(r.eng.State.statePath)
	if err == nil {
		return true
	}
	if !os.IsNotExist(err) {
		t.Fatalf("stat state: %v", err)
	}
	return false
}

// assertClean checks that nothing tint created is left on the (fake) host.
func (r *testRig) assertClean(t *testing.T) {
	t.Helper()
	if len(r.nl.links) != 0 {
		t.Errorf("links left behind: %v", r.nl.links)
	}
	if len(r.nl.rules) != 0 {
		t.Errorf("rules left behind: %v", r.nl.rules)
	}
	if len(r.nl.routes) != 0 {
		t.Errorf("routes left behind: %v", r.nl.routes)
	}
	if r.fw.applied {
		t.Errorf("nftables table left applied")
	}
	if len(r.dns.configured) != 0 {
		t.Errorf("DNS left configured: %v", r.dns.configured)
	}
	if r.sys.val != 0 {
		t.Errorf("src_valid_mark not restored, got %d", r.sys.val)
	}
	if r.stateExists(t) {
		t.Errorf("state file left behind")
	}
}

func TestUp_OuterHandshakeTimeoutRollsBack(t *testing.T) {
	r := newRig(t)
	plan := buildTestPlan(t)
	_, err := r.eng.Up(context.Background(), plan, UpOptions{WaitForHandshake: true, Timeout: 50 * time.Millisecond, Progress: r.progress})
	if !errors.Is(err, ErrHandshakeTimeout) {
		t.Fatalf("want ErrHandshakeTimeout, got %v", err)
	}
	if !strings.Contains(err.Error(), "outer tunnel tint-out") {
		t.Fatalf("error should name the outer tunnel: %v", err)
	}
	r.assertClean(t)
}

func TestUp_InnerHandshakeTimeoutRollsBack(t *testing.T) {
	r := newRig(t)
	r.wg.handshakes["tint-out"] = time.Now()
	plan := buildTestPlan(t)
	_, err := r.eng.Up(context.Background(), plan, UpOptions{WaitForHandshake: true, Timeout: 50 * time.Millisecond, Progress: r.progress})
	if !errors.Is(err, ErrHandshakeTimeout) {
		t.Fatalf("want ErrHandshakeTimeout, got %v", err)
	}
	if !strings.Contains(err.Error(), "inner tunnel tint-in") || !strings.Contains(err.Error(), "outer tunnel tint-out is up") {
		t.Fatalf("error should blame the inner tunnel: %v", err)
	}
	r.assertClean(t)
}

func TestUp_ContextCancelDuringWaitRollsBack(t *testing.T) {
	r := newRig(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	progress := func(ev ProgressEvent) {
		r.progress(ev)
		if strings.HasPrefix(ev.Message, "Waiting up to") {
			cancel()
		}
	}
	_, err := r.eng.Up(ctx, buildTestPlan(t), UpOptions{WaitForHandshake: true, Timeout: 10 * time.Second, Progress: progress})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("want context.Canceled, got %v", err)
	}
	if errors.Is(err, ErrHandshakeTimeout) {
		t.Fatalf("cancellation must not be reported as a timeout: %v", err)
	}
	r.assertClean(t)
}

func TestUp_ZeroPlanTimeoutFallsBackToDefault(t *testing.T) {
	r := newRig(t)
	r.wg.handshakes["tint-out"] = time.Now()
	r.wg.handshakes["tint-in"] = time.Now()
	r.wg.handshakeAfter = 6 // handshakes appear a few polls into the wait
	plan := buildTestPlan(t)
	plan.HandshakeTimeout = 0
	if _, err := r.eng.Up(context.Background(), plan, UpOptions{WaitForHandshake: true}); err != nil {
		t.Fatalf("zero timeout must not time out instantly: %v", err)
	}
	if !r.stateExists(t) {
		t.Fatalf("state file missing after successful Up")
	}
}

func TestUp_NoWaitSucceedsWithoutHandshake(t *testing.T) {
	r := newRig(t)
	st, err := r.eng.Up(context.Background(), buildTestPlan(t), UpOptions{WaitForHandshake: false})
	if err != nil {
		t.Fatalf("Up failed: %v", err)
	}
	if st == nil || !r.stateExists(t) {
		t.Fatalf("expected state saved")
	}
	if len(r.nl.links) != 2 || !r.fw.applied {
		t.Fatalf("expected stack configured: links=%v fw=%v", r.nl.links, r.fw.applied)
	}
	if r.wg.statusCalls != 0 {
		t.Fatalf("should not poll handshakes when WaitForHandshake=false")
	}
}

func TestUp_RollbackFailureIsReported(t *testing.T) {
	r := newRig(t)
	r.fw.removeErr = errors.New("nft busy")
	_, err := r.eng.Up(context.Background(), buildTestPlan(t), UpOptions{WaitForHandshake: true, Timeout: 20 * time.Millisecond, Progress: r.progress})
	if !errors.Is(err, ErrHandshakeTimeout) {
		t.Fatalf("want ErrHandshakeTimeout, got %v", err)
	}
	if !strings.Contains(err.Error(), "rollback incomplete") || !strings.Contains(err.Error(), "nft busy") {
		t.Fatalf("rollback failure not surfaced: %v", err)
	}
	if !r.hasEvent("err", "remove nftables table") {
		t.Fatalf("expected an err progress event for the failed rollback step: %+v", r.events)
	}
	// The other rollback steps still ran.
	if len(r.nl.links) != 0 || len(r.nl.rules) != 0 || r.stateExists(t) {
		t.Fatalf("rollback stopped early: links=%v rules=%v", r.nl.links, r.nl.rules)
	}
}

func TestUp_FailsFastWhenDNSUnavailable(t *testing.T) {
	r := newRig(t)
	r.dns.unavailable = true
	_, err := r.eng.Up(context.Background(), buildTestPlan(t), UpOptions{})
	if err == nil || !strings.Contains(err.Error(), "resolvectl") {
		t.Fatalf("expected DNS-unavailable error, got %v", err)
	}
	if r.res.systemCalls != 0 || len(r.nl.links) != 0 || r.fw.applied || r.sys.val != 0 {
		t.Fatalf("system touched before failing: resolves=%d links=%v fw=%v sysctl=%d",
			r.res.systemCalls, r.nl.links, r.fw.applied, r.sys.val)
	}
}

func TestUp_FailsFastWhenSystemdResolvedNotResponding(t *testing.T) {
	r := newRig(t)
	r.dns.statusErr = errors.New("dbus unit not running")
	_, err := r.eng.Up(context.Background(), buildTestPlan(t), UpOptions{})
	if err == nil || !strings.Contains(err.Error(), "not responding") || !strings.Contains(err.Error(), "dbus unit not running") {
		t.Fatalf("expected systemd-resolved not-responding error, got %v", err)
	}
	if r.res.systemCalls != 0 || len(r.nl.links) != 0 || r.fw.applied || r.sys.val != 0 {
		t.Fatalf("system touched before failing: resolves=%d links=%v fw=%v sysctl=%d",
			r.res.systemCalls, r.nl.links, r.fw.applied, r.sys.val)
	}
}

func TestCheck_ReportsStoppedSystemdResolvedAsWarn(t *testing.T) {
	r := newRig(t)
	r.dns.statusErr = errors.New("Unit dbus-org.freedesktop.resolve1.service not found")
	items := r.eng.Check(context.Background())

	var sawResolved bool
	for _, it := range items {
		if it.Name == "systemd-resolved" {
			sawResolved = true
			if it.Status != "warn" || !strings.Contains(it.Details, "not responding") {
				t.Fatalf("expected warn for stopped systemd-resolved, got %+v", it)
			}
		}
		if it.Name == "Competing DNS VPN" {
			t.Fatalf("must not report Competing DNS VPN when resolvectl status failed: %+v", it)
		}
	}
	if !sawResolved {
		t.Fatalf("missing systemd-resolved check item: %+v", items)
	}
}

func TestDown_FailingStepKeepsStateAndContinues(t *testing.T) {
	r := newRig(t)
	if _, err := r.eng.Up(context.Background(), buildTestPlan(t), UpOptions{}); err != nil {
		t.Fatalf("Up: %v", err)
	}
	r.nl.delLinkErr = map[string]error{"tint-in": errors.New("device busy")}
	r.nl.delRuleErr = func(rule planner.RuleSpec) error {
		if rule.Priority == planner.PrioOuterDefault {
			return errors.New("rule busy")
		}
		return nil
	}

	err := r.eng.Down(context.Background(), false, r.progress)
	if err == nil || !strings.Contains(err.Error(), "device busy") || !strings.Contains(err.Error(), "rule busy") {
		t.Fatalf("want joined error with both failures, got %v", err)
	}
	if r.hasEvent("ok", "disconnected cleanly") {
		t.Fatalf("must not report a clean disconnect")
	}
	if !r.hasEvent("err", "delete link tint-in") {
		t.Fatalf("expected err event for failed step: %+v", r.events)
	}
	if !r.stateExists(t) {
		t.Fatalf("state file must be kept after failed teardown")
	}
	// Steps after the failures still ran.
	if _, ok := r.nl.links["tint-out"]; ok {
		t.Fatalf("outer link should have been removed despite earlier failure")
	}
	if r.fw.applied || r.sys.val != 0 || len(r.dns.configured) != 0 {
		t.Fatalf("later steps skipped: fw=%v sysctl=%d dns=%v", r.fw.applied, r.sys.val, r.dns.configured)
	}
	for _, rule := range r.nl.rules {
		if rule.Priority != planner.PrioOuterDefault {
			t.Fatalf("unexpected leftover rule %+v", rule)
		}
	}

	// Retry once the fault clears: clean, and the state file goes away.
	r.nl.delLinkErr = nil
	r.nl.delRuleErr = nil
	r.events = nil
	if err := r.eng.Down(context.Background(), false, r.progress); err != nil {
		t.Fatalf("retry Down: %v", err)
	}
	if !r.hasEvent("ok", "disconnected cleanly") {
		t.Fatalf("expected clean disconnect event")
	}
	r.assertClean(t)
}

func TestDown_CleanRemovesState(t *testing.T) {
	r := newRig(t)
	if _, err := r.eng.Up(context.Background(), buildTestPlan(t), UpOptions{}); err != nil {
		t.Fatalf("Up: %v", err)
	}
	if err := r.eng.Down(context.Background(), false, r.progress); err != nil {
		t.Fatalf("Down: %v", err)
	}
	r.assertClean(t)
	if err := r.eng.Down(context.Background(), false, nil); err == nil {
		t.Fatalf("second Down without state should report no active stack")
	}
}

func TestDown_ForceSweepDiscoversCustomDevicesAndOwnedRules(t *testing.T) {
	r := newRig(t)
	// Stale stack with custom names and no state file.
	for name, mark := range map[string]uint32{"my-out": planner.OuterMark, "my-in": planner.InnerMark, "wg0": 0x1234} {
		r.nl.links[name] = 1420
		r.wg.devices[name] = netops.WGDeviceConfig{FirewallMark: int(mark)}
	}
	r.nl.links["eth0"] = 1500
	owned := []planner.RuleSpec{
		{Family: 4, Priority: planner.PrioOuterBypass, FwMark: planner.OuterMark, Table: 254, SuppressPrefixlen: -1},
		{Family: 4, Priority: planner.PrioFamilyGuard, Table: 0, SuppressPrefixlen: -1, Unreachable: true},
		{Family: 4, Priority: planner.PrioOuterDNSPin, Table: planner.OuterTable, SuppressPrefixlen: -1, Dst: netip.MustParsePrefix("10.64.0.1/32")},
	}
	r.nl.rules = append(r.nl.rules, owned...)
	// A rule someone else put in tint's priority range: must survive.
	foreign := planner.RuleSpec{Family: 4, Priority: planner.PrioOuterDNSPin, Table: 100, SuppressPrefixlen: -1, Dst: netip.MustParsePrefix("10.9.9.9/32")}
	r.nl.foreign = []planner.RuleSpec{foreign}
	r.nl.routes[planner.OuterTable] = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
	r.fw.applied = true

	if err := r.eng.Down(context.Background(), true, r.progress); err != nil {
		t.Fatalf("force Down: %v", err)
	}
	for _, gone := range []string{"my-out", "my-in"} {
		if _, ok := r.nl.links[gone]; ok {
			t.Fatalf("%s not swept", gone)
		}
	}
	for _, kept := range []string{"wg0", "eth0"} {
		if _, ok := r.nl.links[kept]; !ok {
			t.Fatalf("%s must not be touched", kept)
		}
	}
	idx := func(name string) int {
		for i, n := range r.nl.deleted {
			if n == name {
				return i
			}
		}
		return -1
	}
	if idx("my-in") < 0 || idx("my-out") < 0 || idx("my-in") > idx("my-out") {
		t.Fatalf("inner must be removed before outer: %v", r.nl.deleted)
	}
	if len(r.nl.rules) != 0 {
		t.Fatalf("owned rules left: %+v", r.nl.rules)
	}
	if len(r.nl.foreign) != 1 {
		t.Fatalf("foreign rule was deleted")
	}
	if r.fw.applied || len(r.nl.routes) != 0 {
		t.Fatalf("firewall/routes not swept: fw=%v routes=%v", r.fw.applied, r.nl.routes)
	}
}

func TestDown_ForceWithStateDoesTeardownThenSweep(t *testing.T) {
	r := newRig(t)
	if _, err := r.eng.Up(context.Background(), buildTestPlan(t), UpOptions{}); err != nil {
		t.Fatalf("Up: %v", err)
	}
	// A stray tint-owned rule the state file does not know about.
	r.nl.rules = append(r.nl.rules, planner.RuleSpec{Family: 6, Priority: planner.PrioFamilyGuard, SuppressPrefixlen: -1, Unreachable: true})
	if err := r.eng.Down(context.Background(), true, r.progress); err != nil {
		t.Fatalf("force Down: %v", err)
	}
	if !r.hasEvent("ok", "disconnected cleanly") {
		t.Fatalf("expected state-based teardown to run: %+v", r.events)
	}
	r.assertClean(t)
}

func TestDown_CorruptState(t *testing.T) {
	r := newRig(t)
	if err := os.MkdirAll(r.eng.State.dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(r.eng.State.statePath, []byte("{not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	r.nl.links["tint-out"] = 1420
	if err := r.eng.Down(context.Background(), false, nil); err == nil {
		t.Fatalf("non-force Down on corrupt state must fail")
	}
	if !r.stateExists(t) {
		t.Fatalf("corrupt state must be kept without --force")
	}
	if err := r.eng.Down(context.Background(), true, nil); err != nil {
		t.Fatalf("force Down: %v", err)
	}
	if r.stateExists(t) || len(r.nl.links) != 0 {
		t.Fatalf("force sweep should remove links and the corrupt state file")
	}
}

func TestDown_ForceSweepFailureKeepsCorruptState(t *testing.T) {
	r := newRig(t)
	if err := os.MkdirAll(r.eng.State.dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(r.eng.State.statePath, []byte("garbage"), 0o644); err != nil {
		t.Fatal(err)
	}
	r.fw.applied = true
	r.fw.removeErr = errors.New("nft failed")
	if err := r.eng.Down(context.Background(), true, r.progress); err == nil {
		t.Fatalf("expected error")
	}
	if !r.stateExists(t) || r.hasEvent("ok", "Force cleanup complete") {
		t.Fatalf("failed sweep must keep state and not claim success")
	}
}

func TestDown_ForceSweepWithoutWGClient(t *testing.T) {
	r := newRig(t)
	r.eng.WG = nil
	r.nl.links["tint-in"] = 1340
	r.nl.links["tint-out"] = 1420
	err := r.eng.Down(context.Background(), true, r.progress)
	if err == nil || !strings.Contains(err.Error(), "WireGuard control unavailable") {
		t.Fatalf("expected degraded-discovery error, got %v", err)
	}
	if len(r.nl.links) != 0 {
		t.Fatalf("default interfaces should still be swept: %v", r.nl.links)
	}
}

func TestStateStore_SaveLeavesNoTempFiles(t *testing.T) {
	s := NewStateStore(t.TempDir())
	for i := 0; i < 2; i++ {
		if err := s.Save(&RuntimeState{StackName: "x"}); err != nil {
			t.Fatalf("Save: %v", err)
		}
	}
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name() != "state.json" {
			t.Fatalf("unexpected file %q in state dir", e.Name())
		}
	}
	st, err := s.Load()
	if err != nil || st == nil || st.StackName != "x" {
		t.Fatalf("Load after Save: %+v %v", st, err)
	}
}
