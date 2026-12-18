package engine

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"testing"

	"github.com/haydenkz/tint/internal/planner"
)

// legacyNetlink is a fakeNetlink that also holds untagged rules, as left in the kernel
// by tint versions that predate rule ownership tagging.
type legacyNetlink struct {
	*fakeNetlink
	untagged []planner.RuleSpec
}

func (l *legacyNetlink) ListUntaggedRulesByPriorityRange(minPrio, maxPrio int) ([]planner.RuleSpec, error) {
	var out []planner.RuleSpec
	for _, r := range l.untagged {
		if r.Priority >= minPrio && r.Priority <= maxPrio {
			out = append(out, r)
		}
	}
	return out, nil
}

func (l *legacyNetlink) RemoveUntaggedRules(specs []planner.RuleSpec) (int, error) {
	// Mirrors the real client: a kernel rule for a table id >= 256 may have lost its
	// suppress_prefixlength; everything else must be equal.
	same := func(have, want planner.RuleSpec) bool {
		have, want = ruleKey(have), ruleKey(want)
		if want.Table >= 256 && have.SuppressPrefixlen < 0 {
			want.SuppressPrefixlen = -1
		}
		return have == want
	}
	removed := 0
	var kept []planner.RuleSpec
	for _, have := range l.untagged {
		match := false
		for _, want := range specs {
			if same(have, want) {
				match = true
				break
			}
		}
		if match {
			removed++
		} else {
			kept = append(kept, have)
		}
	}
	l.untagged = kept
	return removed, nil
}

// legacyRules is what a pre-tagging tint left in the kernel for a kill-switch stack with
// local-LAN access: rule 10300 has lost its suppress_prefixlength (table id >= 256).
func legacyRules() []planner.RuleSpec {
	return []planner.RuleSpec{
		{Family: 4, Priority: planner.PrioOuterBypass, FwMark: planner.OuterMark, Table: 254, SuppressPrefixlen: -1},
		{Family: 4, Priority: planner.PrioInnerViaOuter, FwMark: planner.InnerMark, Table: planner.OuterTable, SuppressPrefixlen: -1},
		{Family: 4, Priority: planner.PrioInnerBlackhole, FwMark: planner.InnerMark, SuppressPrefixlen: -1, Blackhole: true},
		{Family: 4, Priority: planner.PrioInnerSpecific, Table: planner.InnerTable, SuppressPrefixlen: -1},
		{Family: 4, Priority: planner.PrioLocalLAN, Table: 254, SuppressPrefixlen: 0},
		{Family: 4, Priority: planner.PrioInnerDefault, Table: planner.InnerTable, SuppressPrefixlen: -1},
		{Family: 6, Priority: planner.PrioOuterDefault, Table: planner.OuterTable, SuppressPrefixlen: -1},
	}
}

func TestUp_RecordsThatRulesAreTagged(t *testing.T) {
	r := newRig(t)
	if _, err := r.eng.Up(context.Background(), buildTestPlan(t), UpOptions{}); err != nil {
		t.Fatalf("Up: %v", err)
	}
	st, err := r.eng.State.Load()
	if err != nil || st == nil || !st.RulesTagged {
		t.Fatalf("state must record tagged rules: %+v (err=%v)", st, err)
	}
}

// A stack started by a pre-tagging version: its state has no rules_tagged field and its
// kernel rules carry no tag. Down must still remove them and only then report success.
func TestDown_RemovesUntaggedRulesOfPreUpgradeStack(t *testing.T) {
	r := newRig(t)
	if _, err := r.eng.Up(context.Background(), buildTestPlan(t), UpOptions{}); err != nil {
		t.Fatalf("Up: %v", err)
	}
	// Rewrite the state file the way the old version wrote it and move the rules to
	// the untagged set, dropping the suppress value the old version lost in the kernel.
	raw, err := os.ReadFile(r.eng.State.statePath)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if _, ok := doc["rules_tagged"]; !ok {
		t.Fatalf("expected rules_tagged in new state")
	}
	delete(doc, "rules_tagged")
	raw, _ = json.Marshal(doc)
	if err := os.WriteFile(r.eng.State.statePath, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	legacy := &legacyNetlink{fakeNetlink: r.nl}
	for _, rule := range r.nl.rules {
		if rule.Table >= 256 {
			rule.SuppressPrefixlen = -1
		}
		legacy.untagged = append(legacy.untagged, rule)
	}
	if len(legacy.untagged) == 0 {
		t.Fatalf("test plan installed no rules")
	}
	r.nl.rules = nil
	foreign := planner.RuleSpec{Family: 4, Priority: planner.PrioInnerSpecific + 50, Table: 123, SuppressPrefixlen: -1}
	legacy.untagged = append(legacy.untagged, foreign)
	r.eng.Netlink = legacy

	if err := r.eng.Down(context.Background(), false, r.progress); err != nil {
		t.Fatalf("Down: %v", err)
	}
	if len(legacy.untagged) != 1 || legacy.untagged[0] != foreign {
		t.Fatalf("want only the foreign rule left, got %+v", legacy.untagged)
	}
	if !r.hasEvent("info", "earlier tint version") {
		t.Errorf("expected a progress line about rules from an earlier version: %+v", r.events)
	}
	r.assertClean(t)
}

// Without a state file, --force removes untagged rules only when they are unmistakably
// tint's, and leaves every other untagged rule in the priority range alone.
func TestDown_ForceSweepsOnlyRecognisableUntaggedRules(t *testing.T) {
	r := newRig(t)
	legacy := &legacyNetlink{fakeNetlink: r.nl, untagged: legacyRules()}
	foreign := []planner.RuleSpec{
		{Family: 4, Priority: 10350, Table: 123, SuppressPrefixlen: -1},
		{Family: 4, Priority: planner.PrioLocalLAN, Table: 254, SuppressPrefixlen: -1},
		{Family: 4, Priority: planner.PrioLocalLAN + 1, Table: 254, SuppressPrefixlen: 0},
		{Family: 4, Priority: 10220, SuppressPrefixlen: -1, Blackhole: true},
		{Family: 4, Priority: planner.PrioOuterDNSPin, Table: 100, SuppressPrefixlen: -1, Dst: netip.MustParsePrefix("10.9.9.9/32")},
	}
	legacy.untagged = append(legacy.untagged, foreign...)
	r.eng.Netlink = legacy

	if err := r.eng.Down(context.Background(), true, r.progress); err != nil {
		t.Fatalf("force Down: %v", err)
	}
	if len(legacy.untagged) != len(foreign) {
		t.Fatalf("want exactly the %d foreign rules left, got %+v", len(foreign), legacy.untagged)
	}
	for i, f := range foreign {
		if legacy.untagged[i] != f {
			t.Errorf("foreign rule %d changed: %+v", i, legacy.untagged[i])
		}
	}
}

func TestIsLegacyTintRule(t *testing.T) {
	for _, r := range legacyRules() {
		if !isLegacyTintRule(r) {
			t.Errorf("not recognised as tint's: %+v", r)
		}
	}
}
