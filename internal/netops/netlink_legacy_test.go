package netops

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/haydenkz/tint/internal/planner"
	"golang.org/x/sys/unix"
)

func TestNetlinkUntaggedRequestHasNoProtocol(t *testing.T) {
	spec := planner.RuleSpec{Family: 4, Priority: 10300, Table: 51920, SuppressPrefixlen: -1}
	for proto, want := range map[uint8]bool{0: false, TintRuleProtocol: true} {
		req, err := tintBuildRuleRequestAs(spec, proto)
		if err != nil {
			t.Fatal(err)
		}
		got := false
		for _, a := range req.attrs {
			if a.Type == unix.FRA_PROTOCOL {
				got = true
			}
		}
		if got != want {
			t.Errorf("protocol %d: FRA_PROTOCOL present=%v, want %v", proto, got, want)
		}
	}
}

func TestNetlinkMatchesAnyShape(t *testing.T) {
	want := []planner.RuleSpec{
		{Family: 4, Priority: 10300, Table: 51920, SuppressPrefixlen: 0, Stage: "inner", Description: "x"},
		{Family: 4, Priority: 10400, Table: 254, SuppressPrefixlen: 0},
		{Family: 4, Priority: 10210, FwMark: 0x746902, Blackhole: true, SuppressPrefixlen: -1},
		{Family: 4, Priority: 10250, Table: 51910, SuppressPrefixlen: -1, Dst: netip.MustParsePrefix("10.64.0.1/32")},
	}
	match := []planner.RuleSpec{
		{Family: 4, Priority: 10300, Table: 51920, SuppressPrefixlen: -1},
		{Family: 4, Priority: 10300, Table: 51920, SuppressPrefixlen: 0},
		{Family: 4, Priority: 10400, Table: 254, SuppressPrefixlen: 0},
		{Family: 4, Priority: 10210, FwMark: 0x746902, Blackhole: true, SuppressPrefixlen: -1, Table: 7},
		{Family: 4, Priority: 10250, Table: 51910, SuppressPrefixlen: -1, Dst: netip.MustParsePrefix("10.64.0.1/32")},
	}
	differ := []planner.RuleSpec{
		{Family: 6, Priority: 10300, Table: 51920, SuppressPrefixlen: 0},
		{Family: 4, Priority: 10301, Table: 51920, SuppressPrefixlen: 0},
		{Family: 4, Priority: 10300, Table: 51921, SuppressPrefixlen: 0},
		{Family: 4, Priority: 10300, Table: 51920, SuppressPrefixlen: 0, FwMark: 1},
		{Family: 4, Priority: 10300, Table: 51920, SuppressPrefixlen: 8},
		{Family: 4, Priority: 10400, Table: 254, SuppressPrefixlen: -1},
		{Family: 4, Priority: 10210, FwMark: 0x746902, Unreachable: true, SuppressPrefixlen: -1},
		{Family: 4, Priority: 10250, Table: 51910, SuppressPrefixlen: -1, Dst: netip.MustParsePrefix("10.64.0.2/32")},
		{Family: 4, Priority: 10250, Table: 51910, SuppressPrefixlen: -1},
	}
	for _, r := range match {
		if !tintMatchesAnyShape(r, want) {
			t.Errorf("should match: %+v", r)
		}
	}
	for _, r := range differ {
		if tintMatchesAnyShape(r, want) {
			t.Errorf("should not match: %+v", r)
		}
	}
}

// Kernel round trip: untagged rules as a pre-tagging tint left them (10300 without its
// suppress_prefixlength) are found and removed by shape, while tagged rules, foreign
// rules at other priorities and rules with selectors tint never uses are untouched.
func TestNetlinkKernelRemoveUntaggedRules(t *testing.T) {
	tintRequireRootNetns(t)
	n := NewLinuxNetlinkClient()
	recorded := []planner.RuleSpec{
		{Family: 4, Priority: 10100, FwMark: 0x746901, Table: 254, SuppressPrefixlen: -1},
		{Family: 4, Priority: 10210, FwMark: 0x746902, Blackhole: true, SuppressPrefixlen: -1},
		{Family: 4, Priority: 10300, Table: 51920, SuppressPrefixlen: 0},
		{Family: 4, Priority: 10400, Table: 254, SuppressPrefixlen: 0},
		{Family: 6, Priority: 10300, Table: 51920, SuppressPrefixlen: 0},
		{Family: 6, Priority: 10500, Table: 51910, SuppressPrefixlen: -1},
	}
	for _, spec := range recorded {
		inKernel := spec
		if inKernel.Table >= 256 {
			inKernel.SuppressPrefixlen = -1 // what the old netlink library actually installed
		}
		if err := tintExecRuleAs(unix.RTM_NEWRULE, unix.NLM_F_CREATE|unix.NLM_F_EXCL|unix.NLM_F_ACK, inKernel, 0); err != nil {
			t.Fatalf("add untagged rule %+v: %v", inKernel, err)
		}
	}
	tagged := planner.RuleSpec{Family: 4, Priority: 10450, Table: 51920, SuppressPrefixlen: -1}
	if err := n.AddRule(tagged); err != nil {
		t.Fatal(err)
	}
	tintIP(t, "rule", "add", "priority", "10350", "from", "all", "lookup", "123")
	tintIP(t, "rule", "add", "priority", "10300", "from", "10.99.0.0/16", "lookup", "51920")
	t.Cleanup(func() {
		_ = n.DelRule(tagged)
		_, _ = n.RemoveUntaggedRules(recorded)
	})

	untagged, err := n.ListUntaggedRulesByPriorityRange(planner.PrioRangeMin, planner.PrioRangeMax)
	if err != nil {
		t.Fatal(err)
	}
	// 6 legacy rules + the foreign 10350; the source-selector rule is never offered.
	if len(untagged) != len(recorded)+1 {
		t.Fatalf("untagged listing: got %d rules, want %d: %+v", len(untagged), len(recorded)+1, untagged)
	}

	// DelRule is tag-exact and must not touch any of them.
	for _, spec := range recorded {
		if err := n.DelRule(spec); err != nil {
			t.Fatalf("DelRule: %v", err)
		}
	}
	if left, _ := n.ListUntaggedRulesByPriorityRange(planner.PrioRangeMin, planner.PrioRangeMax); len(left) != len(untagged) {
		t.Fatalf("tag-exact DelRule removed untagged rules: %d -> %d", len(untagged), len(left))
	}

	removed, err := n.RemoveUntaggedRules(recorded)
	if err != nil || removed != len(recorded) {
		t.Fatalf("RemoveUntaggedRules: removed %d (want %d), err=%v", removed, len(recorded), err)
	}
	if again, err := n.RemoveUntaggedRules(recorded); err != nil || again != 0 {
		t.Fatalf("second RemoveUntaggedRules: removed %d, err=%v", again, err)
	}

	v4 := tintIP(t, "-4", "rule", "show")
	v6 := tintIP(t, "-6", "rule", "show")
	for _, gone := range []string{"10100:", "10210:", "10400:", "10500:"} {
		if strings.Contains(v4, gone) || strings.Contains(v6, gone) {
			t.Errorf("legacy rule %s still present:\n%s\n%s", gone, v4, v6)
		}
	}
	for _, kept := range []string{"10350:\tfrom all lookup 123", "10300:\tfrom 10.99.0.0/16 lookup 51920", "10450:"} {
		if !strings.Contains(v4, kept) {
			t.Errorf("rule %q must survive:\n%s", kept, v4)
		}
	}
	if strings.Contains(v6, "10300:") {
		t.Errorf("IPv6 legacy rule 10300 still present:\n%s", v6)
	}
	tintIP(t, "rule", "del", "priority", "10350")
	tintIP(t, "rule", "del", "priority", "10300", "from", "10.99.0.0/16", "lookup", "51920")
}
