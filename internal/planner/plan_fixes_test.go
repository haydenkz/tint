package planner

import (
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"github.com/haydenkz/tint/internal/config"
)

func buildOK(t *testing.T, profile *config.StackProfile, outer, inner *config.WGConfig) *StackPlan {
	t.Helper()
	if profile == nil {
		profile = &config.StackProfile{Stack: config.StackSettings{Name: "t"}}
	}
	plan, err := Build(profile, outer, inner)
	if err != nil {
		t.Fatalf("Build failed: %v", err)
	}
	checkPriorities(t, plan)
	return plan
}

func checkPriorities(t *testing.T, plan *StackPlan) {
	t.Helper()
	for _, r := range plan.Rules {
		if r.Priority < PrioRangeMin || r.Priority > PrioRangeMax {
			t.Fatalf("rule priority %d outside [%d,%d]: %+v", r.Priority, PrioRangeMin, PrioRangeMax, r)
		}
		if r.Blackhole && r.Unreachable {
			t.Fatalf("rule is both blackhole and unreachable: %+v", r)
		}
		if r.Family != 4 && r.Family != 6 {
			t.Fatalf("rule with invalid family: %+v", r)
		}
		if r.Dst.IsValid() && addrFamily(r.Dst.Addr()) != r.Family {
			t.Fatalf("rule Dst family mismatch: %+v", r)
		}
	}
}

func rulesAt(plan *StackPlan, prio int) []RuleSpec {
	var out []RuleSpec
	for _, r := range plan.Rules {
		if r.Priority == prio {
			out = append(out, r)
		}
	}
	return out
}

func hasWarning(plan *StackPlan, substrs ...string) bool {
	for _, w := range plan.Warnings {
		ok := true
		for _, s := range substrs {
			if !strings.Contains(w, s) {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

func TestBuild_FamilyGuard(t *testing.T) {
	inner := func() *config.WGConfig {
		return sampleWG(t, "10.200.0.2/32", "", "192.168.1.0/24", "203.0.113.5:51820", 0)
	}
	cases := []struct {
		name       string
		outerAllow string
		endpoint   string
		guardFam   int // 0 = no guard
	}{
		{"dual-stack outer", "0.0.0.0/0, ::/0", "198.51.100.1:51820", 0},
		{"v4-only outer", "0.0.0.0/0", "198.51.100.1:51820", 6},
		{"v6-only outer", "::/0, 203.0.113.0/24", "[2001:db8::1]:51820", 4},
		{"split outer", "203.0.113.0/24, 2001:db8::/32", "198.51.100.1:51820", 0},
	}
	for _, tc := range cases {
		for _, ks := range []bool{false, true} {
			t.Run(tc.name, func(t *testing.T) {
				outer := sampleWG(t, "10.66.0.2/32, fc00::2/128", "", tc.outerAllow, tc.endpoint, 1420)
				profile := &config.StackProfile{Stack: config.StackSettings{Name: "g", KillSwitch: ks, AllowLocalLAN: true}}
				plan := buildOK(t, profile, outer, inner())
				guards := rulesAt(plan, PrioFamilyGuard)
				if tc.guardFam == 0 {
					if len(guards) != 0 {
						t.Fatalf("expected no family guard, got %+v", guards)
					}
					if hasWarning(plan, "default route: IPv") {
						t.Fatalf("unexpected family guard warning: %v", plan.Warnings)
					}
					return
				}
				if len(guards) != 1 {
					t.Fatalf("expected exactly one family guard, got %+v", guards)
				}
				g := guards[0]
				if g.Family != tc.guardFam || !g.Unreachable || g.Blackhole || g.FwMark != 0 || g.Dst.IsValid() || g.Stage != "outer" || g.Table != 0 {
					t.Fatalf("unexpected guard rule: %+v", g)
				}
				// The guard must come after the outer-socket bypass and the local LAN rule.
				for _, r := range plan.Rules {
					if r.Family != tc.guardFam {
						continue
					}
					if (r.Priority == PrioOuterBypass || r.Priority == PrioLocalLAN) && r.Priority >= g.Priority {
						t.Fatalf("rule %+v does not precede guard", r)
					}
				}
				if len(rulesAt(plan, PrioLocalLAN)) != 2 || len(rulesAt(plan, PrioOuterBypass)) != 2 {
					t.Fatalf("expected local LAN and bypass rules for both families")
				}
				if !hasWarning(plan, "IPv"+itoa(tc.guardFam), "blocked") {
					t.Fatalf("expected family guard warning, got %v", plan.Warnings)
				}
			})
		}
	}
}

func TestBuild_OuterDNSPin(t *testing.T) {
	outer := func(dns string) *config.WGConfig {
		return sampleWG(t, "10.66.0.2/32, fc00:bbbb::2/128", dns, "0.0.0.0/0, ::/0", "198.51.100.1:51820", 1420)
	}

	t.Run("double-hop without inner DNS", func(t *testing.T) {
		inner := sampleWG(t, "10.200.0.2/32", "", "0.0.0.0/0, ::/0", "203.0.113.5:51820", 0)
		plan := buildOK(t, nil, outer("10.64.0.1, fc00:bbbb::1"), inner)
		if !plan.DoubleHop {
			t.Fatal("expected double-hop")
		}
		pins := rulesAt(plan, PrioOuterDNSPin)
		if len(pins) != 2 {
			t.Fatalf("expected 2 DNS pins, got %+v", pins)
		}
		want := map[netip.Prefix]int{
			netip.MustParsePrefix("10.64.0.1/32"):     4,
			netip.MustParsePrefix("fc00:bbbb::1/128"): 6,
		}
		for _, r := range pins {
			if fam, ok := want[r.Dst]; !ok || fam != r.Family || r.Table != OuterTable || r.Stage != "outer" || r.FwMark != 0 || r.Unreachable || r.Blackhole || r.SuppressPrefixlen != -1 {
				t.Fatalf("unexpected pin rule %+v", r)
			}
		}
		if !plan.Outer.DefaultDNSRoute {
			t.Fatalf("outer DNS should remain default without inner DNS")
		}
		if !hasWarning(plan, "10.64.0.1", "outer tunnel only") {
			t.Fatalf("expected warning that outer DNS bypasses inner hop: %v", plan.Warnings)
		}
		if hasWarning(plan, "route into inner tunnel") {
			t.Fatalf("stale overlap warning present: %v", plan.Warnings)
		}
	})

	t.Run("double-hop with inner DNS", func(t *testing.T) {
		inner := sampleWG(t, "10.200.0.2/32", "10.200.0.1", "0.0.0.0/0, ::/0", "203.0.113.5:51820", 0)
		plan := buildOK(t, nil, outer("10.64.0.1"), inner)
		if !plan.Inner.DefaultDNSRoute || plan.Outer.DefaultDNSRoute {
			t.Fatalf("expected inner DNS as default: outer=%+v inner=%+v", plan.Outer, plan.Inner)
		}
		pins := rulesAt(plan, PrioOuterDNSPin)
		if len(pins) != len(plan.Outer.DNS) || len(pins) != 1 || pins[0].Dst != netip.MustParsePrefix("10.64.0.1/32") {
			t.Fatalf("pins must match remaining outer DNS %v, got %+v", plan.Outer.DNS, pins)
		}
		for _, r := range pins {
			found := false
			for _, d := range plan.Outer.DNS {
				if r.Dst.Addr() == d {
					found = true
				}
			}
			if !found {
				t.Fatalf("pin %v not in plan.Outer.DNS %v", r.Dst, plan.Outer.DNS)
			}
		}
		if hasWarning(plan, "outer tunnel only") {
			t.Fatalf("outer DNS is not the default resolver; no bypass warning expected: %v", plan.Warnings)
		}
		if hasWarning(plan, "10.200.0.1", "not covered") {
			t.Fatalf("inner DNS is covered by inner default route: %v", plan.Warnings)
		}
	})

	t.Run("split mode overlap", func(t *testing.T) {
		inner := sampleWG(t, "10.200.0.2/32", "", "10.0.0.0/8", "203.0.113.5:51820", 0)
		plan := buildOK(t, nil, outer("10.64.0.1"), inner)
		pins := rulesAt(plan, PrioOuterDNSPin)
		if len(pins) != 1 || pins[0].Family != 4 || pins[0].Dst != netip.MustParsePrefix("10.64.0.1/32") {
			t.Fatalf("unexpected pins %+v", pins)
		}
		if !hasWarning(plan, "10.64.0.1", "pinned to the outer tunnel") {
			t.Fatalf("expected accurate overlap warning: %v", plan.Warnings)
		}
		// Pin precedes the inner rules so inner routes can never capture it.
		if PrioOuterDNSPin >= PrioInnerSpecific || PrioOuterDNSPin <= PrioInnerBlackhole {
			t.Fatalf("pin priority misplaced")
		}
	})

	t.Run("outer DNS not carried by outer", func(t *testing.T) {
		o := sampleWG(t, "10.66.0.2/32", "1.1.1.1", "203.0.113.0/24", "198.51.100.1:51820", 1420)
		inner := sampleWG(t, "10.200.0.2/32", "", "192.168.1.0/24", "203.0.113.5:51820", 0)
		plan := buildOK(t, nil, o, inner)
		if len(rulesAt(plan, PrioOuterDNSPin)) != 0 {
			t.Fatalf("uncovered outer DNS must not be pinned")
		}
		if !hasWarning(plan, "1.1.1.1", "not covered by outer AllowedIPs") {
			t.Fatalf("expected uncovered outer DNS warning: %v", plan.Warnings)
		}
	})

	t.Run("inner DNS not covered by inner", func(t *testing.T) {
		inner := sampleWG(t, "10.200.0.2/32", "9.9.9.9", "192.168.1.0/24", "203.0.113.5:51820", 0)
		profile := &config.StackProfile{Stack: config.StackSettings{Name: "x"}, Inner: config.TunnelSettings{DNSDomains: []string{"home.arpa"}}}
		plan := buildOK(t, profile, outer("10.64.0.1"), inner)
		if !hasWarning(plan, "inner DNS server 9.9.9.9", "outside the inner tunnel") {
			t.Fatalf("expected uncovered inner DNS warning: %v", plan.Warnings)
		}
	})
}

func TestBuild_NoOuterDNSWarnings(t *testing.T) {
	outer := sampleWG(t, "10.66.0.2/32", "", "0.0.0.0/0, ::/0", "198.51.100.1:51820", 1420)

	literal := sampleWG(t, "10.200.0.2/32", "", "192.168.1.0/24", "203.0.113.5:51820", 0)
	plan := buildOK(t, nil, outer, literal)
	if !hasWarning(plan, "no DNS servers", "not tunnelled") {
		t.Fatalf("expected general no-DNS warning: %v", plan.Warnings)
	}
	if hasWarning(plan, "hostname") {
		t.Fatalf("no hostname warning expected for literal endpoint: %v", plan.Warnings)
	}
	if len(rulesAt(plan, PrioOuterDNSPin)) != 0 {
		t.Fatalf("no pins expected without outer DNS")
	}

	host := sampleWG(t, "10.200.0.2/32", "", "192.168.1.0/24", "home.example.org:51820", 0)
	plan = buildOK(t, nil, outer, host)
	if !hasWarning(plan, "home.example.org", "system resolver") {
		t.Fatalf("expected hostname endpoint warning: %v", plan.Warnings)
	}

	withDNS := sampleWG(t, "10.66.0.2/32", "10.64.0.1", "0.0.0.0/0, ::/0", "198.51.100.1:51820", 1420)
	plan = buildOK(t, nil, withDNS, host)
	if hasWarning(plan, "no DNS servers") || hasWarning(plan, "system resolver") {
		t.Fatalf("unexpected no-DNS warnings with outer DNS set: %v", plan.Warnings)
	}
}

func TestValidateInterfaceName(t *testing.T) {
	cases := []struct {
		name string
		ok   bool
	}{
		{"tint-out", true},
		{"wg0", true},
		{"a", true},
		{"0abc", true},
		{"tint_in.2", true},
		{"abcdefghijklmno", true},
		{"abcdefghijklmnop", false},
		{"", false},
		{".", false},
		{"..", false},
		{"-tint", false},
		{"_tint", false},
		{".tint", false},
		{"tint\"x", false},
		{`tint\x`, false},
		{"tint/x", false},
		{"tint x", false},
		{"tint;x", false},
		{"tint}x", false},
		{"tint\nx", false},
		{"tïnt", false},
	}
	for _, tc := range cases {
		err := ValidateInterfaceName(tc.name)
		if (err == nil) != tc.ok {
			t.Errorf("ValidateInterfaceName(%q) err=%v, want ok=%v", tc.name, err, tc.ok)
		}
	}

	outer := sampleWG(t, "10.66.0.2/32", "10.64.0.1", "0.0.0.0/0, ::/0", "198.51.100.1:51820", 1420)
	inner := sampleWG(t, "10.200.0.2/32", "", "192.168.1.0/24", "203.0.113.5:51820", 0)
	profile := &config.StackProfile{Stack: config.StackSettings{Name: "x"}, Outer: config.TunnelSettings{Interface: "-bad"}}
	if _, err := Build(profile, outer, inner); err == nil {
		t.Fatalf("expected Build to reject interface name -bad")
	}
}

func TestBuild_InnerMTUFloor(t *testing.T) {
	cases := []struct {
		name      string
		innerAddr string
		innerAll  string
		outerMTU  int
		wantMTU   int
		wantFrag  bool
	}{
		{"v4 inner small outer", "10.200.0.2/32", "192.168.1.0/24", 1300, 1220, false},
		{"v6 address small outer", "10.200.0.2/32, fd00::2/128", "192.168.1.0/24", 1300, 1280, true},
		{"v6 allowedips small outer", "10.200.0.2/32", "192.168.1.0/24, fd00:1::/64", 1300, 1280, true},
		{"v6 inner fits", "10.200.0.2/32, fd00::2/128", "192.168.1.0/24", 1360, 1280, false},
		{"default outer", "10.200.0.2/32, fd00::2/128", "192.168.1.0/24", 1420, 1340, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			outer := sampleWG(t, "10.66.0.2/32", "10.64.0.1", "0.0.0.0/0, ::/0", "198.51.100.1:51820", tc.outerMTU)
			inner := sampleWG(t, tc.innerAddr, "", tc.innerAll, "203.0.113.5:51820", 0)
			plan := buildOK(t, nil, outer, inner)
			if plan.Inner.MTU != tc.wantMTU {
				t.Fatalf("inner MTU = %d, want %d", plan.Inner.MTU, tc.wantMTU)
			}
			if got := hasWarning(plan, "fragmented"); got != tc.wantFrag {
				t.Fatalf("fragmentation warning = %v, want %v: %v", got, tc.wantFrag, plan.Warnings)
			}
		})
	}
}

func TestFormatSummary_ShowsAllRules(t *testing.T) {
	outer := sampleWG(t, "10.66.0.2/32, fc00:bbbb::2/128", "10.64.0.1, fc00:bbbb::1", "0.0.0.0/0", "198.51.100.1:51820", 1420)
	inner := sampleWG(t, "10.200.0.2/32", "", "10.0.0.0/8", "203.0.113.5:51820", 0)
	profile := &config.StackProfile{
		Stack: config.StackSettings{Name: "s", AllowLocalLAN: true},
		Outer: config.TunnelSettings{Interface: "tint-out"},
		Inner: config.TunnelSettings{Interface: "tint-in"},
	}
	plan := buildOK(t, profile, outer, inner)
	out := FormatSummary(plan)
	if !strings.HasPrefix(out, "Stack: s\n") || !strings.Contains(out, "OUTER TUNNEL (tint-out)") || !strings.Contains(out, "INNER TUNNEL (tint-in)") {
		t.Fatalf("summary header changed:\n%s", out)
	}
	for _, want := range []string{
		"10510 [v6]",
		"unreachable",
		"10250 [v4]    to 10.64.0.1/32",
		"lookup 51910",
		"10100 [v4+v6] fwmark 0x00746901",
		"10400 [v4+v6]",
		"blackhole",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("summary missing %q:\n%s", want, out)
		}
	}
	// fc00:bbbb::1 is not covered by a v4-only outer, so it is not pinned.
	if strings.Contains(out, "to fc00:bbbb::1/128") {
		t.Errorf("uncovered v6 outer DNS must not be pinned:\n%s", out)
	}
	// Every rule must appear: merged lines count both families.
	lines := 0
	for _, l := range strings.Split(out, "\n") {
		switch {
		case strings.Contains(l, "[v4+v6]"):
			lines += 2
		case strings.Contains(l, "[v4]"), strings.Contains(l, "[v6]"):
			lines++
		}
	}
	if lines != len(plan.Rules) {
		t.Fatalf("summary shows %d rules, plan has %d:\n%s", lines, len(plan.Rules), out)
	}
}

func TestSummarizeRules_MergesFamiliesAndKeepsPriorityOrder(t *testing.T) {
	rules := []RuleSpec{
		{Family: 6, Priority: 10510, Unreachable: true, SuppressPrefixlen: -1, Description: "guard"},
		{Family: 4, Priority: 10100, FwMark: OuterMark, Table: 254, SuppressPrefixlen: -1, Description: "bypass"},
		{Family: 6, Priority: 10100, FwMark: OuterMark, Table: 254, SuppressPrefixlen: -1, Description: "bypass"},
		{Family: 4, Priority: 10300, Table: InnerTable, SuppressPrefixlen: 0, Description: "specific"},
	}
	got := SummarizeRules(rules)
	want := []RuleLine{
		{10100, "v4+v6", fmt.Sprintf("fwmark 0x%08x", OuterMark), "lookup main", "bypass"},
		{10300, "v4", "from all", fmt.Sprintf("lookup %d suppress_prefixlength 0", InnerTable), "specific"},
		{10510, "v6", "from all", "unreachable", "guard"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("SummarizeRules:\n got %+v\nwant %+v", got, want)
	}
	// FormatSummary prints the same table.
	text := strings.Join(summarizeRules(rules), "")
	for _, s := range []string{"10100 [v4+v6] fwmark", "10300 [v4]", "10510 [v6]", "# guard"} {
		if !strings.Contains(text, s) {
			t.Errorf("summary is missing %q:\n%s", s, text)
		}
	}
}
