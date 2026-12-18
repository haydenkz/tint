package netops

import (
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/haydenkz/tint/internal/planner"
	"golang.org/x/sys/unix"
)

// These tests mutate the current network namespace. They only run as root and are
// meant to be run inside a throwaway namespace: `unshare -Urn ./netops.test -test.run Kernel`.
func tintRequireRootNetns(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root in a throwaway network namespace (unshare -Urn)")
	}
	if _, err := exec.LookPath("ip"); err != nil {
		t.Skip("iproute2 not available")
	}
}

func tintIP(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command("ip", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("ip %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

// tintIPRuleLines returns `ip -d rule show` lines for one family keyed by priority.
func tintIPRuleLines(t *testing.T, fam int) map[int][]string {
	t.Helper()
	out := tintIP(t, fmt.Sprintf("-%d", fam), "-d", "rule", "show")
	lines := map[int][]string{}
	for _, l := range strings.Split(out, "\n") {
		var prio int
		if _, err := fmt.Sscanf(l, "%d:", &prio); err != nil {
			continue
		}
		lines[prio] = append(lines[prio], " "+strings.Join(strings.Fields(l), " ")+" ")
	}
	return lines
}

func tintTableName(table int) string {
	if table == 254 {
		return "main"
	}
	return fmt.Sprint(table)
}

// tintCheckIPRuleLine asserts that iproute2's rendering of the kernel rule matches spec.
func tintCheckIPRuleLine(t *testing.T, line string, spec planner.RuleSpec) {
	t.Helper()
	want := []string{fmt.Sprintf(" proto %d ", TintRuleProtocol)}
	var reject []string
	if spec.FwMark != 0 {
		want = append(want, fmt.Sprintf(" fwmark %#x ", spec.FwMark))
	} else {
		reject = append(reject, " fwmark ")
	}
	if spec.Dst.IsValid() {
		want = append(want, fmt.Sprintf(" to %s ", spec.Dst))
	} else {
		reject = append(reject, " to ")
	}
	switch {
	case spec.Blackhole:
		want = append(want, " blackhole ")
		reject = append(reject, " lookup ", " unreachable ")
	case spec.Unreachable:
		want = append(want, " unreachable ")
		reject = append(reject, " lookup ", " blackhole ")
	default:
		want = append(want, fmt.Sprintf(" lookup %s ", tintTableName(spec.Table)))
		reject = append(reject, " blackhole ", " unreachable ")
	}
	if spec.SuppressPrefixlen >= 0 && !spec.Blackhole && !spec.Unreachable {
		want = append(want, fmt.Sprintf(" suppress_prefixlength %d ", spec.SuppressPrefixlen))
	} else {
		reject = append(reject, " suppress_prefixlength ")
	}
	for _, w := range want {
		if !strings.Contains(line, w) {
			t.Errorf("prio %d: %q missing %q", spec.Priority, line, strings.TrimSpace(w))
		}
	}
	for _, r := range reject {
		if strings.Contains(line, r) {
			t.Errorf("prio %d: %q unexpectedly contains %q", spec.Priority, line, strings.TrimSpace(r))
		}
	}
}

func TestNetlinkKernelRuleRoundTrip(t *testing.T) {
	tintRequireRootNetns(t)
	n := NewLinuxNetlinkClient()

	// Foreign rules inside the managed range, one of them identical to a tint rule
	// except for the ownership tag.
	foreign := map[int][][]string{
		4: {
			{"pref", "10300", "lookup", "51920", "suppress_prefixlength", "0"},
			{"pref", "10555", "fwmark", "0x99", "lookup", "100"},
		},
		6: {
			{"pref", "10300", "lookup", "51920", "suppress_prefixlength", "0"},
			{"pref", "10555", "fwmark", "0x99", "lookup", "100"},
		},
	}
	for fam, rules := range foreign {
		for _, r := range rules {
			tintIP(t, append([]string{fmt.Sprintf("-%d", fam), "rule", "add"}, r...)...)
		}
	}
	t.Cleanup(func() {
		for fam, rules := range foreign {
			for _, r := range rules {
				_ = exec.Command("ip", append([]string{fmt.Sprintf("-%d", fam), "rule", "del"}, r...)...).Run()
			}
		}
	})

	var all []planner.RuleSpec
	for _, fam := range []int{4, 6} {
		all = append(all, tintRuleShapes(fam)...)
	}
	for _, spec := range all {
		if err := n.AddRule(spec); err != nil {
			t.Fatalf("AddRule %+v: %v", spec, err)
		}
		if err := n.AddRule(spec); err != nil {
			t.Fatalf("AddRule not idempotent for %+v: %v", spec, err)
		}
	}

	for _, fam := range []int{4, 6} {
		lines := tintIPRuleLines(t, fam)
		t.Logf("ip -%d -d rule show:\n%s", fam, tintIP(t, fmt.Sprintf("-%d", fam), "-d", "rule", "show"))
		for _, spec := range tintRuleShapes(fam) {
			var tagged []string
			for _, l := range lines[spec.Priority] {
				if strings.Contains(l, fmt.Sprintf(" proto %d ", TintRuleProtocol)) {
					tagged = append(tagged, l)
				}
			}
			if len(tagged) != 1 {
				t.Fatalf("fam %d prio %d: want exactly one tagged rule, got %q", fam, spec.Priority, lines[spec.Priority])
			}
			tintCheckIPRuleLine(t, tagged[0], spec)
		}
	}

	got, err := n.ListRulesByPriorityRange(planner.PrioRangeMin, planner.PrioRangeMax)
	if err != nil {
		t.Fatalf("ListRulesByPriorityRange: %v", err)
	}
	if len(got) != len(all) {
		t.Fatalf("listed %d rules, want %d: %+v", len(got), len(all), got)
	}
	want := map[planner.RuleSpec]bool{}
	for _, s := range all {
		want[s] = true
	}
	for _, s := range got {
		if !want[s] {
			t.Errorf("unexpected listed rule %+v (foreign rules must not be listed)", s)
		}
		delete(want, s)
	}
	for s := range want {
		t.Errorf("rule not listed: %+v", s)
	}

	// Delete via the listed specs, exactly as `tint down --force` does.
	for _, s := range got {
		if err := n.DelRule(s); err != nil {
			t.Fatalf("DelRule %+v: %v", s, err)
		}
		if err := n.DelRule(s); err != nil {
			t.Fatalf("DelRule not idempotent for %+v: %v", s, err)
		}
	}
	left, err := n.ListRulesByPriorityRange(planner.PrioRangeMin, planner.PrioRangeMax)
	if err != nil || len(left) != 0 {
		t.Fatalf("after delete: %+v, %v", left, err)
	}
	for _, fam := range []int{4, 6} {
		lines := tintIPRuleLines(t, fam)
		for prio, ls := range lines {
			for _, l := range ls {
				if strings.Contains(l, fmt.Sprintf(" proto %d ", TintRuleProtocol)) {
					t.Errorf("fam %d prio %d: tagged rule survived: %q", fam, prio, l)
				}
			}
		}
		if len(lines[10300]) != 1 || !strings.Contains(lines[10300][0], " suppress_prefixlength 0 ") {
			t.Errorf("fam %d: foreign twin of rule 10300 did not survive: %q", fam, lines[10300])
		}
		if len(lines[10555]) != 1 {
			t.Errorf("fam %d: foreign rule 10555 did not survive: %q", fam, lines[10555])
		}
	}
}

func TestNetlinkKernelRoutesAndFlush(t *testing.T) {
	tintRequireRootNetns(t)
	n := NewLinuxNetlinkClient()
	const iface = "tintnltest0"
	const table = 51920

	if err := n.CreateWGLink(iface, 1380); err != nil {
		t.Fatalf("CreateWGLink: %v", err)
	}
	t.Cleanup(func() { _ = n.DeleteLink(iface) })
	if ok, err := n.LinkExists(iface); err != nil || !ok {
		t.Fatalf("LinkExists: %v %v", ok, err)
	}
	if err := n.AddAddress(iface, netip.MustParsePrefix("10.66.0.2/32")); err != nil {
		t.Fatalf("AddAddress v4: %v", err)
	}
	if err := n.AddAddress(iface, netip.MustParsePrefix("fd66::2/128")); err != nil {
		t.Fatalf("AddAddress v6: %v", err)
	}
	if err := n.SetLinkUp(iface); err != nil {
		t.Fatalf("SetLinkUp: %v", err)
	}
	for _, p := range []string{"0.0.0.0/0", "10.66.0.0/16", "::/0", "fd66::/48"} {
		if err := n.AddRoute(iface, netip.MustParsePrefix(p), table); err != nil {
			t.Fatalf("AddRoute %s: %v", p, err)
		}
		if err := n.AddRoute(iface, netip.MustParsePrefix(p), table); err != nil {
			t.Fatalf("AddRoute %s not idempotent: %v", p, err)
		}
	}
	// A route someone else put in the same table: FlushTable empties the table.
	tintIP(t, "-4", "route", "add", "10.99.0.0/16", "dev", iface, "table", fmt.Sprint(table))
	// A route in another table must be untouched.
	tintIP(t, "-4", "route", "add", "10.98.0.0/16", "dev", iface, "table", "51921")

	for _, fam := range []string{"-4", "-6"} {
		out := tintIP(t, fam, "route", "show", "table", fmt.Sprint(table))
		t.Logf("ip %s route show table %d:\n%s", fam, table, out)
		tagged := strings.Count(out, fmt.Sprintf("proto %d", TintRuleProtocol))
		if tagged != 2 {
			t.Errorf("%s: want 2 tint-tagged routes in table %d, got %d:\n%s", fam, table, tagged, out)
		}
	}

	if err := n.FlushTable(table); err != nil {
		t.Fatalf("FlushTable: %v", err)
	}
	for _, fam := range []string{"-4", "-6"} {
		if out := strings.TrimSpace(tintIP(t, fam, "route", "show", "table", fmt.Sprint(table))); out != "" {
			t.Errorf("%s: table %d not empty after flush:\n%s", fam, table, out)
		}
	}
	if out := tintIP(t, "-4", "route", "show", "table", "51921"); !strings.Contains(out, "10.98.0.0/16") {
		t.Errorf("route in another table was flushed:\n%s", out)
	}
	if err := n.FlushTable(table); err != nil {
		t.Fatalf("FlushTable on empty table: %v", err)
	}
	if err := n.FlushTable(unix.RT_TABLE_MAIN); err == nil {
		t.Fatal("FlushTable(main) must be refused")
	}
}
