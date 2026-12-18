package tui

import (
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/lipgloss"
)

// squeezed is a view as plain text with every run of spaces collapsed, so a
// row can be matched whatever its column widths are.
func squeezed(view string) string {
	return strings.Join(strings.Fields(plain(view)), " ")
}

func TestSection_FillsTheLineAndKeepsTheNote(t *testing.T) {
	for _, w := range []int{12, 20, 40, 80} {
		got := section(styleTitle.Render("Outer Tunnel"), styleFaint.Render("note"), w)
		if lipgloss.Width(got) != w {
			t.Errorf("width %d: section is %d columns wide: %q", w, lipgloss.Width(got), plain(got))
		}
		if !strings.HasSuffix(plain(got), "note") {
			t.Errorf("width %d: the note should stay at the right edge: %q", w, plain(got))
		}
	}
	if got, want := plain(section("Stacks", "", 20)), "Stacks "+strings.Repeat("─", 13); got != want {
		t.Errorf("a section without a note should rule the rest of the line: got %q, want %q", got, want)
	}
	if got := plain(section("Title", "a note wider than the line", 10)); strings.Contains(got, "note") || !strings.HasPrefix(got, "Title") {
		t.Errorf("a note that cannot fit should be dropped, not the title: %q", got)
	}
}

// A stack is described by the same rows before and after it connects; only
// the handshake and the throughput are new once it is up.
func TestStack_LooksTheSameBeforeAndAfterConnecting(t *testing.T) {
	f := newFixture(t)
	f.save(t, f.profile("mullvad-home"))
	standby := sized(newAppModel(f.eng, f.store, true), 132, 38)
	connected := withTraffic(standby)
	connected.status = runningStack(time.Now(), 8*time.Second, 5*time.Second, true)

	shared := []string{
		"mullvad-home ─", "Split-Tunnel", "Guards kill-switch",
		"Outer Tunnel tint-out ─", "Inner Tunnel tint-in ─",
		"Endpoint 198.51.100.1:51820", "Endpoint 203.0.113.5:51820",
		"Address 10.66.0.2/32", "Address 10.200.0.2/32",
		"Routes 0.0.0.0/0", "Routes 192.168.1.0/24",
		"MTU 1420", "MTU 1340", "Notes ─",
	}
	for name, view := range map[string]string{"standby": squeezed(standby.View()), "connected": squeezed(connected.View())} {
		for _, want := range shared {
			if !strings.Contains(view, want) {
				t.Errorf("%s view is missing %q:\n%s", name, want, view)
			}
		}
	}
	before, after := squeezed(standby.View()), squeezed(connected.View())
	if !strings.Contains(before, "Config ") || strings.Contains(after, "Config ") {
		t.Error("only a stack that is not running names its .conf files")
	}
	for _, live := range []string{"handshake 8s ago", "Received", "Sent"} {
		if strings.Contains(before, live) || !strings.Contains(after, live) {
			t.Errorf("%q belongs to the connected view only", live)
		}
	}
}

// The sidebar lists stacks and nothing else; what a stack does (its guards
// included) is said once, in the main pane.
func TestSidebar_IsOnlyTheStackList(t *testing.T) {
	f := newFixture(t)
	f.save(t, f.profile("mullvad-home"))
	m := sized(newAppModel(f.eng, f.store, true), 132, 38)
	connected := m
	connected.status = runningStack(time.Now(), time.Second, time.Second, true)
	for name, view := range map[string]string{"standby": plain(m.View()), "connected": plain(connected.View())} {
		guards := 0
		for _, line := range strings.Split(view, "\n") {
			side, main, split := strings.Cut(line, "│")
			if !split {
				continue
			}
			if text := strings.ToLower(side); strings.Contains(text, "kill-switch") || strings.Contains(text, "guards") || strings.Contains(text, "lan") {
				t.Errorf("%s: the sidebar should hold only the stack list, got %q", name, side)
			}
			if strings.Contains(main, "Guards") {
				guards++
			}
		}
		if guards != 1 {
			t.Errorf("%s: want the guards on exactly one row of the main pane, found %d:\n%s", name, guards, view)
		}
	}
}

// The planner's notes follow the tunnel cards instead of standing between the
// title and the tunnels.
func TestNotes_SitUnderTheCards(t *testing.T) {
	f := newFixture(t)
	f.save(t, f.profile("mullvad-home"))
	m := sized(newAppModel(f.eng, f.store, true), 132, 38)
	m.status = runningStack(time.Now(), time.Second, time.Second, true)
	warnings := m.activeWarnings()
	if len(warnings) == 0 {
		t.Fatal("the fixture profile should produce plan warnings")
	}
	view := squeezed(m.View())
	first := strings.Join(strings.Fields(warnings[0])[:3], " ")
	cards, notes, warning := strings.Index(view, "Inner Tunnel"), strings.Index(view, "Notes ─"), strings.Index(view, first)
	if cards < 0 || notes < cards || warning < notes {
		t.Errorf("want the cards, then the Notes heading, then the warnings (at %d, %d, %d):\n%s", cards, notes, warning, plain(m.View()))
	}
}

func TestTransferRows_LabelLineOverAChartAsWideAsTheCard(t *testing.T) {
	st := runningStack(time.Now(), time.Second, time.Second, true)
	rate := transferRate{rxPerSec: 900_000, txPerSec: 90_000, rxHist: []int64{100_000, 500_000, 900_000}, txHist: []int64{20_000, 60_000, 90_000}}

	rows := transferRows(false, st.Outer, rate, 60, 3)
	if len(rows) != 9 { // label, three chart rows, a blank, and the same again
		t.Fatalf("want 9 rows for two three-row charts, got %d: %q", len(rows), rows)
	}
	label := plain(rows[0])
	if !strings.HasPrefix(label, "↓ Received  5.0 MiB") || !strings.HasSuffix(label, "peak 878.9 KiB/s · 878.9 KiB/s") || lipgloss.Width(rows[0]) != 60 {
		t.Errorf("the label line should hold the total, the peak and the rate across the card: %q", label)
	}
	if sent := plain(rows[5]); !strings.HasPrefix(sent, "↑ Sent  1.0 MiB") || !strings.HasSuffix(sent, "87.9 KiB/s") {
		t.Errorf("the sent label line: %q", sent)
	}
	for i, row := range rows {
		if lipgloss.Width(row) > 60 {
			t.Errorf("row %d is wider than the card: %q", i, plain(row))
		}
		if chart := i != 0 && i != 5; chart && strings.ContainsAny(plain(row), "abcdefghijklmnopqrstuvwxyz0123456789") {
			t.Errorf("row %d is a chart row and should carry no label: %q", i, plain(row))
		}
	}
	// The newest sample is the peak here, so the chart ends in a full column
	// at the card's right edge.
	if top := []rune(plain(rows[1])); len(top) != 60 || top[59] != '█' {
		t.Errorf("the chart should reach the right edge of the card: %q", string(top))
	}

	// A narrow card gives up the peak before anything else.
	if narrow := plain(transferRows(false, st.Outer, rate, 34, 3)[0]); strings.Contains(narrow, "peak") || !strings.HasPrefix(narrow, "↓ Received  5.0 MiB") || !strings.HasSuffix(narrow, "878.9 KiB/s") {
		t.Errorf("a 34-column card should drop the peak and keep the total and the rate: %q", narrow)
	}
	// One line each when there are no rows for charts.
	inline := transferRows(false, st.Outer, rate, 60, 0)
	if len(inline) != 2 || !strings.Contains(plain(inline[0]), "5.0 MiB") || !strings.HasSuffix(plain(inline[0]), "878.9 KiB/s") || lipgloss.Width(inline[0]) > 60 {
		t.Errorf("want one line per direction with a sparkline in it: %q", inline)
	}
	// Without statistics there is nothing to chart, at any height.
	st.Outer.WG = nil
	if none := transferRows(false, st.Outer, rate, 60, 3); len(none) != 1 || !strings.Contains(plain(none[0]), "need root") {
		t.Errorf("want a single note when the counters cannot be read: %q", none)
	}
}

func TestTunnelFacts_DNSScope(t *testing.T) {
	for _, tc := range []struct {
		name string
		f    tunnelFacts
		want string
	}{
		{"no servers", tunnelFacts{}, "none"},
		{"default resolver", tunnelFacts{dns: []string{"10.64.0.1"}, domains: []string{"~."}, defaultDNS: true}, "10.64.0.1 (default)"},
		{"split DNS", tunnelFacts{dns: []string{"192.168.1.2"}, domains: []string{"~internal", "~home.arpa"}}, "192.168.1.2 (*.internal, *.home.arpa)"},
		// The outer tunnel of a double-hop stack: configured, but the inner
		// tunnel's resolver is the default, so it must not claim to be.
		{"not the default", tunnelFacts{dns: []string{"10.64.0.1"}}, "10.64.0.1"},
	} {
		if got := tc.f.dnsText(); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}

// Both cards always have the same rows, so they line up side by side.
func TestTunnelCards_HaveTheSameRows(t *testing.T) {
	full := tunnelFacts{iface: "tint-out", endpoint: "198.51.100.1:51820", addresses: []string{"10.66.0.2/32"}, routes: []string{"0.0.0.0/0"}, dns: []string{"10.64.0.1"}, mtu: 1420}
	bare := tunnelFacts{inner: true, iface: "tint-in"}
	a, b := full.rows(40), bare.rows(40)
	if len(a) != len(b) {
		t.Fatalf("a tunnel with nothing set should still have %d rows, got %d", len(a), len(b))
	}
	want := []string{"Endpoint none", "Address none", "Routes none", "DNS none", "MTU automatic"}
	for i, row := range b {
		if got := squeezed(row); got != want[i] {
			t.Errorf("row %d: got %q, want %q", i, got, want[i])
		}
	}
}

func TestPlanText_CommentsAreNeverBrokenMidLine(t *testing.T) {
	const rule = "  10100 [v4+v6] fwmark 0x00746901  lookup main"
	const comment = "Outer WG encrypted UDP packets -> main table (physical NIC)"
	text := rule + "        # " + comment + "\n# a comment of its own\n  plain line\n"

	wide := strings.Split(plain(stylePlanText(text, 140)), "\n")
	if len(wide) != 3 || !strings.HasPrefix(wide[0], rule) || !strings.HasSuffix(wide[0], "# Outer WG encrypted UDP packets → main table (physical NIC)") {
		t.Errorf("a rule and its comment share a line when they fit: %q", wide)
	}
	narrow := strings.Split(plain(stylePlanText(text, 70)), "\n")
	if len(narrow) != 4 || narrow[0] != rule || strings.TrimSpace(narrow[1]) != "# Outer WG encrypted UDP packets → main table (physical NIC)" {
		t.Errorf("a comment that does not fit goes on its own row, whole: %q", narrow)
	}
	if narrow[2] != "# a comment of its own" || narrow[3] != "  plain line" {
		t.Errorf("other lines are left as they are: %q", narrow[2:])
	}
	for i, line := range narrow {
		if lipgloss.Width(line) > 70 {
			t.Errorf("line %d is wider than the view: %q", i, line)
		}
	}
}
