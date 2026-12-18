package tui

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/lipgloss"
)

func TestLayout_SpansTheWholeTerminal(t *testing.T) {
	for _, w := range []int{80, 132, 208, 320} {
		l := newLayout(w, 50)
		if l.margin > 2 || l.width != w-2*l.margin {
			t.Errorf("%d columns: content is %d wide with a margin of %d; it should fill the terminal", w, l.width, l.margin)
		}
	}

	f := newFixture(t)
	f.save(t, f.profile("mullvad-home"))
	const w, h = 208, 55
	lines := strings.Split(plain(sized(newAppModel(f.eng, f.store, true), w, h).View()), "\n")
	if len(lines) != h {
		t.Fatalf("want %d rows, got %d", h, len(lines))
	}
	// Under the blank top row, the header ends at the right-hand margin (its
	// state chip has a column of padding) and the rule below it runs the whole
	// way across: nothing is letterboxed into a centre column.
	for i, line := range lines[1:3] {
		left := len(line) - len(strings.TrimLeft(line, " "))
		used := lipgloss.Width(strings.TrimRight(line, " "))
		if left > 2 || used < w-3 {
			t.Errorf("row %d spans columns %d–%d of %d: %q", i+1, left, used, w, line)
		}
	}
}

func TestSidebar_GrowsWithTheTerminal(t *testing.T) {
	prev := 0
	for _, w := range []int{100, 132, 160, 208, 400} {
		got := sidebarWidthFor(w)
		if got < sidebarMin || got > sidebarMax || got < prev {
			t.Errorf("sidebar is %d columns at width %d (previous %d, limits %d–%d)", got, w, prev, sidebarMin, sidebarMax)
		}
		prev = got
	}
	if sidebarWidthFor(100) != sidebarMin || sidebarWidthFor(400) != sidebarMax {
		t.Errorf("sidebar should start at %d and stop at %d", sidebarMin, sidebarMax)
	}
}

func TestAreaChart(t *testing.T) {
	hist := []int64{0, 10, 50, 100}

	// One row is the sparkline.
	wantPad, wantBars := sparkline(hist, 6)
	pads, bars := areaChart(hist, 6, 1)
	if len(bars) != 1 || pads[0] != wantPad || bars[0] != wantBars {
		t.Errorf("one-row chart %q+%q differs from the sparkline %q+%q", pads, bars, wantPad, wantBars)
	}

	pads, bars = areaChart(hist, 6, 3)
	if len(bars) != 3 || len(pads) != 3 {
		t.Fatalf("want 3 rows, got %d bars and %d pads", len(bars), len(pads))
	}
	for i, row := range bars {
		if n := len([]rune(row)); n != len(hist) {
			t.Errorf("row %d has %d columns, want %d: %q", i, n, len(hist), row)
		}
	}
	col := func(i int) string {
		var s []rune
		for _, row := range bars {
			s = append(s, []rune(row)[i])
		}
		return string(s)
	}
	if got := col(3); got != "███" {
		t.Errorf("the peak should fill its column, got %q", got)
	}
	if got := col(0); got != "  ▁" {
		t.Errorf("a measured zero should be a hairline on the baseline, got %q", got)
	}
	if c := []rune(col(2)); c[0] != ' ' || c[2] != '█' {
		t.Errorf("half the peak should fill the baseline and stop short of the top, got %q", string(c))
	}
	// Columns with no sample yet are dots on the baseline only.
	if pads[0] != "  " || pads[1] != "  " || pads[2] != "··" {
		t.Errorf("unmeasured columns drawn as %q", pads)
	}

	// Only the newest samples that fit are drawn.
	_, bars = areaChart(hist, 2, 2)
	if got := []rune(bars[0]); len(got) != 2 || got[1] != '█' {
		t.Errorf("want the newest two samples with the peak last, got %q", bars)
	}
	if p, b := areaChart(hist, 0, 3); p != nil || b != nil {
		t.Errorf("a chart with no width should be empty")
	}
}

func TestDashboard_TallTerminalGrowsChartsWithoutInlineActivity(t *testing.T) {
	f := newFixture(t)
	f.save(t, f.profile("mullvad-home"))
	build := func(w, h int) string {
		m := withTraffic(sized(newAppModel(f.eng, f.store, true), w, h))
		m.status = runningStack(time.Now(), 8*time.Second, 5*time.Second, true)
		for i := range 6 {
			m.addLog("info", fmt.Sprintf("event number %d", i))
		}
		view := m.View()
		assertFits(t, fmt.Sprintf("connected %dx%d", w, h), view, w, h)
		return plain(view)
	}

	tall := build(208, 55)
	if !strings.Contains(tall, "peak ") {
		t.Errorf("208x55 connected view is missing chart peak:\n%s", tall)
	}
	for _, unwanted := range []string{"Activity", "event number 0", "event number 5"} {
		if strings.Contains(tall, unwanted) {
			t.Errorf("208x55 connected view should not render inline activity %q:\n%s", unwanted, tall)
		}
	}
	// The chart is taller than one row: some line holds bars and no byte total.
	chartOnly := 0
	for _, line := range strings.Split(tall, "\n") {
		if strings.ContainsAny(line, "▂▃▄▅▆▇█") && !strings.ContainsAny(line, "↓↑") {
			chartOnly++
		}
	}
	if chartOnly < 4 {
		t.Errorf("208x55 should draw multi-row throughput charts, found %d chart-only rows:\n%s", chartOnly, tall)
	}

	small := build(80, 24)
	if strings.Contains(small, "peak ") || strings.Contains(small, "event number 5") {
		t.Errorf("80x24 should keep one-row sparklines without inline activity:\n%s", small)
	}

	// Transient notices appear on one line when triggered and clear on the next action.
	m := sized(newAppModel(f.eng, f.store, false), 100, 30)
	m, _ = press(t, m, "enter")
	if view := plain(m.View()); !strings.Contains(view, "Root privileges required") {
		t.Errorf("expected transient notice after blocked connect:\n%s", view)
	}
	m, _ = press(t, m, "down")
	if view := plain(m.View()); strings.Contains(view, "Root privileges required") {
		t.Errorf("transient notice should clear on next dashboard action:\n%s", view)
	}
}

func TestProfile_StandbyOmitsInlinePolicyRules(t *testing.T) {
	f := newFixture(t)
	f.save(t, f.profile("mullvad-home"))
	tall := sized(newAppModel(f.eng, f.store, true), 208, 55).View()
	assertFits(t, "standby 208x55", tall, 208, 55)
	for _, unwanted := range []string{"Policy Routing", "fwmark 0x00746901", "blackhole"} {
		if strings.Contains(plain(tall), unwanted) {
			t.Errorf("standby dashboard should not render inline plan rules (%q); full plan is behind 'p':\n%s", unwanted, plain(tall))
		}
	}
}

func TestDashboard_SurfacesStatusError(t *testing.T) {
	f := newFixture(t)
	m := sized(newAppModel(f.eng, f.store, true), 120, 34)
	m = feed(m, statusMsg{err: errors.New("parse state: invalid json")})
	view := plain(m.View())
	for _, want := range []string{"State error", "Runtime State Unreadable", "invalid json", "sudo tint down --force"} {
		if !strings.Contains(view, want) {
			t.Errorf("status error view missing %q:\n%s", want, view)
		}
	}
	// Recovering clears the error.
	m = feed(m, statusMsg{status: runningStack(time.Now(), 5*time.Second, 5*time.Second, true)})
	if view = plain(m.View()); strings.Contains(view, "State error") || !strings.Contains(view, "Connected") {
		t.Errorf("status error did not clear after healthy poll:\n%s", view)
	}
}

func TestConnect_EscCancelsCleanly(t *testing.T) {
	f := newFixture(t)
	f.save(t, f.profile("mullvad-home"))
	m := sized(newAppModel(f.eng, f.store, true), 120, 34)
	m, _ = press(t, m, "enter")
	if !m.busy || m.cancelOp == nil {
		t.Fatalf("expected active cancellable connect: busy=%v cancel=%v", m.busy, m.cancelOp != nil)
	}
	var cancelled bool
	origCancel := m.cancelOp
	m.cancelOp = func() {
		cancelled = true
		origCancel()
	}
	m, _ = press(t, m, "esc")
	if !cancelled || m.cancelOp != nil {
		t.Fatalf("esc should invoke cancelOp once: cancelled=%v remaining=%v", cancelled, m.cancelOp != nil)
	}
	m = feed(m, opDoneMsg{kind: opConnect, action: "Connect mullvad-home", err: context.Canceled})
	if m.busy || m.op != nil {
		t.Fatalf("cancelled connect should return to dashboard: busy=%v op=%v", m.busy, m.op)
	}
	if view := plain(m.View()); !strings.Contains(view, "cancelled; everything was rolled back") {
		t.Errorf("expected cancellation notice on dashboard:\n%s", view)
	}
}

// Both standby and connected views describe the route with compact traffic rows
// rather than an ASCII box diagram.
func TestDashboard_ShowsCompactTrafficFlowWithoutBoxDiagram(t *testing.T) {
	f := newFixture(t)
	f.save(t, f.profile("mullvad-home"))
	for _, size := range [][2]int{{208, 55}, {132, 38}, {80, 24}} {
		w, h := size[0], size[1]
		standby := sized(newAppModel(f.eng, f.store, true), w, h)
		connected := withTraffic(standby)
		connected.status = runningStack(time.Now(), 8*time.Second, 5*time.Second, true)

		for name, m := range map[string]AppModel{"standby": standby, "connected": connected} {
			raw := m.View()
			assertFits(t, fmt.Sprintf("%s %dx%d", name, w, h), raw, w, h)
			view := plain(raw)
			for _, glyph := range []string{"╭─ outer", "┿", "◆", "┈", "◉"} {
				if strings.Contains(view, glyph) {
					t.Errorf("%s %dx%d still draws box diagram glyph %q:\n%s", name, w, h, glyph, view)
				}
			}
			for _, want := range []string{"Guards", "Traffic", "tint-out", "tint-in (inside tint-out)", "Outer Tunnel", "Inner Tunnel", "192.168.1.0/24", "198.51.100.1:51820", "203.0.113.5:51820"} {
				if !strings.Contains(view, want) {
					t.Errorf("%s %dx%d is missing %q:\n%s", name, w, h, want, view)
				}
			}
		}
		if connected.wantsAnimation() {
			t.Errorf("%dx%d: nothing moves on the connected dashboard, so it should not animate", w, h)
		}
	}
}
