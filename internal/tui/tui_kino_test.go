package tui

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/haydenkz/tint/internal/engine"
	"github.com/haydenkz/tint/internal/netops"
)

var sgrSequence = regexp.MustCompile(`\x1b\[[0-9;]*m`)

// plain strips colour, leaving the text a monochrome terminal would show.
func plain(s string) string {
	return sgrSequence.ReplaceAllString(s, "")
}

func sized(m AppModel, w, h int) AppModel {
	model, _ := m.Update(tea.WindowSizeMsg{Width: w, Height: h})
	return model.(AppModel)
}

func feed(m AppModel, msgs ...tea.Msg) AppModel {
	for _, msg := range msgs {
		model, _ := m.Update(msg)
		m = model.(AppModel)
	}
	return m
}

func tap(t *testing.T, m AppModel, keys ...string) AppModel {
	t.Helper()
	for _, k := range keys {
		m, _ = press(t, m, k)
	}
	return m
}

func progress(level, message string) progressMsg {
	return progressMsg{event: engine.ProgressEvent{Level: level, Message: message}}
}

// runningStack is the live status of a split-tunnel stack whose tunnels last
// shook hands the given time ago; a negative age means never.
func runningStack(now time.Time, outerAge, innerAge time.Duration, killSwitch bool) *engine.StackStatus {
	device := func(age time.Duration) *netops.WGDeviceStatus {
		peer := netops.WGPeerStatus{ReceiveBytes: 5 << 20, TransmitBytes: 1 << 20}
		if age >= 0 {
			peer.LastHandshakeTime = now.Add(-age)
		}
		return &netops.WGDeviceStatus{Peers: []netops.WGPeerStatus{peer}}
	}
	return &engine.StackStatus{
		Active:        true,
		StackName:     "mullvad-home",
		StartedAt:     now.Add(-90 * time.Minute),
		KillSwitch:    killSwitch,
		AllowLocalLAN: true,
		Outer: engine.TunnelLiveStatus{
			LinkUp: true,
			WG:     device(outerAge),
			State: engine.TunnelState{
				Interface: "tint-out", Endpoint: "198.51.100.1:51820", Addresses: []string{"10.66.0.2/32"},
				MTU: 1420, Routes: []string{"0.0.0.0/0"}, DNS: []string{"10.64.0.1"}, DefaultDNSRoute: true,
			},
		},
		Inner: engine.TunnelLiveStatus{
			LinkUp: true,
			WG:     device(innerAge),
			State: engine.TunnelState{
				Interface: "tint-in", Endpoint: "203.0.113.5:51820", Addresses: []string{"10.200.0.2/32"},
				MTU: 1340, Routes: []string{"192.168.1.0/24"}, DNS: []string{"192.168.1.2"}, DNSDomains: []string{"~internal"},
			},
		},
	}
}

// withTraffic gives the model measured rates, as successive status polls would.
func withTraffic(m AppModel) AppModel {
	m.outerRate = transferRate{rxPerSec: 900_000, txPerSec: 90_000, rxHist: []int64{100_000, 500_000, 900_000}, txHist: []int64{20_000, 60_000, 90_000}}
	m.innerRate = transferRate{rxPerSec: 300_000, txPerSec: 30_000, rxHist: []int64{50_000, 200_000, 300_000}, txHist: []int64{5_000, 20_000, 30_000}}
	return m
}

type screen struct {
	name string
	m    AppModel
}

// allScreens builds every view of the app at one terminal size.
func allScreens(t *testing.T, w, h int) []screen {
	t.Helper()
	now := time.Now()
	empty := newFixture(t)
	f := newFixture(t)
	f.save(t, f.profile("mullvad-home"))
	hop := f.profile("double-hop-vps")
	hop.Stack.KillSwitch, hop.Stack.AllowLocalLAN = true, false
	hop.Inner.AllowedIPs = []string{"0.0.0.0/0"}
	f.save(t, hop)
	base := func(root bool) AppModel { return sized(newAppModel(f.eng, f.store, root), w, h) }

	idle := base(true)
	unplannable := base(true)
	unplannable.previews[unplannable.selectedProfile().Stack.Name] = profilePreview{err: "inner config: open /gone/home.conf: no such file or directory"}

	connecting := feed(tap(t, idle, "enter"),
		progress("info", "Resolving outer endpoint(s)..."),
		progress("ok", "Outer endpoint resolved: 198.51.100.1"),
		progress("info", "Creating outer tunnel tint-out (MTU 1420, fwmark 0x00746901)..."),
		progress("info", "Applying nftables table inet tintvpn (anti-leak=ON, kill-switch=true)..."),
		progress("info", "Waiting up to 10s for outer & inner handshakes..."),
	)
	failed := feed(connecting,
		progress("err", "Outer connected, but timed out waiting for inner (tint-in) handshake"),
		progress("warn", "Rolling back partial setup..."),
		opDoneMsg{kind: opConnect, action: "Connect double-hop-vps", err: fmt.Errorf("no handshake within 10s: %w", engine.ErrHandshakeTimeout)},
	)

	connected := withTraffic(base(true))
	connected.status = runningStack(now, 8*time.Second, 5*time.Second, true)
	degraded := base(true)
	degraded.status = runningStack(now, 9*time.Minute, -1, false)
	readOnly := base(false)
	readOnly.status = runningStack(now, 0, 0, false)
	readOnly.status.StackName, readOnly.status.DoubleHop = "double-hop-vps", true
	readOnly.status.Outer.WG, readOnly.status.Inner.WG = nil, nil
	missing := base(true)
	missing.status = runningStack(now, 8*time.Second, 0, true)
	missing.status.Inner.LinkUp, missing.status.Inner.WG = false, nil
	stateErr := base(true)
	stateErr.statusErr = `parse state "/run/tintvpn/state.json": invalid character '{'`

	chatty := base(true)
	for i := 0; i < 80; i++ {
		chatty.addLog([]string{"info", "ok", "warn", "err"}[i%4], fmt.Sprintf("entry %03d with enough words after it to need wrapping on a narrow terminal", i))
	}

	checking := tap(t, idle, "x")
	checked := feed(checking, checkDoneMsg{items: []engine.CheckItem{
		{Name: "root", Status: "ok", Details: "running as root"},
		{Name: "resolvectl", Status: "warn", Details: "resolvectl not found; stacks whose tunnel configs set DNS servers will refuse to connect"},
		{Name: "state dir", Status: "fail", Details: "/run/tintvpn is not writable: permission denied"},
	}})

	wizard := func(name, outer string) AppModel {
		m := tap(t, idle, "n")
		m.wizard.nameInput.SetValue(name)
		m.wizard.outerPathInput.SetValue(outer)
		m.wizard.innerPathInput.SetValue(f.innerConf)
		m.wizard.inspectOuter()
		return m
	}
	step1 := wizard("fresh-stack", f.outerConf)
	step2 := tap(t, step1, "enter")
	step3 := tap(t, step2, "enter")

	return []screen{
		{"empty", sized(newAppModel(empty.eng, empty.store, true), w, h)},
		{"empty read-only", sized(newAppModel(empty.eng, empty.store, false), w, h)},
		{"idle", idle},
		{"idle, profile cannot be planned", unplannable},
		{"connecting", connecting},
		{"connect failed", failed},
		{"connected", connected},
		{"degraded", degraded},
		{"double-hop read-only", readOnly},
		{"interface missing", missing},
		{"state error", stateErr},
		{"disconnecting", tap(t, connected, "enter", "y")},
		{"confirm disconnect", tap(t, connected, "enter")},
		{"confirm delete", tap(t, idle, "d")},
		{"plan", tap(t, idle, "p")},
		{"log", tap(t, chatty, "l")},
		{"help", tap(t, idle, "?")},
		{"check running", checking},
		{"check results", checked},
		{"wizard outer", step1},
		{"wizard outer, unreadable conf", wizard("fresh-stack", "/nonexistent/provider.conf")},
		{"wizard inner", step2},
		{"wizard routing", step3},
		{"wizard review", tap(t, step3, "enter")},
		{"wizard review, name clash", tap(t, wizard("mullvad-home", f.outerConf), "enter", "enter", "enter")},
		{"wizard file browser", feed(step1, tea.KeyMsg{Type: tea.KeyCtrlB})},
	}
}

// assertFits fails if any row of view is wider than the terminal, or if there
// are more rows than the terminal has.
func assertFits(t *testing.T, name, view string, w, h int) {
	t.Helper()
	lines := strings.Split(view, "\n")
	if len(lines) > h {
		t.Errorf("%s at %dx%d: %d rows", name, w, h, len(lines))
	}
	for i, line := range lines {
		if got := lipgloss.Width(line); got > w {
			t.Errorf("%s at %dx%d: row %d is %d columns wide: %q", name, w, h, i, got, plain(line))
		}
	}
}

func TestLayout_EveryScreenFitsTheTerminal(t *testing.T) {
	for _, size := range [][2]int{{80, 24}, {100, 30}, {132, 40}, {200, 50}} {
		w, h := size[0], size[1]
		for _, s := range allScreens(t, w, h) {
			view := s.m.View()
			assertFits(t, s.name, view, w, h)
			lines := strings.Split(plain(view), "\n")
			if len(lines) != h {
				t.Errorf("%s at %dx%d: frame has %d rows, want the full terminal", s.name, w, h, len(lines))
				continue
			}
			if !strings.Contains(lines[1], "tint") {
				t.Errorf("%s at %dx%d: no header on row 1: %q", s.name, w, h, lines[1])
			}
			if strings.TrimSpace(lines[h-1]) == "" {
				t.Errorf("%s at %dx%d: no key hints on the last row", s.name, w, h)
			}
		}
	}
}

func TestLayout_TinyTerminalsDoNotPanicOrOverflow(t *testing.T) {
	for _, size := range [][2]int{{1, 1}, {2, 2}, {8, 3}, {12, 4}, {20, 5}, {24, 7}, {30, 8}, {40, 10}, {46, 12}, {60, 16}, {79, 23}} {
		w, h := size[0], size[1]
		for _, s := range allScreens(t, w, h) {
			assertFits(t, s.name, s.m.View(), w, h)
		}
	}
	// A terminal that has not reported a size yet must not panic either.
	for _, s := range allScreens(t, 0, 0) {
		_ = s.m.View()
	}
}

func TestLayout_ResizeWhileAViewIsOpen(t *testing.T) {
	for _, s := range allScreens(t, 132, 40) {
		for _, size := range [][2]int{{80, 24}, {40, 10}, {200, 50}} {
			assertFits(t, s.name+" resized", sized(s.m, size[0], size[1]).View(), size[0], size[1])
		}
	}

	// The open plan is re-wrapped, so nothing is cut off at the right edge.
	f := newFixture(t)
	f.save(t, f.profile("mullvad-home"))
	plan := tap(t, sized(newAppModel(f.eng, f.store, true), 132, 40), "p")
	if plan.mode != viewPlan {
		t.Fatalf("expected the plan view, got mode %d", plan.mode)
	}
	narrow := sized(plan, 60, 40)
	if narrow.viewport.TotalLineCount() <= plan.viewport.TotalLineCount() {
		t.Errorf("plan was not re-wrapped on resize: %d lines at 132 columns, %d at 60", plan.viewport.TotalLineCount(), narrow.viewport.TotalLineCount())
	}
}

func TestLayout_ShortTerminalKeepsHeaderAndFooter(t *testing.T) {
	f := newFixture(t)
	f.save(t, f.profile("mullvad-home"))
	lines := strings.Split(plain(sized(newAppModel(f.eng, f.store, true), 60, 6).View()), "\n")
	if len(lines) != 6 {
		t.Fatalf("want 6 rows, got %d", len(lines))
	}
	if !strings.Contains(lines[0], "tint") || !strings.Contains(lines[0], "Disconnected") {
		t.Errorf("row 0 should be the header: %q", lines[0])
	}
	if !strings.Contains(lines[5], "connect") {
		t.Errorf("last row should be the key hints: %q", lines[5])
	}
}

func TestDashboard_At80x24ShowsTheEssentials(t *testing.T) {
	f := newFixture(t)
	f.save(t, f.profile("mullvad-home"))
	m := withTraffic(sized(newAppModel(f.eng, f.store, true), 80, 24))
	m.status = runningStack(time.Now(), 8*time.Second, 5*time.Second, true)
	warnings := m.activeWarnings()
	if len(warnings) == 0 {
		t.Fatal("the fixture profile should produce plan warnings")
	}
	view := plain(m.View())
	for _, want := range []string{
		"Connected", "mullvad-home", "Guards", "Outer Tunnel", "Inner Tunnel",
		"handshake 8s ago", "handshake 5s ago",
		"MTU 1420", "MTU 1340", strings.Join(strings.Fields(warnings[0])[:3], " "),
	} {
		if !strings.Contains(view, want) {
			t.Errorf("80x24 connected view is missing %q:\n%s", want, view)
		}
	}
	// The selection is marked with a glyph, not only with colour.
	if !strings.Contains(view, glyphCursor+" "+glyphDot+" mullvad-home") {
		t.Errorf("selected stack has no cursor glyph in the stack strip:\n%s", view)
	}

	// The header keeps its state chip however narrow the terminal is.
	for _, w := range []int{20, 30, 44, 60} {
		header := strings.Split(plain(sized(m, w, 24).View()), "\n")[1]
		if !strings.Contains(header, "Connected") {
			t.Errorf("header at %d columns lost the state: %q", w, header)
		}
	}
}

func TestLogView_ScrollbackFollowsAndCloses(t *testing.T) {
	f := newFixture(t)
	m := sized(newAppModel(f.eng, f.store, true), 100, 30)
	for i := 0; i < 80; i++ {
		m.addLog("info", fmt.Sprintf("entry-%03d", i))
	}
	m = tap(t, m, "l")
	if m.mode != viewLog {
		t.Fatalf("l should open the log, got mode %d", m.mode)
	}
	view := plain(m.View())
	if !strings.Contains(view, "Activity Log") || !strings.Contains(view, "entry-079") || strings.Contains(view, "entry-000") {
		t.Errorf("log should open at its newest entry:\n%s", view)
	}

	// Full scrollback: the first entry is still there.
	m = tap(t, m, "g")
	if view = plain(m.View()); !strings.Contains(view, "entry-000") || strings.Contains(view, "entry-079") {
		t.Errorf("g should scroll to the oldest entry:\n%s", view)
	}
	// Scrolled up, a new entry does not pull the view away.
	m.addLog("ok", "entry-late")
	if view = plain(m.View()); !strings.Contains(view, "entry-000") || strings.Contains(view, "entry-late") {
		t.Errorf("a new entry moved a scrolled-up log:\n%s", view)
	}
	// At the bottom, new entries are followed.
	m = tap(t, m, "G")
	m.addLog("ok", "entry-newest")
	if view = plain(m.View()); !strings.Contains(view, "entry-newest") {
		t.Errorf("log at the bottom should follow new entries:\n%s", view)
	}

	if m = tap(t, m, "esc"); m.mode != viewDashboard {
		t.Errorf("esc should close the log, got mode %d", m.mode)
	}

	// The log is bounded.
	for i := 0; i < maxLogEntries+50; i++ {
		m.addLog("info", fmt.Sprintf("flood-%d", i))
	}
	if len(m.logs) != maxLogEntries || m.logs[len(m.logs)-1].Message != fmt.Sprintf("flood-%d", maxLogEntries+49) {
		t.Errorf("log should keep the newest %d entries, has %d ending %q", maxLogEntries, len(m.logs), m.logs[len(m.logs)-1].Message)
	}
}

func TestHelpOverlay_OpensAndAnyKeyOnlyClosesIt(t *testing.T) {
	f := newFixture(t)
	m := tap(t, sized(newAppModel(f.eng, f.store, true), 110, 34), "?")
	if m.mode != viewHelp {
		t.Fatalf("? should open help, got mode %d", m.mode)
	}
	view := plain(m.View())
	for _, want := range []string{"Help", "new stack", "activity log", "routing plan"} {
		if !strings.Contains(view, want) {
			t.Errorf("help is missing %q:\n%s", want, view)
		}
	}
	// The key that closes help is not also acted on.
	m, cmd := press(t, m, "n")
	if m.mode != viewDashboard || cmd != nil {
		t.Errorf("a key should only close help: mode %d, cmd %v", m.mode, cmd != nil)
	}
}

func TestOperation_StepsFollowEngineEvents(t *testing.T) {
	start := time.Now()
	op := newOperation(opConnect, "home", start)
	op.add(engine.ProgressEvent{Level: "info", Message: "Resolving outer endpoint(s)..."})
	if len(op.steps) != 1 || op.steps[0].state != stepRunning || op.steps[0].text != "Resolving outer endpoint(s)" {
		t.Fatalf("first step should be running with its ellipsis trimmed: %+v", op.steps)
	}
	op.add(engine.ProgressEvent{Level: "ok", Message: "Outer endpoint resolved"})
	op.add(engine.ProgressEvent{Level: "info", Message: "Waiting for handshakes..."})
	if got := []stepState{op.steps[0].state, op.steps[1].state, op.steps[2].state}; got[0] != stepDone || got[1] != stepMilestone || got[2] != stepRunning {
		t.Errorf("want done, milestone, running; got %v", got)
	}
	if op.title() != "Connecting · home" || op.failed() {
		t.Errorf("running operation: title %q failed %v", op.title(), op.failed())
	}

	op.add(engine.ProgressEvent{Level: "err", Message: "timed out"})
	op.add(engine.ProgressEvent{Level: "warn", Message: "Rolling back partial setup..."})
	op.finish(engine.ErrHandshakeTimeout, "nothing was left configured", start.Add(12*time.Second))
	if got := []stepState{op.steps[2].state, op.steps[3].state, op.steps[4].state}; got[0] != stepFailed || got[1] != stepError || got[2] != stepWarning {
		t.Errorf("want failed, error, warning; got %v", got)
	}
	if !op.failed() || op.title() != "Connect failed · home" || op.elapsed(start.Add(time.Hour)) != 12*time.Second {
		t.Errorf("finished operation: failed %v title %q elapsed %v", op.failed(), op.title(), op.elapsed(start.Add(time.Hour)))
	}

	// Each state has its own glyph, so the checklist reads without colour.
	leads := map[stepState]string{stepDone: glyphOK, stepMilestone: glyphOK, stepFailed: glyphFail, stepError: glyphFail, stepWarning: glyphWarn}
	for state, glyph := range leads {
		if row := plain(opStep{state, "step"}.render(0, 40)[0]); !strings.HasPrefix(row, glyph+" step") {
			t.Errorf("state %d renders %q, want it to start with %q", state, row, glyph)
		}
	}
	if row := plain(opStep{stepRunning, "step"}.render(3, 40)[0]); !strings.HasPrefix(row, spinner(3)+" step") {
		t.Errorf("running step should carry the spinner: %q", row)
	}

	ok := newOperation(opDisconnect, "home", start)
	ok.add(engine.ProgressEvent{Level: "info", Message: "Removing tunnels..."})
	ok.finish(nil, "", start.Add(time.Second))
	if ok.failed() || ok.steps[0].state != stepDone {
		t.Errorf("a successful finish should complete the running step: %+v", ok.steps)
	}
}

func TestConnect_ChecklistAndFailureStaysUntilAcknowledged(t *testing.T) {
	f := newFixture(t)
	f.save(t, f.profile("mullvad-home"))
	m := sized(newAppModel(f.eng, f.store, true), 120, 40)
	plan, err := loadPlan(m.selectedProfile())
	if err != nil || len(plan.Warnings) == 0 {
		t.Fatalf("fixture should plan with warnings: %v %v", err, plan)
	}

	m, cmd := press(t, m, "enter")
	if !m.busy || m.op == nil || cmd == nil {
		t.Fatalf("enter should start a connect: busy %v op %v", m.busy, m.op)
	}
	header := func(m AppModel) string { return strings.Split(plain(m.View()), "\n")[1] }
	if view := plain(m.View()); !strings.Contains(header(m), "Connecting") || !strings.Contains(view, "Connecting · mullvad-home") || !strings.Contains(view, "Starting") {
		t.Errorf("connect should open the staged view:\n%s", view)
	}

	m = feed(m,
		progress("info", "Resolving outer endpoint(s)..."),
		progress("ok", "Outer endpoint resolved: 198.51.100.1"),
		progress("info", "Waiting up to 10s for outer & inner handshakes..."),
	)
	view := plain(m.View())
	for _, want := range []string{
		glyphOK + " Resolving outer endpoint(s)",
		glyphOK + " Outer endpoint resolved: 198.51.100.1",
		spinner(m.frame) + " Waiting up to 10s for outer & inner handshakes",
		glyphWarn + " " + strings.Join(strings.Fields(plan.Warnings[0])[:3], " "),
	} {
		if !strings.Contains(view, want) {
			t.Errorf("staged view is missing %q:\n%s", want, view)
		}
	}

	m = feed(m,
		progress("err", "Outer connected, but timed out waiting for inner (tint-in) handshake"),
		progress("warn", "Rolling back partial setup..."),
		opDoneMsg{kind: opConnect, action: "Connect mullvad-home", err: fmt.Errorf("no handshake within 10s: %w", engine.ErrHandshakeTimeout)},
	)
	if m.busy || m.op == nil || !m.op.failed() {
		t.Fatalf("a failed connect should stay on screen: busy %v op %+v", m.busy, m.op)
	}
	view = plain(m.View())
	for _, want := range []string{
		"Connect failed · mullvad-home",
		glyphFail + " Waiting up to 10s for outer & inner handshakes",
		glyphFail + " Outer connected, but timed out",
		"rolled back", "dismiss",
	} {
		if !strings.Contains(view, want) {
			t.Errorf("failed view is missing %q:\n%s", want, view)
		}
	}
	if !strings.Contains(header(m), "Disconnected") {
		t.Errorf("header should not claim a connection after a failed connect: %q", header(m))
	}

	// Reading the log does not acknowledge the failure.
	if m = tap(t, m, "l", "esc"); m.op == nil {
		t.Fatal("opening the log dismissed the failed operation")
	}
	// Acknowledging it does nothing else: enter must not start another attempt.
	m, cmd = press(t, m, "enter")
	if m.op != nil || m.busy || cmd != nil {
		t.Errorf("enter should only dismiss: op %v busy %v cmd %v", m.op, m.busy, cmd != nil)
	}
	if strings.Contains(plain(m.View()), "Connect failed ·") {
		t.Error("dismissed failure is still on the dashboard")
	}
	if last := m.logs[len(m.logs)-1]; last.Level != "err" || !strings.Contains(last.Message, "rolled back") {
		t.Errorf("the failure should remain in the log: %+v", last)
	}

	// A connect that succeeds leaves no panel behind.
	m = feed(tap(t, m, "enter"), opDoneMsg{kind: opConnect, action: "Connect mullvad-home"})
	if m.busy || m.op != nil {
		t.Errorf("successful connect: busy %v op %v", m.busy, m.op)
	}
}

func isQuit(cmd tea.Cmd) bool {
	if cmd == nil {
		return false
	}
	_, ok := cmd().(tea.QuitMsg)
	return ok
}

func TestQuit_IsRefusedWhileAnOperationRuns(t *testing.T) {
	f := newFixture(t)
	idle := sized(newAppModel(f.eng, f.store, true), 100, 30)
	if _, cmd := press(t, idle, "q"); !isQuit(cmd) {
		t.Error("q should quit when nothing is running")
	}

	busy := idle
	busy.busy = true
	busy.animating = true // a frame is already pending, so Update returns only the key's command
	ctrlC := tea.KeyMsg{Type: tea.KeyCtrlC}

	m, cmd := press(t, busy, "q")
	if cmd != nil || !strings.Contains(m.logs[len(m.logs)-1].Message, "still running") {
		t.Errorf("q during an operation should be refused with a reason: %+v", m.logs)
	}
	model, cmd := m.Update(ctrlC)
	if m = model.(AppModel); cmd != nil || !m.quitArmed {
		t.Errorf("first ctrl+c should only arm: armed %v", m.quitArmed)
	}
	if _, cmd = m.Update(ctrlC); !isQuit(cmd) {
		t.Error("second ctrl+c should quit")
	}
	// Finishing the operation disarms it again.
	if done := feed(m, opDoneMsg{kind: opConnect, action: "Connect x"}); done.quitArmed {
		t.Error("quit stayed armed after the operation finished")
	}
}

func TestAnimation_TicksOnlyWhileSomethingMoves(t *testing.T) {
	f := newFixture(t)
	f.save(t, f.profile("mullvad-home"))
	now := time.Now()
	idle := sized(newAppModel(f.eng, f.store, true), 120, 36)
	quiet := idle
	quiet.status = runningStack(now, 5*time.Second, 5*time.Second, true)
	live := withTraffic(quiet)
	stale := withTraffic(idle)
	stale.status = runningStack(now, 9*time.Minute, 9*time.Minute, true)
	busy, checking, covered := idle, idle, live
	busy.busy, checking.checking, covered.mode = true, true, viewHelp

	for _, tc := range []struct {
		name string
		m    AppModel
		want bool
	}{
		{"idle", idle, false},
		{"connected, nothing measured", quiet, false},
		{"connected with traffic", live, false},
		{"stale handshakes with old rates", stale, false},
		{"operation running", busy, true},
		{"host check running", checking, true},
		{"live traffic behind a dialog", covered, false},
	} {
		if got := tc.m.wantsAnimation(); got != tc.want {
			t.Errorf("%s: wantsAnimation = %v, want %v", tc.name, got, tc.want)
		}
	}

	// Idle: an event causes no animation tick.
	if _, cmd := idle.Update(statusMsg{}); cmd != nil {
		t.Error("an idle dashboard scheduled a tick")
	}
	// Nor does a connected stack, however much traffic it carries.
	if _, cmd := live.Update(statusMsg{}); cmd != nil {
		t.Error("a connected dashboard scheduled a tick")
	}
	// Busy: exactly one tick is pending at a time, and each tick advances a frame.
	model, cmd := busy.Update(statusMsg{})
	m := model.(AppModel)
	if cmd == nil || !m.animating {
		t.Fatalf("a running operation should schedule a frame: animating %v", m.animating)
	}
	if _, cmd = m.Update(statusMsg{}); cmd != nil {
		t.Error("a second tick was scheduled while one was pending")
	}
	model, cmd = m.Update(animTickMsg(now))
	if next := model.(AppModel); next.frame != m.frame+1 || cmd == nil || !next.animating {
		t.Errorf("tick: frame %d -> %d, rescheduled %v", m.frame, next.frame, cmd != nil)
	}
	// A late tick on a screen that stopped moving neither advances nor reschedules.
	stale.animating = true
	model, cmd = stale.Update(animTickMsg(now))
	if next := model.(AppModel); next.frame != stale.frame || cmd != nil || next.animating {
		t.Errorf("stale screen kept animating: frame %d -> %d, cmd %v", stale.frame, next.frame, cmd != nil)
	}
}

func TestTransferRate_HistoryHoldsOnlyMeasuredSamples(t *testing.T) {
	device := func(rx, tx int64) *netops.WGDeviceStatus {
		return &netops.WGDeviceStatus{Peers: []netops.WGPeerStatus{{ReceiveBytes: rx, TransmitBytes: tx}}}
	}
	at := time.Unix(1_000_000, 0)
	var r transferRate

	r.update(device(1000, 500), at)
	if r.rxPerSec != 0 || len(r.rxHist) != 0 {
		t.Errorf("the first reading cannot give a rate: %+v", r)
	}
	r.update(device(3000, 1500), at.Add(time.Second))
	if r.rxPerSec != 2000 || r.txPerSec != 1000 || len(r.rxHist) != 1 || len(r.txHist) != 1 {
		t.Errorf("second reading: %+v", r)
	}
	r.update(nil, at.Add(2*time.Second))
	r.update(device(9000, 9000), at.Add(time.Second+50*time.Millisecond))
	if r.rxPerSec != 2000 || len(r.rxHist) != 1 {
		t.Errorf("a missing or too-early reading should change nothing: %+v", r)
	}
	for i := 2; i < rateHistoryLen+40; i++ {
		r.update(device(int64(3000+i*100), int64(1500+i*10)), at.Add(time.Duration(i)*time.Second))
	}
	if len(r.rxHist) != rateHistoryLen || len(r.txHist) != rateHistoryLen || r.rxHist[rateHistoryLen-1] != 100 {
		t.Errorf("history should hold the newest %d samples: %d, last %d", rateHistoryLen, len(r.rxHist), r.rxHist[len(r.rxHist)-1])
	}
	// Counters that go backwards belong to a new device: no rate is invented for it.
	r.update(device(10, 10), at.Add(500*time.Second))
	if r.rxPerSec != 0 || r.txPerSec != 0 || len(r.rxHist) != 0 || len(r.txHist) != 0 {
		t.Errorf("counter reset should start over: %+v", r)
	}

	if pad, bars := sparkline(nil, 6); pad != "······" || bars != "" {
		t.Errorf("no samples: pad %q bars %q", pad, bars)
	}
	if pad, bars := sparkline([]int64{0, 50, 100}, 6); pad != "···" || bars != "▁▅█" {
		t.Errorf("three samples: pad %q bars %q", pad, bars)
	}
	if pad, bars := sparkline([]int64{1, 2, 3, 4, 5, 6, 7, 800}, 3); pad != "" || bars != "▂▂█" {
		t.Errorf("newest three samples: pad %q bars %q", pad, bars)
	}
	if pad, bars := sparkline([]int64{1, 2}, 0); pad != "" || bars != "" {
		t.Errorf("zero width: pad %q bars %q", pad, bars)
	}
}

func TestWizard_AutomaticMTUHintIsThePlannersNumber(t *testing.T) {
	f := newFixture(t)
	plan, err := loadPlan(f.profile("fresh-stack"))
	if err != nil {
		t.Fatal(err)
	}
	m := tap(t, sized(newAppModel(f.eng, f.store, true), 110, 34), "n")
	if got := m.wizard.innerMTUInput.Placeholder; got != "automatic" {
		t.Errorf("before both configs are read the hint should promise no number: %q", got)
	}
	m.wizard.nameInput.SetValue("fresh-stack")
	m.wizard.outerPathInput.SetValue(f.outerConf)
	m.wizard.innerPathInput.SetValue(f.innerConf)
	m = tap(t, m, "enter", "enter")
	if m.wizard.step != wizStepRouting {
		t.Fatalf("expected the routing step, got %d", m.wizard.step)
	}
	want := fmt.Sprintf("automatic (%d)", plan.Inner.MTU)
	if got := m.wizard.innerMTUInput.Placeholder; got != want {
		t.Errorf("MTU hint = %q, want %q", got, want)
	}
	if view := plain(m.View()); !strings.Contains(view, want) || !strings.Contains(view, "step 3 of 4") {
		t.Errorf("routing step does not show %q:\n%s", want, view)
	}
}

func TestFooter_OffersOnlyWhatWorksNow(t *testing.T) {
	footer := func(m AppModel) string {
		lines := strings.Split(plain(m.View()), "\n")
		return lines[len(lines)-1]
	}
	expect := func(name, got string, has, lacks []string) {
		t.Helper()
		for _, want := range has {
			if !strings.Contains(got, want) {
				t.Errorf("%s: footer is missing %q: %q", name, want, got)
			}
		}
		for _, not := range lacks {
			if strings.Contains(got, not) {
				t.Errorf("%s: footer offers %q: %q", name, not, got)
			}
		}
	}
	empty := newFixture(t)
	f := newFixture(t)
	f.save(t, f.profile("mullvad-home"))
	idle := sized(newAppModel(f.eng, f.store, true), 132, 40)
	connected := idle
	connected.status = runningStack(time.Now(), time.Second, time.Second, true)
	checking := tap(t, idle, "x")

	expect("no stacks", footer(sized(newAppModel(empty.eng, empty.store, true), 132, 40)), []string{"new", "check", "help", "quit"}, []string{"connect", "edit", "plan", "delete", "select"})
	expect("idle", footer(idle), []string{"enter", "connect", "edit", "plan", "delete", "log"}, []string{"disconnect", "select"})
	expect("connected", footer(connected), []string{"disconnect"}, nil)
	expect("connecting", footer(tap(t, idle, "enter")), []string{"cancel", "log", "help"}, []string{"quit", "connect", "new"})
	expect("check running", footer(checking), []string{"back"}, []string{"re-run"})
	expect("check done", footer(feed(checking, checkDoneMsg{})), []string{"re-run", "back"}, nil)
}

func TestWarnings_WrapWhenThereIsRoomAndCollapseWhenThereIsNot(t *testing.T) {
	warnings := []string{
		"first warning with quite a lot of words in it so that it cannot fit on one row",
		"second warning with quite a lot of words in it so that it cannot fit on one row",
		"third warning",
	}
	words := func(lines []string) string { return strings.Join(strings.Fields(plain(strings.Join(lines, " "))), " ") }

	full := wrappedWarnings(warnings, 40)
	if len(full) <= len(warnings) || !strings.Contains(words(full), "cannot fit on one row ! second") {
		t.Errorf("wrapped warnings should keep every word:\n%s", plain(strings.Join(full, "\n")))
	}
	two := pinnedWarnings(warnings, 40, 2, "p")
	if len(two) != 2 || !strings.Contains(plain(two[1]), "+1 more · p") || strings.Contains(plain(two[0]), "more") {
		t.Errorf("two pinned rows:\n%s", plain(strings.Join(two, "\n")))
	}
	if one := pinnedWarnings(warnings, 40, 1, ""); len(one) != 1 || !strings.HasSuffix(plain(one[0]), "+2 more") {
		t.Errorf("one pinned row without a key: %q", plain(strings.Join(one, "\n")))
	}
	if all := pinnedWarnings(warnings, 120, 9, "p"); len(all) != 3 || strings.Contains(words(all), "more") {
		t.Errorf("all pinned rows: %q", words(all))
	}
	if none := pinnedWarnings(warnings, 40, 0, "p"); len(none) != 0 {
		t.Errorf("zero rows should show nothing: %q", none)
	}
	for _, row := range append(full, two...) {
		if lipgloss.Width(row) > 40 {
			t.Errorf("warning row wider than 40: %q", plain(row))
		}
	}

	// On the connected dashboard: in full on a tall terminal, one row each on a short one.
	f := newFixture(t)
	f.save(t, f.profile("mullvad-home"))
	m := sized(newAppModel(f.eng, f.store, true), 100, 40)
	m.status = runningStack(time.Now(), time.Second, time.Second, true)
	m.notes = planNotes{stack: "mullvad-home", warnings: warnings}
	if view := words(strings.Split(m.View(), "\n")); !strings.Contains(view, "third warning") || strings.Contains(view, "more · p") {
		t.Errorf("tall terminal should show every warning in full:\n%s", plain(m.View()))
	}
	// As the terminal gets shorter the warnings collapse to two rows, then to
	// one, each time counting what is left out; the first is always shown.
	var sawTwoRows, sawOneRow bool
	for h := 24; h >= 12; h-- {
		view := plain(sized(m, 80, h).View())
		if !strings.Contains(view, "first warning") {
			t.Errorf("80x%d lost the first warning:\n%s", h, view)
		}
		oneRow, twoRows := strings.Contains(view, "+2 more · p"), strings.Contains(view, "+1 more · p")
		if sawOneRow && !oneRow {
			t.Errorf("80x%d shows more warning rows than a taller terminal did:\n%s", h, view)
		}
		sawTwoRows, sawOneRow = sawTwoRows || twoRows, sawOneRow || oneRow
	}
	if !sawTwoRows || !sawOneRow {
		t.Errorf("warnings never collapsed on short terminals: two rows %v, one row %v", sawTwoRows, sawOneRow)
	}
}
