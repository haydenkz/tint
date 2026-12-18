package tui

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/haydenkz/tint/internal/config"
	"github.com/haydenkz/tint/internal/engine"
	"github.com/haydenkz/tint/internal/netops"
	"github.com/haydenkz/tint/internal/planner"
)

type fixture struct {
	tmp       string
	store     *config.ProfileStore
	eng       *engine.Engine
	outerConf string
	innerConf string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	tmp := t.TempDir()
	return &fixture{
		tmp:       tmp,
		store:     config.NewStoreAt(filepath.Join(tmp, "user"), filepath.Join(tmp, "sys")),
		eng:       &engine.Engine{State: engine.NewStateStore(filepath.Join(tmp, "run"))},
		outerConf: writeSampleConf(t, tmp, "mullvad.conf", "10.66.0.2/32", "10.64.0.1", "0.0.0.0/0", "198.51.100.1:51820"),
		innerConf: writeSampleConf(t, tmp, "home.conf", "10.200.0.2/32", "192.168.1.2", "192.168.1.0/24", "203.0.113.5:51820"),
	}
}

func (f *fixture) save(t *testing.T, p *config.StackProfile) {
	t.Helper()
	if _, err := f.store.Save(p); err != nil {
		t.Fatal(err)
	}
}

func (f *fixture) profile(name string) *config.StackProfile {
	return &config.StackProfile{
		Stack: config.StackSettings{Name: name, KillSwitch: false, AllowLocalLAN: true},
		Outer: config.TunnelSettings{Config: f.outerConf},
		Inner: config.TunnelSettings{Config: f.innerConf},
	}
}

func key(s string) tea.KeyMsg {
	switch s {
	case "enter":
		return tea.KeyMsg{Type: tea.KeyEnter}
	case "esc":
		return tea.KeyMsg{Type: tea.KeyEsc}
	}
	return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(s)}
}

func press(t *testing.T, m AppModel, k string) (AppModel, tea.Cmd) {
	t.Helper()
	model, cmd := m.Update(key(k))
	return model.(AppModel), cmd
}

// openEditor selects the named profile on the dashboard and presses 'e'.
func openEditor(t *testing.T, m AppModel, name string) AppModel {
	t.Helper()
	for i, p := range m.profiles {
		if p.Stack.Name == name {
			m.selected = i
		}
	}
	m, _ = press(t, m, "e")
	if m.mode != viewWizard || !m.wizard.editing {
		t.Fatalf("expected edit wizard for %q", name)
	}
	return m
}

// toReview presses enter through steps 1-3.
func toReview(t *testing.T, m AppModel) AppModel {
	t.Helper()
	for i := 0; i < 3; i++ {
		m, _ = press(t, m, "enter")
	}
	if m.wizard.step != wizStepReview {
		t.Fatalf("expected review step, got %d (outerErr=%q innerErr=%q)", m.wizard.step, m.wizard.outerParseErr, m.wizard.innerParseErr)
	}
	return m
}

// finishSave runs the save command (if any) and feeds its message back to the app.
func finishSave(t *testing.T, m AppModel, cmd tea.Cmd) AppModel {
	t.Helper()
	if cmd == nil {
		t.Fatalf("expected a save command (previewErr=%q saveErr=%q clash=%v)", m.wizard.previewErr, m.wizard.saveErr, m.wizard.nameClash)
	}
	model, _ := m.Update(cmd())
	return model.(AppModel)
}

func TestWizard_EditPreservesFieldsWithoutWizardInputs(t *testing.T) {
	f := newFixture(t)
	orig := f.profile("keep")
	orig.Stack.KillSwitch = true
	orig.Stack.HandshakeTimeout = "25s"
	orig.Outer.Interface = "mv-out"
	orig.Outer.MTU = 1400
	orig.Outer.PersistentKeepalive = 20
	orig.Outer.AllowedIPs = []string{"0.0.0.0/0"}
	orig.Outer.DNS = []string{"10.64.0.9"}
	orig.Outer.DNSDomains = []string{"~."}
	orig.Inner.Interface = "hm-in"
	orig.Inner.PersistentKeepalive = 15
	orig.Inner.AllowedIPs = []string{"192.168.1.0/24"}
	f.save(t, orig)

	m := newAppModel(f.eng, f.store, false)
	m = openEditor(t, m, "keep")
	m.wizard.innerDNSInput.SetValue("192.168.1.53")
	m = toReview(t, m)
	m, cmd := press(t, m, "enter")
	m = finishSave(t, m, cmd)

	got, err := f.store.Load("keep")
	if err != nil {
		t.Fatal(err)
	}
	if got.Outer.MTU != 1400 || got.Outer.Interface != "mv-out" || got.Inner.Interface != "hm-in" ||
		got.Outer.PersistentKeepalive != 20 || got.Inner.PersistentKeepalive != 15 ||
		got.Stack.HandshakeTimeout != "25s" || !got.Stack.KillSwitch ||
		!reflect.DeepEqual(got.Outer.AllowedIPs, []string{"0.0.0.0/0"}) ||
		!reflect.DeepEqual(got.Outer.DNS, []string{"10.64.0.9"}) ||
		!reflect.DeepEqual(got.Outer.DNSDomains, []string{"~."}) {
		t.Fatalf("edit lost settings without a wizard field: %+v", got)
	}
	if !reflect.DeepEqual(got.Inner.DNS, []string{"192.168.1.53"}) {
		t.Fatalf("edited inner DNS not saved: %v", got.Inner.DNS)
	}
	// The wizard must not have mutated the dashboard's copy of the profile.
	if m.wizard.original == orig {
		t.Fatal("wizard must keep a private copy of the edited profile")
	}
}

func TestWizard_NewProfileWithExistingNameNeedsConfirmation(t *testing.T) {
	f := newFixture(t)
	f.save(t, f.profile("taken")) // kill-switch off

	m := newAppModel(f.eng, f.store, false)
	m, _ = press(t, m, "n")
	m.wizard.nameInput.SetValue("taken")
	m.wizard.outerPathInput.SetValue(f.outerConf)
	m.wizard.innerPathInput.SetValue(f.innerConf)
	m = toReview(t, m)

	m, cmd := press(t, m, "enter")
	if cmd != nil {
		t.Fatal("enter must not overwrite an existing profile without confirmation")
	}
	if !m.wizard.nameClash || !strings.Contains(m.View(), "already exists") {
		t.Fatalf("expected overwrite warning on review step:\n%s", m.View())
	}
	if p, _ := f.store.Load("taken"); p.Stack.KillSwitch {
		t.Fatal("existing profile was overwritten without confirmation")
	}

	m, cmd = press(t, m, "y")
	finishSave(t, m, cmd)
	if p, _ := f.store.Load("taken"); !p.Stack.KillSwitch {
		t.Fatal("confirmed overwrite did not save the new profile")
	}
}

func TestWizard_EditRenameOntoOtherProfileNeedsConfirmation(t *testing.T) {
	f := newFixture(t)
	f.save(t, f.profile("a"))
	f.save(t, f.profile("b"))

	m := newAppModel(f.eng, f.store, false)
	m = openEditor(t, m, "b")
	m.wizard.nameInput.SetValue("a")
	m = toReview(t, m)
	if m, cmd := press(t, m, "enter"); cmd != nil || !m.wizard.nameClash {
		t.Fatal("renaming onto another profile must require confirmation")
	}

	// Editing in place (same name) never asks.
	m = newAppModel(f.eng, f.store, false)
	m = openEditor(t, m, "a")
	m = toReview(t, m)
	m, cmd := press(t, m, "enter")
	if m.wizard.nameClash {
		t.Fatal("saving an edit under its own name must not ask for overwrite confirmation")
	}
	finishSave(t, m, cmd)
}

func TestWizard_RenameRemovesOldProfileAndKeepsUsableConfs(t *testing.T) {
	f := newFixture(t)
	imported, err := f.store.ImportConf(f.outerConf, "old-outer")
	if err != nil {
		t.Fatal(err)
	}
	p := f.profile("old")
	p.Outer.Config = imported
	f.save(t, p)

	m := newAppModel(f.eng, f.store, false)
	m = openEditor(t, m, "old")
	m.wizard.nameInput.SetValue("new")
	m = toReview(t, m)
	m, cmd := press(t, m, "enter")
	m = finishSave(t, m, cmd)

	if f.store.Exists("old") {
		t.Fatal("rename left the old profile behind")
	}
	got, err := f.store.Load("new")
	if err != nil {
		t.Fatal(err)
	}
	wantOuter := filepath.Join(f.store.ConfsDir(), "new-outer.conf")
	if got.Outer.Config != wantOuter {
		t.Fatalf("renamed profile still references the old imported copy: %s", got.Outer.Config)
	}
	if _, err := os.Stat(wantOuter); err != nil {
		t.Fatalf("re-imported copy missing: %v", err)
	}
	if got.Inner.Config != f.innerConf {
		t.Fatalf("non-imported inner path changed: %s", got.Inner.Config)
	}
	if last := m.logs[len(m.logs)-1].Message; !strings.Contains(last, `Renamed stack "old" to "new"`) {
		t.Fatalf("expected rename log, got %q", last)
	}
	if len(m.profiles) != 1 || m.profiles[0].Stack.Name != "new" {
		t.Fatalf("dashboard should list only the renamed profile, got %d", len(m.profiles))
	}
}

func TestWizard_RenameOfActiveStackIsBlocked(t *testing.T) {
	f := newFixture(t)
	f.save(t, f.profile("live"))

	m := newAppModel(f.eng, f.store, false)
	m.status = &engine.StackStatus{Active: true, StackName: "live"}
	m = openEditor(t, m, "live")
	m.wizard.nameInput.SetValue("renamed")
	m = toReview(t, m)
	m, cmd := press(t, m, "enter")
	if cmd != nil {
		t.Fatal("renaming the active stack must be blocked")
	}
	if !strings.Contains(m.wizard.previewErr, "connected") {
		t.Fatalf("expected a clear block message, got %q", m.wizard.previewErr)
	}
	if f.store.Exists("renamed") || !f.store.Exists("live") {
		t.Fatal("blocked rename must not touch the profiles")
	}
}

func liveTunnel(linkUp bool, wg *netops.WGDeviceStatus, statsErr string) engine.TunnelLiveStatus {
	return engine.TunnelLiveStatus{
		LinkUp:     linkUp,
		WG:         wg,
		StatsError: statsErr,
		State:      engine.TunnelState{Interface: "tint-x", Endpoint: "198.51.100.1:51820"},
	}
}

func wgWithHandshake(at time.Time) *netops.WGDeviceStatus {
	return &netops.WGDeviceStatus{Peers: []netops.WGPeerStatus{{LastHandshakeTime: at}}}
}

func TestTunnelHealthDerivation(t *testing.T) {
	now := time.Now()
	cases := []struct {
		name string
		t    engine.TunnelLiveStatus
		want tunnelHealth
	}{
		{"recent handshake", liveTunnel(true, wgWithHandshake(now.Add(-10*time.Second)), ""), healthConnected},
		{"no handshake yet", liveTunnel(true, wgWithHandshake(time.Time{}), ""), healthConnecting},
		{"no peers", liveTunnel(true, &netops.WGDeviceStatus{}, ""), healthConnecting},
		{"stale handshake", liveTunnel(true, wgWithHandshake(now.Add(-4*time.Minute)), ""), healthStale},
		{"link missing", liveTunnel(false, nil, "no such device"), healthLinkMissing},
		{"no stats permission", liveTunnel(true, nil, "operation not permitted"), healthUnknown},
	}
	for _, tc := range cases {
		if got := tunnelHealthOf(tc.t, now); got != tc.want {
			t.Errorf("%s: got %d want %d", tc.name, got, tc.want)
		}
	}
}

func TestDashboardHeaderAndStatusNote(t *testing.T) {
	f := newFixture(t)
	now := time.Now()
	recent := liveTunnel(true, wgWithHandshake(now.Add(-5*time.Second)), "")
	cases := []struct {
		name         string
		outer, inner engine.TunnelLiveStatus
		killSwitch   bool
		header       string
		note         string
	}{
		{"connected+ks", recent, recent, true, "Connected", ""},
		{"connected no ks", recent, recent, false, "Connected", "Kill-switch off: if the outer tunnel drops"},
		{"inner connecting", recent, liveTunnel(true, wgWithHandshake(time.Time{}), ""), true, "no handshake yet", "Kill-switch on: non-tunnel traffic stays blocked"},
		{"outer stale", liveTunnel(true, wgWithHandshake(now.Add(-10*time.Minute)), ""), recent, false, "Stale handshake", "Kill-switch off: traffic may use the normal network"},
		{"outer missing", liveTunnel(false, nil, "no such device"), recent, true, "Interface missing", "Tunnels not fully up"},
		{"no stats ks", liveTunnel(true, nil, "eperm"), liveTunnel(true, nil, "eperm"), true, "handshake unknown", "Handshake status needs sudo. Kill-switch on"},
		{"no stats no ks", liveTunnel(true, nil, "eperm"), liveTunnel(true, nil, "eperm"), false, "handshake unknown", "Kill-switch off: traffic falls back"},
	}
	for _, tc := range cases {
		m := newAppModel(f.eng, f.store, true)
		m.width, m.height = 140, 40
		m.status = &engine.StackStatus{
			Active: true, StackName: "s", StartedAt: now, KillSwitch: tc.killSwitch,
			Outer: tc.outer, Inner: tc.inner,
		}
		view := m.View()
		header := strings.SplitN(view, "\n", 3)[1]
		if !strings.Contains(header, tc.header) {
			t.Errorf("%s: header %q missing %q", tc.name, header, tc.header)
		}
		if tc.header != "Connected" && strings.Contains(header, "Connected") {
			t.Errorf("%s: header must not claim Connected: %q", tc.name, header)
		}
		if !strings.Contains(view, tc.note) {
			t.Errorf("%s: missing status note %q\n%s", tc.name, tc.note, view)
		}
		// A healthy stack with the kill-switch on needs no note: the header and the
		// diagram already say it. Every other state must carry one.
		note, _ := statusNote(m.status, now)
		if (note == "") != (tc.header == "Connected" && tc.killSwitch) {
			t.Errorf("%s: status note %q does not match the stack's state", tc.name, note)
		}
		if strings.Contains(view, "sees only encrypted") {
			t.Errorf("%s: the removed 'sees only encrypted' sentence is back", tc.name)
		}
	}
}

func TestConnect_LogsPlanWarnings(t *testing.T) {
	f := newFixture(t)
	// Inner .conf MTU 1420 under an outer MTU of 1420 forces an auto-clamp warning.
	f.save(t, f.profile("warny"))
	m := newAppModel(f.eng, f.store, true)
	m, cmd := press(t, m, "enter")
	if cmd == nil || !m.busy {
		t.Fatal("expected connect to start")
	}
	var found bool
	for _, ev := range m.logs {
		if ev.Level == "warn" && strings.Contains(ev.Message, "auto-clamping inner MTU") {
			found = true
		}
	}
	if !found {
		t.Fatalf("plan warnings not in the activity log: %+v", m.logs)
	}
}

func TestOpDoneMessages(t *testing.T) {
	cases := []struct {
		msg   opDoneMsg
		level string
		want  string
	}{
		{opDoneMsg{kind: opConnect, action: "Connect s", err: fmt.Errorf("inner: %w", engine.ErrHandshakeTimeout)}, "err", "nothing was left configured"},
		{opDoneMsg{kind: opConnect, action: "Connect s", err: fmt.Errorf("boom")}, "err", "Connect s failed: boom"},
		{opDoneMsg{kind: opDisconnect, action: "Disconnect", err: fmt.Errorf("delete link: busy")}, "err", "sudo tint down --force"},
		{opDoneMsg{kind: opDisconnect, action: "Disconnect"}, "ok", "Disconnect completed"},
	}
	for _, tc := range cases {
		m := AppModel{}
		model, _ := m.Update(tc.msg)
		last := model.(AppModel).logs[0]
		if last.Level != tc.level || !strings.Contains(last.Message, tc.want) {
			t.Errorf("got %s %q, want %s containing %q", last.Level, last.Message, tc.level, tc.want)
		}
	}
}

func TestPlanPreviewEndpoints(t *testing.T) {
	f := newFixture(t)
	hostConf := writeSampleConf(t, f.tmp, "host.conf", "10.66.0.2/32", "10.64.0.1", "0.0.0.0/0", "se-got.example.net:51820")
	build := func(outer string) *planner.StackPlan {
		p := f.profile("x")
		p.Outer.Config = outer
		oc, err := config.ParseWGConfigFile(outer)
		if err != nil {
			t.Fatal(err)
		}
		ic, err := config.ParseWGConfigFile(f.innerConf)
		if err != nil {
			t.Fatal(err)
		}
		plan, err := planner.Build(p, oc, ic)
		if err != nil {
			t.Fatal(err)
		}
		return plan
	}

	eps, notes := previewOuterEndpoints(build(f.outerConf))
	if len(notes) != 0 || len(eps) != 1 || eps[0].String() != "198.51.100.1:51820" {
		t.Fatalf("literal endpoint should be used as-is: %v %v", eps, notes)
	}
	eps, notes = previewOuterEndpoints(build(hostConf))
	if len(eps) != 1 || len(notes) != 1 || !strings.Contains(notes[0], "PLACEHOLDER") || !strings.Contains(notes[0], "se-got.example.net") || !strings.Contains(notes[0], eps[0].IP.String()) {
		t.Fatalf("hostname endpoint must be labelled as placeholder: %v %v", eps, notes)
	}
}

func TestCheckRunsAsCommand(t *testing.T) {
	f := newFixture(t)
	m := newAppModel(f.eng, f.store, false)
	m, cmd := press(t, m, "x")
	if m.mode != viewCheck || !m.checking || cmd == nil {
		t.Fatal("check should start asynchronously")
	}
	if !strings.Contains(m.View(), "Running checks") {
		t.Fatalf("expected running state:\n%s", m.View())
	}
	model, _ := m.Update(checkDoneMsg{items: []engine.CheckItem{{Name: "nft", Status: "ok", Details: "found"}}})
	m = model.(AppModel)
	if m.checking || !strings.Contains(m.View(), "found") || strings.Contains(m.View(), "Running checks") {
		t.Fatalf("expected check results:\n%s", m.View())
	}
}

func TestDeleteDialogMentionsImportedCopies(t *testing.T) {
	f := newFixture(t)
	f.save(t, f.profile("gone"))
	m := newAppModel(f.eng, f.store, false)
	m, _ = press(t, m, "d")
	v := m.View()
	if !strings.Contains(v, "imported .conf copies") || !strings.Contains(v, "elsewhere will not be deleted") {
		t.Fatalf("delete dialog text inaccurate:\n%s", v)
	}
}

func TestTruncateRuneSafe(t *testing.T) {
	s := "/home/jürgen/ñandú/конфиг-домашний.conf"
	for n := 4; n < utf8.RuneCountInString(s); n++ {
		got := truncate(s, n)
		if !utf8.ValidString(got) || utf8.RuneCountInString(got) != n || !strings.HasPrefix(got, "…") {
			t.Fatalf("truncate(%d) = %q", n, got)
		}
	}
	if truncate("short", 10) != "short" {
		t.Fatal("short strings must be unchanged")
	}
}
