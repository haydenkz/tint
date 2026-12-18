package tui

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/viewport"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/haydenkz/tint/internal/config"
	"github.com/haydenkz/tint/internal/engine"
	"github.com/haydenkz/tint/internal/netops"
	"github.com/haydenkz/tint/internal/planner"
)

type viewMode int

const (
	viewDashboard viewMode = iota
	viewWizard
	viewPlan
	viewCheck
	viewConfirmDelete
	viewConfirmDisconnect
	viewLog
	viewHelp
)

const (
	statusInterval = time.Second            // kernel status poll
	animInterval   = 140 * time.Millisecond // frame time while something is moving
	maxLogEntries  = 500
)

type tickMsg time.Time     // status poll
type animTickMsg time.Time // animation frame; only scheduled while needed

type statusMsg struct {
	status *engine.StackStatus
	err    error
}

type progressMsg struct {
	event engine.ProgressEvent
	ch    <-chan engine.ProgressEvent
}

type opDoneMsg struct {
	kind   opKind
	action string
	err    error
}

type checkDoneMsg struct {
	items []engine.CheckItem
}

// logEntry is one line of the activity log.
type logEntry struct {
	at time.Time
	engine.ProgressEvent
}

// profilePreview is the plan a saved profile compiles to, or why it does not.
type profilePreview struct {
	plan *planner.StackPlan
	err  string
}

// planNotes are the planner's warnings for one stack, kept so they stay on
// screen while that stack is connected.
type planNotes struct {
	stack    string
	warnings []string
}

// AppModel is the root Bubble Tea model for the TintVPN TUI.
type AppModel struct {
	eng    *engine.Engine
	store  *config.ProfileStore
	isRoot bool

	mode      viewMode
	width     int
	height    int
	frame     int
	animating bool // an animation tick is pending

	profiles []*config.StackProfile
	previews map[string]profilePreview
	selected int

	status    *engine.StackStatus
	statusErr string
	outerRate transferRate
	innerRate transferRate

	busy      bool
	op        *operation // the running, or last failed, connect/disconnect
	cancelOp  context.CancelFunc
	notes     planNotes
	quitArmed bool // ctrl+c was pressed once during an operation

	logs       []logEntry
	notice     *logEntry // one-line transient feedback on the dashboard, cleared on next action
	planText   string    // the open plan preview, kept unwrapped so a resize can re-wrap it
	wizard     wizardModel
	viewport   viewport.Model
	checkItems []engine.CheckItem
	checking   bool
}

// NewAppModel creates the interactive TUI model backed by an Engine and ProfileStore.
func NewAppModel(eng *engine.Engine, store *config.ProfileStore) AppModel {
	return newAppModel(eng, store, os.Geteuid() == 0)
}

func newAppModel(eng *engine.Engine, store *config.ProfileStore, isRoot bool) AppModel {
	m := AppModel{
		eng:      eng,
		store:    store,
		isRoot:   isRoot,
		mode:     viewDashboard,
		width:    100,
		height:   32,
		viewport: viewport.New(80, 20),
	}
	m.resize()
	m.reloadProfiles()
	if eng != nil {
		if st, err := eng.Status(context.Background()); err != nil {
			m.statusErr = err.Error()
		} else {
			m.status = st
		}
	}
	return m
}

// resize fits the scrolling viewport and the wizard to the current terminal.
func (m *AppModel) resize() {
	l := newLayout(m.width, m.height)
	m.viewport.Width = modalInner(l.width)
	m.viewport.Height = max(1, l.modalRows()-2)
	m.wizard.setSize(l.width, l.modalRows())
}

func (m *AppModel) reloadProfiles() {
	if m.store == nil {
		return
	}
	list, err := m.store.List()
	if err != nil {
		m.notify("err", "Load profiles: "+err.Error())
		return
	}
	m.profiles = list
	if m.selected >= len(m.profiles) {
		m.selected = max(0, len(m.profiles)-1)
	}
	m.previews = make(map[string]profilePreview, len(list))
	for _, p := range list {
		m.previews[p.Stack.Name] = previewOf(p)
	}
}

// loadPlan parses a profile's two WireGuard configs and compiles the plan.
func loadPlan(p *config.StackProfile) (*planner.StackPlan, error) {
	outerCfg, err := config.ParseWGConfigFile(p.Outer.Config)
	if err != nil {
		return nil, fmt.Errorf("outer config: %w", err)
	}
	innerCfg, err := config.ParseWGConfigFile(p.Inner.Config)
	if err != nil {
		return nil, fmt.Errorf("inner config: %w", err)
	}
	plan, err := planner.Build(p, outerCfg, innerCfg)
	if err != nil {
		return nil, fmt.Errorf("plan: %w", err)
	}
	return plan, nil
}

func previewOf(p *config.StackProfile) profilePreview {
	plan, err := loadPlan(p)
	if err != nil {
		return profilePreview{err: err.Error()}
	}
	return profilePreview{plan: plan}
}

// refreshSelectedPreview re-reads the selected profile's configs, so the
// dashboard preview follows edits made to the .conf files outside tint.
func (m *AppModel) refreshSelectedPreview() {
	if p := m.selectedProfile(); p != nil && m.previews != nil {
		m.previews[p.Stack.Name] = previewOf(p)
	}
}

func (m AppModel) selectedProfile() *config.StackProfile {
	if m.selected < 0 || m.selected >= len(m.profiles) {
		return nil
	}
	return m.profiles[m.selected]
}

func (m *AppModel) addLog(level, msg string) {
	m.logs = append(m.logs, logEntry{at: time.Now(), ProgressEvent: engine.ProgressEvent{Level: level, Message: msg}})
	if len(m.logs) > maxLogEntries {
		m.logs = m.logs[len(m.logs)-maxLogEntries:]
	}
	if m.mode == viewLog {
		m.refreshLog(m.viewport.AtBottom())
	}
}

// notify records an event in the activity log and shows it as a single-line
// transient notice on the dashboard until the user's next action.
func (m *AppModel) notify(level, msg string) {
	m.addLog(level, msg)
	e := m.logs[len(m.logs)-1]
	m.notice = &e
}

func (m AppModel) Init() tea.Cmd {
	return tea.Batch(m.pollStatusCmd(), tickCmd())
}

func tickCmd() tea.Cmd {
	return tea.Tick(statusInterval, func(t time.Time) tea.Msg {
		return tickMsg(t)
	})
}

func (m AppModel) pollStatusCmd() tea.Cmd {
	eng := m.eng
	return func() tea.Msg {
		if eng == nil {
			return statusMsg{}
		}
		st, err := eng.Status(context.Background())
		return statusMsg{status: st, err: err}
	}
}

// wantsAnimation reports whether anything on screen is moving, which is only
// a spinner while an operation or the checks run. Every other screen, the
// connected dashboard included, redraws only on events.
func (m AppModel) wantsAnimation() bool {
	return m.busy || m.checking
}

// animationCmd schedules the next frame if one is needed and none is pending.
func (m *AppModel) animationCmd() tea.Cmd {
	if m.animating || !m.wantsAnimation() {
		return nil
	}
	m.animating = true
	return tea.Tick(animInterval, func(t time.Time) tea.Msg {
		return animTickMsg(t)
	})
}

func (m AppModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	next, cmd := m.update(msg)
	frame := next.animationCmd() // marks next as animating, so it comes first
	return next, tea.Batch(cmd, frame)
}

func (m AppModel) update(msg tea.Msg) (AppModel, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
		m.resize()
		switch m.mode {
		case viewLog:
			m.refreshLog(m.viewport.AtBottom())
		case viewPlan:
			m.viewport.SetContent(stylePlanText(m.planText, m.viewport.Width))
		}
		return m, nil

	case animTickMsg:
		m.animating = false
		if m.wantsAnimation() {
			m.frame++
		}
		return m, nil

	case tickMsg:
		return m, tea.Batch(m.pollStatusCmd(), tickCmd())

	case statusMsg:
		if msg.err != nil {
			m.statusErr = msg.err.Error()
			m.status = nil
			m.outerRate = transferRate{}
			m.innerRate = transferRate{}
			return m, nil
		}
		m.statusErr = ""
		if msg.status != nil {
			m.status = msg.status
			if msg.status.Active {
				now := time.Now()
				m.outerRate.update(msg.status.Outer.WG, now)
				m.innerRate.update(msg.status.Inner.WG, now)
			} else {
				m.outerRate = transferRate{}
				m.innerRate = transferRate{}
			}
		}
		return m, nil

	case progressMsg:
		m.addLog(msg.event.Level, msg.event.Message)
		if m.op != nil && !m.op.finished {
			m.op.add(msg.event)
		}
		return m, waitForProgress(msg.ch)

	case opDoneMsg:
		m.busy = false
		m.quitArmed = false
		m.cancelOp = nil
		level, text := opResultLog(msg)
		m.addLog(level, text)
		switch {
		case m.op == nil:
		case msg.err == nil:
			m.op = nil
			m.notice = nil
		case errors.Is(msg.err, context.Canceled):
			m.op = nil
			e := m.logs[len(m.logs)-1]
			m.notice = &e
		default:
			// Keep the failed sequence on screen until it is dismissed.
			m.op.finish(msg.err, text, time.Now())
		}
		return m, m.pollStatusCmd()

	case checkDoneMsg:
		m.checking = false
		m.checkItems = msg.items
		return m, nil

	case wizardSavedMsg:
		m.mode = viewDashboard
		m.reloadProfiles()
		for i, p := range m.profiles {
			if p.Stack.Name == msg.profile.Stack.Name {
				m.selected = i
				break
			}
		}
		switch {
		case msg.renamedFrom != "" && msg.renameErr != nil:
			m.notify("warn", fmt.Sprintf("Saved stack %q, but removing old profile %q failed: %v", msg.profile.Stack.Name, msg.renamedFrom, msg.renameErr))
		case msg.renamedFrom != "":
			m.notify("ok", fmt.Sprintf("Renamed stack %q to %q", msg.renamedFrom, msg.profile.Stack.Name))
		default:
			m.notify("ok", fmt.Sprintf("Saved stack %q", msg.profile.Stack.Name))
		}
		return m, nil

	case wizardCancelMsg:
		m.mode = viewDashboard
		return m, nil
	}

	km, isKey := msg.(tea.KeyMsg)
	if isKey && km.String() == "ctrl+c" && m.mode != viewWizard {
		return m.quit(true)
	}

	switch m.mode {
	case viewWizard:
		var cmd tea.Cmd
		m.wizard, cmd = m.wizard.Update(msg)
		return m, cmd

	case viewPlan, viewLog:
		if isKey {
			switch km.String() {
			case "esc", "q", "p", "l":
				m.mode = viewDashboard
				return m, nil
			case "g", "home":
				m.viewport.GotoTop()
				return m, nil
			case "G", "end":
				m.viewport.GotoBottom()
				return m, nil
			}
		}
		var cmd tea.Cmd
		m.viewport, cmd = m.viewport.Update(msg)
		return m, cmd

	case viewHelp:
		if isKey {
			m.mode = viewDashboard
		}
		return m, nil

	case viewCheck:
		if isKey {
			switch km.String() {
			case "esc", "q", "x":
				m.mode = viewDashboard
				return m, nil
			case "r":
				return m.startCheck()
			}
		}
		return m, nil

	case viewConfirmDelete:
		if isKey {
			switch km.String() {
			case "y", "enter":
				if p := m.selectedProfile(); p != nil {
					if err := m.store.Delete(p.Stack.Name); err != nil {
						m.notify("err", "Delete failed: "+err.Error())
					} else {
						m.notify("ok", fmt.Sprintf("Deleted stack %q", p.Stack.Name))
						m.reloadProfiles()
					}
				}
				m.mode = viewDashboard
			case "n", "esc", "q":
				m.mode = viewDashboard
			}
		}
		return m, nil

	case viewConfirmDisconnect:
		if isKey {
			switch km.String() {
			case "y", "enter":
				m.mode = viewDashboard
				return m.startDisconnect()
			case "n", "esc", "q":
				m.mode = viewDashboard
			}
		}
		return m, nil
	}

	if isKey {
		return m.updateDashboard(km)
	}
	return m, nil
}

func (m AppModel) updateDashboard(km tea.KeyMsg) (AppModel, tea.Cmd) {
	// A failed operation stays on screen until it is acknowledged. Reading the
	// log or the help does not acknowledge it; any other key does, and does
	// nothing else, so a stray enter cannot start the next attempt unseen.
	if m.op != nil && m.op.finished {
		switch km.String() {
		case "l", "?", "q":
		default:
			m.op = nil
			return m, nil
		}
	}

	if km.String() == "esc" && m.busy && m.cancelOp != nil {
		m.cancelConnect()
		return m, nil
	}

	// Clear any previous transient notice once the user moves on.
	if km.String() != "l" && km.String() != "?" {
		m.notice = nil
	}

	switch km.String() {
	case "q":
		return m.quit(false)

	case "up", "k":
		if m.selected > 0 {
			m.selected--
			m.refreshSelectedPreview()
		}
	case "down", "j":
		if m.selected < len(m.profiles)-1 {
			m.selected++
			m.refreshSelectedPreview()
		}

	case "n":
		m.wizard = newWizard(m.store, nil, m.activeStackName())
		m.mode = viewWizard
		m.resize()

	case "e":
		if p := m.selectedProfile(); p != nil {
			m.wizard = newWizard(m.store, p, m.activeStackName())
			m.mode = viewWizard
			m.resize()
		}

	case "d":
		if p := m.selectedProfile(); p != nil {
			if m.activeStackName() == p.Stack.Name {
				m.notify("warn", "Disconnect the active stack before deleting it")
			} else {
				m.mode = viewConfirmDelete
			}
		}

	case "p":
		m.openPlanPreview()

	case "l":
		m.mode = viewLog
		m.refreshLog(true)

	case "?":
		m.mode = viewHelp

	case "x":
		m.mode = viewCheck
		return m.startCheck()

	case "enter", "c":
		switch {
		case m.busy:
		case !m.isRoot:
			m.notify("warn", "Root privileges required to connect — run: sudo tint")
		case m.activeStackName() != "":
			m.mode = viewConfirmDisconnect
		default:
			return m.startConnect()
		}
	}
	return m, nil
}

func (m *AppModel) cancelConnect() {
	if m.cancelOp == nil {
		return
	}
	m.cancelOp()
	m.cancelOp = nil
	msg := "Cancelling connect and rolling back..."
	m.addLog("warn", msg)
	if m.op != nil && !m.op.finished {
		m.op.add(engine.ProgressEvent{Level: "warn", Message: msg})
	}
}

// quit leaves the program, except that it will not abandon a connect or
// disconnect half-way: q is refused while one runs, and ctrl+c cancels a
// running connect cleanly (pressing ctrl+c a second time forces exit).
func (m AppModel) quit(force bool) (AppModel, tea.Cmd) {
	if !m.busy || (force && m.quitArmed) {
		return m, tea.Quit
	}
	if force {
		m.quitArmed = true
		if m.cancelOp != nil {
			m.cancelConnect()
			m.notify("warn", "Cancelling connect cleanly. Press ctrl+c again to force quit immediately")
		} else {
			m.notify("warn", "An operation is still running. Press ctrl+c again to quit anyway; that can leave tunnels half-configured (clean up with: sudo tint down --force)")
		}
	} else {
		m.notify("warn", "An operation is still running; wait for it to finish before quitting")
	}
	return m, nil
}

func (m *AppModel) openPlanPreview() {
	p := m.selectedProfile()
	if p == nil {
		m.notify("warn", "Select or create a stack first to inspect its routing plan")
		return
	}
	plan, err := loadPlan(p)
	if err != nil {
		m.notify("err", fmt.Sprintf("Cannot show the plan for %q: %v", p.Stack.Name, err))
		return
	}

	endpoints, placeholders := previewOuterEndpoints(plan)

	var b strings.Builder
	b.WriteString(planner.FormatSummary(plan))
	b.WriteString("\nGENERATED NFTABLES TABLE (inet tintvpn)\n")
	for _, ph := range placeholders {
		b.WriteString("NOTE: " + ph + "\n")
	}
	b.WriteString("\n")
	var fw netops.FirewallClient
	if m.eng != nil {
		fw = m.eng.Firewall
	}
	if fw == nil {
		fw = netops.NewNFTFirewallClient()
	}
	b.WriteString(fw.Render(netops.FirewallConfig{
		OuterInterface: plan.Outer.Interface,
		InnerInterface: plan.Inner.Interface,
		OuterMark:      plan.Outer.FwMark,
		InnerMark:      plan.Inner.FwMark,
		OuterEndpoints: endpoints,
		KillSwitch:     plan.KillSwitch,
		AllowLocalLAN:  plan.AllowLocalLAN,
	}))

	m.planText = b.String()
	m.viewport.SetContent(stylePlanText(m.planText, m.viewport.Width))
	m.viewport.GotoTop()
	m.mode = viewPlan
}

// previewOuterEndpoints returns the outer peer endpoints for the nftables preview.
// Literal IPs are used as-is; hostnames are only resolved at connect time, so
// they are shown as documentation-range placeholders, each explained by a note.
func previewOuterEndpoints(plan *planner.StackPlan) ([]net.UDPAddr, []string) {
	var eps []net.UDPAddr
	var notes []string
	if plan == nil || plan.Outer.WG == nil {
		return nil, nil
	}
	for _, p := range plan.Outer.WG.Peers {
		if p.EndpointHost == "" {
			continue
		}
		if ip, err := netip.ParseAddr(p.EndpointHost); err == nil {
			eps = append(eps, net.UDPAddr{IP: net.IP(ip.Unmap().AsSlice()), Port: p.EndpointPort})
			continue
		}
		ph := netip.AddrFrom4([4]byte{192, 0, 2, byte(len(notes) + 1)})
		eps = append(eps, net.UDPAddr{IP: net.IP(ph.AsSlice()), Port: p.EndpointPort})
		notes = append(notes, fmt.Sprintf("outer endpoint %s is a hostname, resolved only at connect time; %s below is a PLACEHOLDER for its address.", p.EndpointRaw, ph))
	}
	return eps, notes
}

func (m AppModel) activeStackName() string {
	if m.status != nil && m.status.Active {
		return m.status.StackName
	}
	return ""
}

// activeWarnings returns the planner's warnings for the connected stack: the
// ones captured when this session connected it, otherwise the ones its saved
// profile produces now.
func (m AppModel) activeWarnings() []string {
	name := m.activeStackName()
	if name == "" {
		return nil
	}
	if m.notes.stack == name {
		return m.notes.warnings
	}
	if pv, ok := m.previews[name]; ok && pv.plan != nil {
		return pv.plan.Warnings
	}
	return nil
}

func (m AppModel) startCheck() (AppModel, tea.Cmd) {
	if m.checking {
		return m, nil
	}
	eng := m.eng
	if eng == nil {
		return m, nil
	}
	m.checking = true
	m.checkItems = nil
	return m, func() tea.Msg {
		return checkDoneMsg{items: eng.Check(context.Background())}
	}
}

// opResultLog turns a finished connect/disconnect into an activity-log entry.
func opResultLog(msg opDoneMsg) (level, text string) {
	if msg.err == nil {
		return "ok", fmt.Sprintf("%s completed", msg.action)
	}
	switch msg.kind {
	case opConnect:
		if errors.Is(msg.err, context.Canceled) {
			return "warn", fmt.Sprintf("%s cancelled; everything was rolled back", msg.action)
		}
		if errors.Is(msg.err, engine.ErrHandshakeTimeout) {
			return "err", fmt.Sprintf("%s failed: no WireGuard handshake in time (%v). Everything was rolled back; nothing was left configured.", msg.action, msg.err)
		}
	case opDisconnect:
		return "err", fmt.Sprintf("%s incomplete: %v. Some tunnel state may remain; run: sudo tint down --force", msg.action, msg.err)
	}
	return "err", fmt.Sprintf("%s failed: %v", msg.action, msg.err)
}

func (m AppModel) startConnect() (AppModel, tea.Cmd) {
	p := m.selectedProfile()
	if p == nil {
		m.notify("warn", "No stack selected — press n to create one")
		return m, nil
	}
	plan, err := loadPlan(p)
	if err != nil {
		m.notify("err", fmt.Sprintf("Cannot connect %q: %v", p.Stack.Name, err))
		return m, nil
	}

	for _, w := range plan.Warnings {
		m.addLog("warn", w)
	}
	m.busy = true
	m.notice = nil
	m.addLog("info", fmt.Sprintf("Connecting %q...", plan.StackName))

	m.op = newOperation(opConnect, plan.StackName, time.Now())
	m.op.warnings = plan.Warnings
	m.notes = planNotes{stack: plan.StackName, warnings: plan.Warnings}

	ctx, cancel := context.WithCancel(context.Background())
	m.cancelOp = cancel

	ch := make(chan engine.ProgressEvent, 32)
	eng := m.eng
	opCmd := func() tea.Msg {
		defer close(ch)
		defer cancel()
		_, err := eng.Up(ctx, plan, engine.UpOptions{
			WaitForHandshake: true,
			Timeout:          plan.HandshakeTimeout,
			Progress:         forwardProgress(ch),
		})
		return opDoneMsg{kind: opConnect, action: "Connect " + plan.StackName, err: err}
	}
	return m, tea.Batch(opCmd, waitForProgress(ch))
}

func (m AppModel) startDisconnect() (AppModel, tea.Cmd) {
	m.busy = true
	m.addLog("info", "Disconnecting...")
	m.op = newOperation(opDisconnect, m.activeStackName(), time.Now())

	ch := make(chan engine.ProgressEvent, 32)
	eng := m.eng
	opCmd := func() tea.Msg {
		defer close(ch)
		err := eng.Down(context.Background(), false, forwardProgress(ch))
		return opDoneMsg{kind: opDisconnect, action: "Disconnect", err: err}
	}
	return m, tea.Batch(opCmd, waitForProgress(ch))
}

// forwardProgress relays engine events to the UI without ever blocking the
// engine; if the UI falls far behind, an event is dropped rather than stall it.
func forwardProgress(ch chan<- engine.ProgressEvent) engine.ProgressFunc {
	return func(ev engine.ProgressEvent) {
		select {
		case ch <- ev:
		default:
		}
	}
}

func waitForProgress(ch <-chan engine.ProgressEvent) tea.Cmd {
	if ch == nil {
		return nil
	}
	return func() tea.Msg {
		ev, ok := <-ch
		if !ok {
			return nil
		}
		return progressMsg{event: ev, ch: ch}
	}
}

func (m AppModel) View() string {
	l := newLayout(m.width, m.height)
	var body []string
	switch m.mode {
	case viewWizard:
		body = placeModal(m.wizard.render(), l)
	case viewPlan:
		body = placeModal(m.renderPlanModal(l), l)
	case viewLog:
		body = placeModal(m.renderLogModal(l), l)
	case viewHelp:
		body = placeModal(m.renderHelpModal(l), l)
	case viewCheck:
		body = placeModal(m.renderCheckModal(l), l)
	case viewConfirmDelete:
		body = placeModal(m.renderConfirmDelete(l), l)
	case viewConfirmDisconnect:
		body = placeModal(m.renderConfirmDisconnect(l), l)
	default:
		body = m.renderDashboard(l)
	}
	hints, pinned := m.hints()
	return l.frame(m.renderHeader(l.width), body, renderHints(hints, pinned, l.width))
}

// hints returns the footer for the current view: its actions, most important
// first, and the hints pinned to the right edge.
func (m AppModel) hints() (hints, pinned []keyHint) {
	back := keyHint{"esc", "back"}
	switch m.mode {
	case viewWizard:
		return m.wizard.hints(), nil
	case viewPlan:
		return []keyHint{{"↑↓", "scroll"}, {"pgup/pgdn", "page"}, {"g/G", "top/bottom"}, back}, nil
	case viewLog:
		return []keyHint{{"↑↓", "scroll"}, {"pgup/pgdn", "page"}, {"g/G", "top/bottom"}, back}, nil
	case viewHelp:
		return []keyHint{{"any key", "close"}}, nil
	case viewCheck:
		if m.checking {
			return []keyHint{back}, nil
		}
		return []keyHint{{"r", "re-run"}, back}, nil
	case viewConfirmDelete:
		return []keyHint{{"y", "delete"}, {"n/esc", "cancel"}}, nil
	case viewConfirmDisconnect:
		return []keyHint{{"y/enter", "disconnect"}, {"n/esc", "cancel"}}, nil
	}

	pinned = []keyHint{{"?", "help"}, {"q", "quit"}}
	switch {
	case m.busy:
		if m.cancelOp != nil {
			return []keyHint{{"esc", "cancel"}, {"l", "log"}}, []keyHint{{"?", "help"}}
		}
		return []keyHint{{"l", "log"}}, []keyHint{{"?", "help"}}
	case m.op != nil && m.op.failed():
		return []keyHint{{"esc", "dismiss"}, {"l", "log"}}, pinned
	}
	// Only what would do something right now is offered.
	selected := m.selectedProfile() != nil
	switch {
	case !m.isRoot:
		// Read-only: connecting and disconnecting need root, so neither is offered
		// (the header says to run with sudo).
	case m.activeStackName() != "":
		hints = append(hints, keyHint{"enter", "disconnect"})
	case selected:
		hints = append(hints, keyHint{"enter", "connect"})
	}
	if len(m.profiles) > 1 {
		hints = append(hints, keyHint{"↑↓", "select"})
	}
	hints = append(hints, keyHint{"n", "new"})
	if selected {
		hints = append(hints, keyHint{"e", "edit"}, keyHint{"p", "plan"})
	}
	hints = append(hints, keyHint{"x", "check"}, keyHint{"l", "log"})
	if selected {
		hints = append(hints, keyHint{"d", "delete"})
	}
	return hints, pinned
}

// Run launches the full-screen Bubble Tea TUI.
func Run(eng *engine.Engine, store *config.ProfileStore) error {
	p := tea.NewProgram(NewAppModel(eng, store), tea.WithAltScreen())
	_, err := p.Run()
	return err
}
