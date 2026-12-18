package tui

import (
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/charmbracelet/bubbles/filepicker"
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/haydenkz/tint/internal/config"
	"github.com/haydenkz/tint/internal/planner"
)

const (
	wizStepOuter = iota
	wizStepInner
	wizStepRouting
	wizStepReview
)

type wizardSavedMsg struct {
	profile *config.StackProfile
	// renamedFrom is the previous name when an edit renamed the profile.
	renamedFrom string
	// renameErr is set when the new profile was saved but removing the old one failed.
	renameErr error
}

type wizardCancelMsg struct{}

// wizardModel drives the 4-step interactive stack creation / editing wizard.
type wizardModel struct {
	store   *config.ProfileStore
	editing bool
	// original is a private copy of the profile being edited (nil for a new profile).
	// Fields the wizard has no input for are carried over from it unchanged.
	original *config.StackProfile
	// activeStack is the name of the currently connected stack ("" if none).
	activeStack string
	step        int
	width       int
	height      int

	// Step 1: Name & Outer .conf
	nameInput      textinput.Model
	outerPathInput textinput.Model
	step1Focus     int // 0=name, 1=outer path
	outerParsed    *config.WGConfig
	outerParseErr  string

	// Step 2: Inner .conf + import toggle
	innerPathInput textinput.Model
	importConfs    bool
	step2Focus     int // 0=inner path, 1=import toggle
	innerParsed    *config.WGConfig
	innerParseErr  string

	// Step 3: Routing, MTU & Split DNS
	allowedIPsInput textinput.Model
	innerDNSInput   textinput.Model
	dnsDomainsInput textinput.Model
	innerMTUInput   textinput.Model
	killSwitch      bool
	allowLocalLAN   bool
	step3Focus      int // 0..5

	// Step 4: Live validation plan
	previewPlan *planner.StackPlan
	previewErr  string
	saveErr     string
	// nameClash is set when saving would overwrite a different existing profile;
	// the save then needs an explicit "y" on the review step.
	nameClash bool

	// Embedded .conf file picker modal
	browsing       bool
	browseForInner bool
	picker         filepicker.Model
}

func newInput(placeholder string, limit int) textinput.Model {
	in := textinput.New()
	in.Prompt = "› "
	in.Placeholder = placeholder
	in.CharLimit = limit
	in.TextStyle = styleText
	in.PlaceholderStyle = styleFaint
	in.PromptStyle = styleFaint
	in.Cursor.Style = styleBrand
	return in
}

func newWizard(store *config.ProfileStore, existing *config.StackProfile, activeStack string) wizardModel {
	fp := filepicker.New()
	fp.AllowedTypes = []string{".conf"}
	fp.CurrentDirectory = defaultBrowseDir()
	fp.ShowHidden = true

	w := wizardModel{
		store:           store,
		activeStack:     activeStack,
		nameInput:       newInput("mullvad-home", 48),
		outerPathInput:  newInput("/path/to/provider.conf", 0),
		innerPathInput:  newInput("/path/to/home-server.conf", 0),
		allowedIPsInput: newInput("192.168.1.0/24, 10.0.0.0/24", 0),
		innerDNSInput:   newInput("192.168.1.1", 0),
		dnsDomainsInput: newInput("internal, home.arpa", 0),
		innerMTUInput:   newInput("automatic", 5),
		killSwitch:      true,
		allowLocalLAN:   true,
		picker:          fp,
	}
	w.setSize(80, 19)

	if existing != nil {
		w.editing = true
		w.original = cloneProfile(existing)
		w.nameInput.SetValue(existing.Stack.Name)
		w.outerPathInput.SetValue(existing.Outer.Config)
		w.innerPathInput.SetValue(existing.Inner.Config)
		w.allowedIPsInput.SetValue(strings.Join(existing.Inner.AllowedIPs, ", "))
		w.innerDNSInput.SetValue(strings.Join(existing.Inner.DNS, ", "))
		w.dnsDomainsInput.SetValue(strings.Join(existing.Inner.DNSDomains, ", "))
		if existing.Inner.MTU > 0 {
			w.innerMTUInput.SetValue(strconv.Itoa(existing.Inner.MTU))
		}
		w.killSwitch = existing.Stack.KillSwitch
		w.allowLocalLAN = existing.Stack.AllowLocalLAN
		w.inspectOuter()
		w.inspectInner()
	}

	w.focusStepInputs()
	return w
}

func cloneProfile(p *config.StackProfile) *config.StackProfile {
	c := *p
	cloneTunnel := func(t *config.TunnelSettings) {
		t.AllowedIPs = append([]string(nil), t.AllowedIPs...)
		t.DNS = append([]string(nil), t.DNS...)
		t.DNSDomains = append([]string(nil), t.DNSDomains...)
	}
	cloneTunnel(&c.Outer)
	cloneTunnel(&c.Inner)
	return &c
}

func defaultBrowseDir() string {
	if os.Geteuid() == 0 {
		if sudoUser := os.Getenv("SUDO_USER"); sudoUser != "" && sudoUser != "root" {
			if u, err := user.Lookup(sudoUser); err == nil && u.HomeDir != "" {
				return u.HomeDir
			}
		}
	}
	if h, err := os.UserHomeDir(); err == nil && h != "" {
		return h
	}
	return "/"
}

func expandPath(p string) string {
	p = strings.TrimSpace(p)
	if strings.HasPrefix(p, "~/") || p == "~" {
		home := defaultBrowseDir()
		return filepath.Join(home, strings.TrimPrefix(p, "~"))
	}
	return p
}

// wizardMaxWidth caps the dialog so its form stays a comfortable line length.
const wizardMaxWidth = 100

// setSize gives the wizard the content width and the body rows it may use.
func (w *wizardModel) setSize(width, height int) {
	w.width = width
	w.height = height
	w.picker.Height = max(3, height-7)
	field := max(8, modalInner(w.dialogWidth())-6)
	for _, in := range w.inputs() {
		in.Width = field
	}
}

func (w *wizardModel) dialogWidth() int {
	return min(w.width, wizardMaxWidth)
}

func (w *wizardModel) inputs() []*textinput.Model {
	return []*textinput.Model{
		&w.nameInput, &w.outerPathInput, &w.innerPathInput,
		&w.allowedIPsInput, &w.innerDNSInput, &w.dnsDomainsInput, &w.innerMTUInput,
	}
}

func (w *wizardModel) inspectOuter() {
	p := expandPath(w.outerPathInput.Value())
	if p == "" {
		w.outerParsed = nil
		w.outerParseErr = ""
		return
	}
	cfg, err := config.ParseWGConfigFile(p)
	if err != nil {
		w.outerParsed = nil
		w.outerParseErr = err.Error()
		return
	}
	w.outerParsed = cfg
	w.outerParseErr = ""
}

func (w *wizardModel) inspectInner() {
	p := expandPath(w.innerPathInput.Value())
	if p == "" {
		w.innerParsed = nil
		w.innerParseErr = ""
		return
	}
	cfg, err := config.ParseWGConfigFile(p)
	if err != nil {
		w.innerParsed = nil
		w.innerParseErr = err.Error()
		return
	}
	w.innerParsed = cfg
	w.innerParseErr = ""

	// Pre-populate Step 3 fields from the inner .conf if currently blank.
	if strings.TrimSpace(w.allowedIPsInput.Value()) == "" {
		pfxs := cfg.AllAllowedIPs()
		strs := make([]string, len(pfxs))
		for i, pfx := range pfxs {
			strs[i] = pfx.String()
		}
		w.allowedIPsInput.SetValue(strings.Join(strs, ", "))
	}
	if strings.TrimSpace(w.innerDNSInput.Value()) == "" && len(cfg.Interface.DNS) > 0 {
		strs := make([]string, len(cfg.Interface.DNS))
		for i, a := range cfg.Interface.DNS {
			strs[i] = a.String()
		}
		w.innerDNSInput.SetValue(strings.Join(strs, ", "))
	}
	if strings.TrimSpace(w.dnsDomainsInput.Value()) == "" && len(cfg.Interface.DNSSearch) > 0 {
		w.dnsDomainsInput.SetValue(strings.Join(cfg.Interface.DNSSearch, ", "))
	}
}

// focusedInput returns the text input that has focus on the current step, or
// nil when a checkbox (or nothing) is focused.
func (w *wizardModel) focusedInput() *textinput.Model {
	switch w.step {
	case wizStepOuter:
		if w.step1Focus == 0 {
			return &w.nameInput
		}
		return &w.outerPathInput
	case wizStepInner:
		if w.step2Focus == 0 {
			return &w.innerPathInput
		}
	case wizStepRouting:
		switch w.step3Focus {
		case 0:
			return &w.allowedIPsInput
		case 1:
			return &w.innerDNSInput
		case 2:
			return &w.dnsDomainsInput
		case 3:
			return &w.innerMTUInput
		}
	}
	return nil
}

func (w *wizardModel) focusStepInputs() {
	focused := w.focusedInput()
	for _, in := range w.inputs() {
		if in == focused {
			in.Focus()
			in.PromptStyle = styleBrand
		} else {
			in.Blur()
			in.PromptStyle = styleFaint
		}
	}
}

// refreshMTUHint shows, as the MTU field's placeholder, the inner MTU the
// planner itself picks for the current answers when the field is left blank.
func (w *wizardModel) refreshMTUHint() {
	w.innerMTUInput.Placeholder = "automatic"
	if w.outerParsed == nil || w.innerParsed == nil {
		return
	}
	p, err := w.buildCandidateProfile()
	if err != nil {
		return
	}
	p.Inner.MTU = 0
	if plan, err := planner.Build(p, w.outerParsed.Clone(), w.innerParsed.Clone()); err == nil {
		w.innerMTUInput.Placeholder = fmt.Sprintf("automatic (%d)", plan.Inner.MTU)
	}
}

func (w *wizardModel) buildCandidateProfile() (*config.StackProfile, error) {
	name := strings.TrimSpace(w.nameInput.Value())
	if err := config.ValidateStackName(name); err != nil {
		return nil, err
	}
	outerPath := expandPath(w.outerPathInput.Value())
	innerPath := expandPath(w.innerPathInput.Value())
	if outerPath == "" {
		return nil, fmt.Errorf("outer .conf path is required")
	}
	if innerPath == "" {
		return nil, fmt.Errorf("inner .conf path is required")
	}

	var innerMTU int
	if raw := strings.TrimSpace(w.innerMTUInput.Value()); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 1280 || v > 65535 {
			return nil, fmt.Errorf("invalid inner MTU %q (must be 1280-65535 or blank for auto)", raw)
		}
		innerMTU = v
	}

	var p *config.StackProfile
	if w.original != nil {
		// Start from the edited profile so settings without a wizard field
		// (outer MTU, interface names, keepalive, handshake timeout, outer
		// overrides) survive the edit.
		p = cloneProfile(w.original)
		p.Path = ""
	} else {
		p = &config.StackProfile{
			Stack: config.StackSettings{HandshakeTimeout: config.DefaultHandshakeTimeout},
			Outer: config.TunnelSettings{Interface: config.DefaultOuterInterface},
			Inner: config.TunnelSettings{Interface: config.DefaultInnerInterface},
		}
	}
	p.Stack.Name = name
	p.Stack.KillSwitch = w.killSwitch
	p.Stack.AllowLocalLAN = w.allowLocalLAN
	p.Outer.Config = outerPath
	p.Inner.Config = innerPath
	p.Inner.MTU = innerMTU
	p.Inner.AllowedIPs = splitNonEmptyCSV(w.allowedIPsInput.Value())
	p.Inner.DNS = splitNonEmptyCSV(w.innerDNSInput.Value())
	p.Inner.DNSDomains = splitNonEmptyCSV(w.dnsDomainsInput.Value())
	return p, nil
}

// originalName is the name of the profile being edited ("" for a new profile).
func (w *wizardModel) originalName() string {
	if w.original == nil {
		return ""
	}
	return w.original.Stack.Name
}

// isRename reports whether saving under name renames the edited profile.
func (w *wizardModel) isRename(name string) bool {
	return w.original != nil && name != w.original.Stack.Name
}

// clashes reports whether saving under name would overwrite a different saved profile.
func (w *wizardModel) clashes(name string) bool {
	if w.store == nil || !w.store.Exists(name) {
		return false
	}
	return w.original == nil || w.isRename(name)
}

func (w *wizardModel) refreshReviewPlan() {
	w.previewPlan = nil
	w.previewErr = ""
	w.saveErr = ""
	w.nameClash = false

	p, err := w.buildCandidateProfile()
	if err != nil {
		w.previewErr = err.Error()
		return
	}
	if w.isRename(p.Stack.Name) && w.activeStack != "" && w.originalName() == w.activeStack {
		w.previewErr = fmt.Sprintf("stack %q is connected and cannot be renamed; disconnect it first or keep the name %q", w.activeStack, w.activeStack)
		return
	}
	w.nameClash = w.clashes(p.Stack.Name)
	outerCfg, err := config.ParseWGConfigFile(p.Outer.Config)
	if err != nil {
		w.previewErr = fmt.Sprintf("outer config: %v", err)
		return
	}
	innerCfg, err := config.ParseWGConfigFile(p.Inner.Config)
	if err != nil {
		w.previewErr = fmt.Sprintf("inner config: %v", err)
		return
	}
	plan, err := planner.Build(p, outerCfg, innerCfg)
	if err != nil {
		w.previewErr = err.Error()
		return
	}
	w.previewPlan = plan
}

func (w wizardModel) Update(msg tea.Msg) (wizardModel, tea.Cmd) {
	// File picker modal active
	if w.browsing {
		if km, ok := msg.(tea.KeyMsg); ok && (km.String() == "esc" || km.String() == "ctrl+c") {
			w.browsing = false
			return w, nil
		}
		var cmd tea.Cmd
		w.picker, cmd = w.picker.Update(msg)
		if didSelect, path := w.picker.DidSelectFile(msg); didSelect {
			w.browsing = false
			if w.browseForInner {
				w.innerPathInput.SetValue(path)
				w.inspectInner()
			} else {
				w.outerPathInput.SetValue(path)
				w.inspectOuter()
			}
			return w, nil
		}
		return w, cmd
	}

	if km, ok := msg.(tea.KeyMsg); ok {
		switch km.String() {
		case "esc":
			if w.step == wizStepOuter {
				return w, func() tea.Msg { return wizardCancelMsg{} }
			}
			w.step--
			w.focusStepInputs()
			return w, nil

		case "ctrl+b", "f2":
			if w.step == wizStepOuter || w.step == wizStepInner {
				w.browsing = true
				w.browseForInner = (w.step == wizStepInner)
				return w, w.picker.Init()
			}

		case "tab", "down":
			w.advanceFocus(1)
			return w, nil

		case "shift+tab", "up":
			w.advanceFocus(-1)
			return w, nil

		case " ":
			if w.step == wizStepInner && w.step2Focus == 1 {
				w.importConfs = !w.importConfs
				return w, nil
			}
			if w.step == wizStepRouting && w.step3Focus == 4 {
				w.killSwitch = !w.killSwitch
				return w, nil
			}
			if w.step == wizStepRouting && w.step3Focus == 5 {
				w.allowLocalLAN = !w.allowLocalLAN
				return w, nil
			}

		case "enter":
			return w.handleEnter()

		case "y":
			if w.step == wizStepReview && w.nameClash {
				return w.save(true)
			}
		}
	}

	in := w.focusedInput()
	if in == nil {
		return w, nil
	}
	prev := in.Value()
	var cmd tea.Cmd
	*in, cmd = in.Update(msg)
	if in.Value() != prev {
		switch {
		case in == &w.outerPathInput:
			w.inspectOuter()
		case in == &w.innerPathInput:
			w.inspectInner()
		case w.step == wizStepRouting:
			w.refreshMTUHint()
		}
	}
	return w, cmd
}

func (w *wizardModel) advanceFocus(delta int) {
	switch w.step {
	case wizStepOuter:
		w.step1Focus = (w.step1Focus + delta + 2) % 2
	case wizStepInner:
		w.step2Focus = (w.step2Focus + delta + 2) % 2
	case wizStepRouting:
		w.step3Focus = (w.step3Focus + delta + 6) % 6
	}
	w.focusStepInputs()
}

func (w wizardModel) handleEnter() (wizardModel, tea.Cmd) {
	switch w.step {
	case wizStepOuter:
		w.inspectOuter()
		if err := config.ValidateStackName(strings.TrimSpace(w.nameInput.Value())); err != nil {
			w.outerParseErr = err.Error()
			return w, nil
		}
		if w.outerParsed == nil {
			if w.outerParseErr == "" {
				w.outerParseErr = "select or enter a valid outer WireGuard .conf file"
			}
			return w, nil
		}
		w.step = wizStepInner
		w.step2Focus = 0
		w.focusStepInputs()
		return w, nil

	case wizStepInner:
		w.inspectInner()
		if w.innerParsed == nil {
			if w.innerParseErr == "" {
				w.innerParseErr = "select or enter a valid inner WireGuard .conf file"
			}
			return w, nil
		}
		w.step = wizStepRouting
		w.step3Focus = 0
		w.focusStepInputs()
		w.refreshMTUHint()
		return w, nil

	case wizStepRouting:
		w.step = wizStepReview
		w.focusStepInputs()
		w.refreshReviewPlan()
		return w, nil

	case wizStepReview:
		return w.save(false)
	}
	return w, nil
}

// save validates and writes the profile. Overwriting a different existing
// profile requires confirmOverwrite (the "y" key on the review step).
func (w wizardModel) save(confirmOverwrite bool) (wizardModel, tea.Cmd) {
	w.refreshReviewPlan()
	if w.previewErr != "" || w.previewPlan == nil {
		return w, nil
	}
	if w.nameClash && !confirmOverwrite {
		return w, nil
	}
	p, err := w.buildCandidateProfile()
	if err != nil {
		w.saveErr = err.Error()
		return w, nil
	}
	rename := w.isRename(p.Stack.Name)
	oldName := w.originalName()

	// Deleting the old profile on rename also deletes its imported copies
	// (<confs>/<old>-outer.conf, <old>-inner.conf). If the profile still points
	// at those copies, re-import them under the new name so the renamed
	// profile never references files the rename removes.
	isOldCopy := func(path string) bool {
		if !rename {
			return false
		}
		path = filepath.Clean(path)
		return path == filepath.Join(w.store.ConfsDir(), oldName+"-outer.conf") ||
			path == filepath.Join(w.store.ConfsDir(), oldName+"-inner.conf")
	}
	if w.importConfs || isOldCopy(p.Outer.Config) {
		dest, err := w.store.ImportConf(p.Outer.Config, p.Stack.Name+"-outer")
		if err != nil {
			w.saveErr = fmt.Sprintf("import outer .conf: %v", err)
			return w, nil
		}
		p.Outer.Config = dest
	}
	if w.importConfs || isOldCopy(p.Inner.Config) {
		dest, err := w.store.ImportConf(p.Inner.Config, p.Stack.Name+"-inner")
		if err != nil {
			w.saveErr = fmt.Sprintf("import inner .conf: %v", err)
			return w, nil
		}
		p.Inner.Config = dest
	}
	if _, err := w.store.Save(p); err != nil {
		w.saveErr = err.Error()
		return w, nil
	}
	msg := wizardSavedMsg{profile: p}
	if rename {
		msg.renamedFrom = oldName
		if w.store.Exists(oldName) {
			msg.renameErr = w.store.Delete(oldName)
		}
	}
	return w, func() tea.Msg { return msg }
}

func splitNonEmptyCSV(raw string) []string {
	var out []string
	for _, tok := range strings.Split(raw, ",") {
		t := strings.TrimSpace(tok)
		if t != "" {
			out = append(out, t)
		}
	}
	return out
}

func formatAddrs[T fmt.Stringer](items []T) string {
	if len(items) == 0 {
		return "(none)"
	}
	out := make([]string, len(items))
	for i, it := range items {
		out[i] = it.String()
	}
	return strings.Join(out, ", ")
}
