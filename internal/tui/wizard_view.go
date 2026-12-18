package tui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/haydenkz/tint/internal/config"
)

var wizardStepNames = []string{"Outer", "Inner", "Routing", "Review"}

// render draws the wizard as a dialog that fits the rows it was given.
func (w wizardModel) render() []string {
	width := w.dialogWidth()
	inner := modalInner(width)
	rows := max(1, w.height-2) // w.height is the tallest the dialog may be

	if w.browsing {
		target := "outer"
		if w.browseForInner {
			target = "inner"
		}
		body := []string{"", styleMuted.Render(truncate(w.picker.CurrentDirectory, inner)), ""}
		body = append(body, strings.Split(w.picker.View(), "\n")...)
		return modalFrame("Choose the "+target+" WireGuard .conf", "", capBody(body, rows), width, colorBrand)
	}

	title := "New Stack"
	if w.editing {
		title = "Edit Stack"
	}
	head := []string{"", w.rail(inner), ""}
	blocks := w.stepBlocks(inner, rows-len(head))

	// Blank rows between blocks when there is room for them, none otherwise.
	body := append([]string{}, head...)
	need := len(head)
	for _, b := range blocks {
		need += len(b)
	}
	spaced := need+len(blocks) <= rows
	for _, b := range blocks {
		body = append(body, b...)
		if spaced {
			body = append(body, "")
		}
	}
	note := fmt.Sprintf("step %d of %d", w.step+1, len(wizardStepNames))
	return modalFrame(title, note, capBody(body, rows), width, colorBrand)
}

// rail is the step indicator: finished steps ticked, the current one
// highlighted, the rest still to come.
func (w wizardModel) rail(width int) string {
	build := func(link string) string {
		parts := make([]string, len(wizardStepNames))
		for i, name := range wizardStepNames {
			switch {
			case i < w.step:
				parts[i] = styleOK.Render(glyphOK + " " + name)
			case i == w.step:
				parts[i] = chipStyle(colorBrand, colorInk).Bold(true).Render(fmt.Sprint(i+1)) + " " + styleTitle.Render(name)
			default:
				parts[i] = styleFaint.Render(fmt.Sprintf("%d %s", i+1, name))
			}
		}
		return strings.Join(parts, link)
	}
	if rail := build(styleRule.Render("  ───  ")); lipgloss.Width(rail) <= width {
		return rail
	}
	return build("  ")
}

// stepBlocks returns the current step as blocks of rows; the caller decides
// how much air to put between them. rows is the space available for them.
func (w wizardModel) stepBlocks(width, rows int) [][]string {
	switch w.step {
	case wizStepOuter:
		return [][]string{
			field("Stack name", "", w.step1Focus == 0, w.nameInput.View()),
			field("Outer WireGuard .conf", "your VPN provider · ctrl+b browses", w.step1Focus == 1, w.outerPathInput.View()),
			inspectCard(false, w.outerParsed, w.outerParseErr, width),
		}
	case wizStepInner:
		return [][]string{
			field("Inner WireGuard .conf", "your own server · ctrl+b browses", w.step2Focus == 0, w.innerPathInput.View()),
			{checkbox("Copy both .conf files into "+truncate(w.store.ConfsDir(), max(12, width-36))+" (mode 0600)", w.importConfs, w.step2Focus == 1)},
			inspectCard(true, w.innerParsed, w.innerParseErr, width),
		}
	case wizStepRouting:
		allowed := field("Inner AllowedIPs", "what the inner tunnel carries", w.step3Focus == 0, w.allowedIPsInput.View())
		if v := w.allowedIPsInput.Value(); strings.Contains(v, "0.0.0.0/0") || strings.Contains(v, "::/0") {
			allowed = append(allowed, wrapStyled("  "+styleWarn.Render(glyphWarn)+" ", "A default route sends everything through the inner tunnel (double-hop). For provider + home LAN, enter only the LAN subnet.", width, styleWarn)...)
		}
		return [][]string{
			allowed,
			field("Inner DNS servers", "optional", w.step3Focus == 1, w.innerDNSInput.View()),
			field("Split-DNS domains", "optional · names under these resolve via the inner DNS", w.step3Focus == 2, w.dnsDomainsInput.View()),
			field("Inner MTU", "blank lets tint fit it inside the outer tunnel", w.step3Focus == 3, w.innerMTUInput.View()),
			{
				checkbox("Kill-switch: block everything that is not inside a tunnel", w.killSwitch, w.step3Focus == 4),
				checkbox("Allow local LAN: keep the router and printers reachable", w.allowLocalLAN, w.step3Focus == 5),
			},
		}
	default:
		return w.reviewBlocks(width, rows)
	}
}

func (w wizardModel) reviewBlocks(width, rows int) [][]string {
	var blocks [][]string
	name := strings.TrimSpace(w.nameInput.Value())
	switch {
	case w.previewErr != "":
		blocks = append(blocks, wrapStyled(styleErr.Render(glyphFail)+" ", "Validation Error: "+w.previewErr, width, styleErr))
	case w.previewPlan != nil:
		plan := w.previewPlan
		// One block: the verdict as its heading, then the same guards, route
		// and tunnel cards the dashboard shows for a saved stack.
		review := []string{section(styleOKBold.Render(glyphOK+" Pre-flight Validation Passed"), modeTag(plan.DoubleHop), width)}
		notices := w.reviewNotices(name, width)
		// What is left for the details once the notices and a blank row after
		// each block are accounted for.
		left := rows - len(review) - len(notices) - 1
		if len(notices) > 0 {
			left--
		}
		if p, err := w.buildCandidateProfile(); err == nil {
			review = append(review, profileDetails(p, plan, width, left, "")...)
		}
		blocks = append(blocks, review)
		if len(notices) > 0 {
			blocks = append(blocks, notices)
		}
		return blocks
	}
	if notices := w.reviewNotices(name, width); len(notices) > 0 {
		blocks = append(blocks, notices)
	}
	return blocks
}

// reviewNotices are the things to know before saving: an overwrite that needs
// confirming, what a rename removes, and why the last save failed.
func (w wizardModel) reviewNotices(name string, width int) []string {
	var lines []string
	if w.previewErr == "" && w.nameClash {
		lines = append(lines, wrapStyled(styleWarn.Render(glyphWarn)+" ", fmt.Sprintf("A different stack named %q already exists.", name), width, styleWarn)...)
		lines = append(lines, wrapStyled("  ", "Press y to overwrite it, or esc to go back and choose another name.", width, styleMuted)...)
	}
	if w.previewErr == "" && w.isRename(name) {
		lines = append(lines, wrapStyled("", fmt.Sprintf("Renames %q: the old profile (and any imported .conf copies it uses) is removed after saving.", w.originalName()), width, styleMuted)...)
	}
	if w.saveErr != "" {
		lines = append(lines, wrapStyled(styleErr.Render(glyphFail)+" ", "Save failed: "+w.saveErr, width, styleErr)...)
	}
	return lines
}

func (w wizardModel) hints() []keyHint {
	back := keyHint{"esc", "back"}
	if w.browsing {
		return []keyHint{{"↑↓", "move"}, {"enter", "open / select"}, {"backspace", "parent folder"}, {"esc", "cancel"}}
	}
	switch w.step {
	case wizStepOuter:
		return []keyHint{{"enter", "continue"}, {"tab", "next field"}, {"ctrl+b", "browse"}, {"esc", "cancel"}}
	case wizStepInner:
		return []keyHint{{"enter", "continue"}, {"tab", "next field"}, {"space", "toggle"}, {"ctrl+b", "browse"}, back}
	case wizStepRouting:
		return []keyHint{{"enter", "review"}, {"tab", "next field"}, {"space", "toggle"}, back}
	default:
		if w.nameClash {
			return []keyHint{{"y", "overwrite & save"}, back}
		}
		return []keyHint{{"enter", "save stack"}, back}
	}
}

// field is a labelled text input. The focused field's label is lit and marked.
func field(label, hint string, focused bool, input string) []string {
	mark, labelStyle := "  ", styleMuted
	if focused {
		mark, labelStyle = styleBrand.Render(glyphCursor)+" ", styleTitle
	}
	head := mark + labelStyle.Render(label)
	if hint != "" {
		head += styleFaint.Render("  " + hint)
	}
	return []string{head, "  " + input}
}

func checkbox(label string, checked, focused bool) string {
	box, boxStyle := "[ ]", styleFaint
	if checked {
		box, boxStyle = "[x]", styleOK
	}
	if focused {
		return styleBrand.Render(glyphCursor) + " " + boxStyle.Render(box) + " " + styleTitle.Render(label)
	}
	return "  " + boxStyle.Render(box) + " " + styleMuted.Render(label)
}

// inspectCard shows what was read from a .conf file, as the same kind of card
// the dashboard draws for a tunnel.
func inspectCard(inner bool, cfg *config.WGConfig, errMsg string, width int) []string {
	title := cardTitle(inner)
	switch {
	case errMsg != "":
		return append([]string{section(title, styleErr.Render(glyphFail+" not usable"), width)}, wrapStyled("", errMsg, width, styleErr)...)
	case cfg == nil:
		return []string{section(title, "", width), styleFaint.Render("enter a path, or press ctrl+b to browse for the .conf file")}
	}
	prefixes := func(list []string) string {
		if len(list) == 0 {
			return "(none)"
		}
		return strings.Join(list, ", ")
	}
	addrs := make([]string, len(cfg.Interface.Addresses))
	for i, a := range cfg.Interface.Addresses {
		addrs[i] = a.String()
	}
	allowed := make([]string, 0)
	for _, a := range cfg.AllAllowedIPs() {
		allowed = append(allowed, a.String())
	}
	mtu := "not set"
	if cfg.Interface.MTU > 0 {
		mtu = fmt.Sprint(cfg.Interface.MTU)
	}
	return []string{
		section(title, styleOK.Render(glyphOK+" parsed"), width),
		kvRow("Endpoint", cfg.PrimaryEndpoint(), width),
		kvRow("Address", prefixes(addrs), width),
		kvRow("Allowed", prefixes(allowed), width),
		kvRow("DNS", formatAddrs(cfg.Interface.DNS), width),
		kvRow("MTU", mtu, width),
	}
}
