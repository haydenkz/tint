package tui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/lipgloss"
)

// capBody limits a dialog body to rows lines, marking the cut.
func capBody(body []string, rows int) []string {
	if len(body) <= rows || rows < 1 {
		return body
	}
	body = body[:rows]
	body[rows-1] = styleFaint.Render("…")
	return body
}

// renderScroller frames the shared viewport as a full-height dialog.
func (m AppModel) renderScroller(l layout, title string) []string {
	note := fmt.Sprintf("%d lines", m.viewport.TotalLineCount())
	if m.viewport.TotalLineCount() > m.viewport.Height {
		note = fmt.Sprintf("%d%% of %d lines", int(m.viewport.ScrollPercent()*100), m.viewport.TotalLineCount())
	}
	return modalFrame(title, note, strings.Split(m.viewport.View(), "\n"), l.width, colorBrand)
}

func (m AppModel) renderPlanModal(l layout) []string {
	return m.renderScroller(l, "Routing Plan & nftables")
}

func (m AppModel) renderLogModal(l layout) []string {
	return m.renderScroller(l, "Activity Log")
}

// refreshLog rebuilds the log view's content; stick keeps it scrolled to the
// newest entry.
func (m *AppModel) refreshLog(stick bool) {
	width := m.viewport.Width
	var lines []string
	for _, e := range m.logs {
		style := styleMuted
		switch e.Level {
		case "ok":
			style = styleText
		case "warn":
			style = styleWarn
		case "err":
			style = styleErr
		}
		lead := styleFaint.Render(e.at.Format("15:04:05")) + "  " + levelGlyph(e.Level) + "  "
		lines = append(lines, wrapStyled(lead, e.Message, width, style)...)
	}
	if len(lines) == 0 {
		lines = []string{styleMuted.Render("Nothing has happened yet.")}
	}
	m.viewport.SetContent(strings.Join(lines, "\n"))
	if stick {
		m.viewport.GotoBottom()
	}
}

// stylePlanText colours the plain-text plan summary and nftables script, and
// wraps over-long lines so every line of it can be scrolled to. A line that
// ends in a "# comment" keeps the comment beside it when both fit and gets it
// on a row of its own when they do not, so a rule is never broken mid-phrase.
func stylePlanText(text string, width int) string {
	var out []string
	for _, line := range strings.Split(strings.TrimRight(text, "\n"), "\n") {
		line = strings.ReplaceAll(line, "\t", "    ")
		style := planLineStyle(line)
		code, comment, commented := strings.Cut(line, " # ")
		if !commented || strings.TrimSpace(code) == "" {
			for _, part := range wrapPre(line, width) {
				out = append(out, style.Render(part))
			}
			continue
		}
		comment = "# " + strings.ReplaceAll(comment, "->", "→")
		if lipgloss.Width(code)+1+lipgloss.Width(comment) <= width {
			out = append(out, style.Render(code)+" "+styleFaint.Render(comment))
			continue
		}
		for _, part := range wrapPre(strings.TrimRight(code, " "), width) {
			out = append(out, style.Render(part))
		}
		indent := code[:len(code)-len(strings.TrimLeft(code, " "))] + "    "
		for _, part := range wrapPre(indent+comment, width) {
			out = append(out, styleFaint.Render(part))
		}
	}
	return strings.Join(out, "\n")
}

func planLineStyle(line string) lipgloss.Style {
	trimmed := strings.TrimSpace(line)
	// Section headings start, unindented, with a word in capitals.
	first, _, _ := strings.Cut(line, " ")
	heading := len(first) >= 4 && first == strings.ToUpper(first) && strings.Trim(first, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") == ""
	switch {
	case strings.HasPrefix(line, "OUTER TUNNEL"):
		return styleOuterBold
	case strings.HasPrefix(line, "INNER TUNNEL"):
		return styleInnerBold
	case strings.HasPrefix(line, "WARNINGS"), strings.HasPrefix(trimmed, "! "), strings.HasPrefix(line, "NOTE:"):
		return styleWarn
	case heading:
		return styleBrand.Bold(true)
	case strings.HasPrefix(trimmed, "#"):
		return styleFaint
	case strings.HasPrefix(trimmed, "table "), strings.HasPrefix(trimmed, "chain "):
		return styleTitle
	case strings.HasSuffix(trimmed, " drop"):
		return styleErr
	default:
		return styleText
	}
}

// wrapPre wraps one line of preformatted text, keeping its indentation and
// indenting continuation lines a little further.
func wrapPre(line string, width int) []string {
	if width <= 0 || lipgloss.Width(line) <= width {
		return []string{line}
	}
	indent := line[:len(line)-len(strings.TrimLeft(line, " "))]
	cont := indent + "    "
	if len(cont) > width/2 {
		indent, cont = "", ""
	}
	var out []string
	rest := strings.TrimLeft(line, " ")
	prefix := indent
	for {
		avail := max(1, width-len(prefix))
		if lipgloss.Width(rest) <= avail {
			return append(out, prefix+rest)
		}
		head := cutRunes(rest, avail)
		if i := strings.LastIndex(head, " "); i > avail/3 {
			head = head[:i]
		}
		out = append(out, prefix+head)
		rest = strings.TrimLeft(rest[len(head):], " ")
		prefix = cont
	}
}

func (m AppModel) renderCheckModal(l layout) []string {
	width := min(l.width, 96)
	inner := modalInner(width)

	nameW := 0
	counts := map[string]int{}
	for _, it := range m.checkItems {
		nameW = max(nameW, lipgloss.Width(it.Name))
		counts[it.Status]++
	}
	nameW = min(nameW, 18)

	body := []string{""}
	if m.checking {
		body = append(body, styleBrand.Render(spinner(m.frame))+" "+styleMuted.Render("Running checks…"))
	}
	for _, it := range m.checkItems {
		var badge string
		detail := styleMuted
		switch it.Status {
		case "ok":
			badge = styleOKBold.Render(glyphOK)
		case "warn":
			badge, detail = styleWarn.Render(glyphWarn), styleText
		default:
			badge, detail = styleErr.Render(glyphFail), styleErr
		}
		lead := badge + "  " + styleTitle.Render(fitLine(ellipsize(it.Name, nameW), nameW)) + "  "
		body = append(body, wrapStyled(lead, it.Details, inner, detail)...)
	}
	if !m.checking && len(m.checkItems) == 0 {
		body = append(body, styleMuted.Render("No results: the engine is not available."))
	}
	body = append(body, "")

	// The frame takes the colour of the worst result.
	note, accent := "", lipgloss.TerminalColor(colorBrand)
	if len(m.checkItems) > 0 {
		failed := len(m.checkItems) - counts["ok"] - counts["warn"]
		note = fmt.Sprintf("%d ok · %d warn · %d fail", counts["ok"], counts["warn"], failed)
		switch {
		case failed > 0:
			accent = colorErr
		case counts["warn"] > 0:
			accent = colorWarn
		default:
			accent = colorInner
		}
	}
	return modalFrame("Host Check", note, capBody(body, l.modalRows()-2), width, accent)
}

func (m AppModel) renderConfirmDelete(l layout) []string {
	name := ""
	if p := m.selectedProfile(); p != nil {
		name = p.Stack.Name
	}
	width := min(l.width, 70)
	inner := modalInner(width)
	body := []string{
		"",
		styleText.Render("Removes the saved profile from"),
		"  " + styleMuted.Render(truncate(m.store.StacksDir(), inner-2)),
		styleText.Render("and its imported .conf copies in"),
		"  " + styleMuted.Render(truncate(m.store.ConfsDir(), inner-2)),
		"",
	}
	body = append(body, wrapStyled("", "Original WireGuard .conf files elsewhere will not be deleted.", inner, styleMuted)...)
	body = append(body, "")
	return modalFrame("Delete stack "+name+"?", "", capBody(body, l.modalRows()-2), width, colorErr)
}

func (m AppModel) renderConfirmDisconnect(l layout) []string {
	name := "active stack"
	outIf, inIf := "tint-out", "tint-in"
	killSwitch := false
	if m.status != nil && m.status.Active {
		name = m.status.StackName
		outIf = m.status.Outer.State.Interface
		inIf = m.status.Inner.State.Interface
		killSwitch = m.status.KillSwitch
	}
	width := min(l.width, 70)
	inner := modalInner(width)
	body := []string{""}
	body = append(body, wrapStyled("", fmt.Sprintf("Tears down %s and %s and restores normal routing.", inIf, outIf), inner, styleText)...)
	if killSwitch {
		body = append(body, wrapStyled("", "The nftables kill-switch will also be removed.", inner, styleMuted)...)
	}
	body = append(body, "")
	return modalFrame("Disconnect "+name+"?", "", capBody(body, l.modalRows()-2), width, colorWarn)
}

func (m AppModel) renderHelpModal(l layout) []string {
	width := min(l.width, 84)
	row := func(keys, what string) string {
		return "  " + styleText.Bold(true).Render(fitLine(keys, 12)) + " " + styleMuted.Render(what)
	}
	body := []string{
		"",
		styleTitle.Render("Stacks"),
		row("↑ ↓  k j", "select a stack"),
		row("enter  c", "connect it, or disconnect the active stack"),
		row("n", "new stack"),
		row("e", "edit the selected stack"),
		row("d", "delete the selected stack"),
		"",
		styleTitle.Render("Inspect"),
		row("p", "routing plan and the generated nftables rules"),
		row("x", "check this host's prerequisites"),
		row("l", "activity log"),
		row("q", "quit (esc cancels a connect)"),
		"",
	}
	return modalFrame("Help", "", capBody(body, l.modalRows()-2), width, colorBrand)
}
