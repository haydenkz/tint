package tui

import (
	"strings"

	"github.com/charmbracelet/lipgloss"
)

const (
	sidebarMin    = 24 // stack sidebar columns; it grows with the terminal up to sidebarMax
	sidebarMax    = 34
	wideLayoutMin = 100 // content columns needed before the stack sidebar appears
	chromeRows    = 5   // top margin, header, rule, rule, footer
	compactRows   = 2   // header and footer, all a very short terminal gets
	compactBelow  = 8   // terminal rows under which the chrome is compacted
)

// layout is the geometry of one frame: a fixed header and footer with a body
// of bodyH rows between them. It always spans the whole terminal, less a small
// margin on each side.
type layout struct {
	screenW, screenH int
	margin           int  // blank columns left of the content
	width            int  // content columns
	bodyH            int  // rows between the header and the footer
	compact          bool // too short for the margin and rules
}

func newLayout(screenW, screenH int) layout {
	if screenW <= 0 {
		screenW = 80
	}
	if screenH <= 0 {
		screenH = 24
	}
	pad := 2
	switch {
	case screenW < 24:
		pad = 0
	case screenW < 64:
		pad = 1
	}
	width := max(1, screenW-2*pad)
	l := layout{
		screenW: screenW,
		screenH: screenH,
		margin:  pad,
		width:   width,
		bodyH:   max(1, screenH-chromeRows),
		compact: screenH < compactBelow,
	}
	if l.compact {
		l.bodyH = max(1, screenH-compactRows)
	}
	return l
}

// frame assembles a full screen. Every line is clipped to the terminal width
// and the whole frame to its height, so no view can overflow the terminal.
func (l layout) frame(header string, body []string, footer string) string {
	lines := make([]string, 0, l.bodyH+chromeRows)
	if l.compact {
		lines = append(lines, header)
		lines = append(lines, fitHeight(body, l.bodyH)...)
		lines = append(lines, footer)
	} else {
		lines = append(lines, "", header, hrule(l.width))
		lines = append(lines, fitHeight(body, l.bodyH)...)
		lines = append(lines, hrule(l.width), footer)
	}
	if len(lines) > l.screenH {
		// Shorter than even the compact chrome: the header comes first.
		lines = lines[:l.screenH]
	}
	indent := strings.Repeat(" ", l.margin)
	for i, line := range lines {
		if line != "" {
			lines[i] = indent + clipWidth(line, l.width)
		}
	}
	return strings.Join(lines, "\n")
}

// sidebarWidthFor is the stack sidebar's width for a content width.
func sidebarWidthFor(width int) int {
	return min(max(sidebarMin, width/6), sidebarMax)
}

func clipWidth(s string, width int) string {
	if width <= 0 {
		return ""
	}
	if lipgloss.Width(s) <= width {
		return s
	}
	return lipgloss.NewStyle().MaxWidth(width).Render(s)
}

func padRight(s string, width int) string {
	if d := width - lipgloss.Width(s); d > 0 {
		return s + strings.Repeat(" ", d)
	}
	return s
}

// fitLine returns s at exactly width columns, clipped or padded.
func fitLine(s string, width int) string {
	return padRight(clipWidth(s, width), width)
}

// spread puts left and right at opposite ends of a line. When both cannot fit,
// left is clipped; right is dropped only if it alone is wider than the line.
func spread(left, right string, width int) string {
	rw := lipgloss.Width(right)
	if rw == 0 || rw >= width {
		return clipWidth(left, width)
	}
	left = clipWidth(left, width-rw-1)
	return left + strings.Repeat(" ", width-rw-lipgloss.Width(left)) + right
}

func hrule(width int) string {
	return styleRule.Render(strings.Repeat("─", max(0, width)))
}

// section is the heading every block of the dashboard shares: the (already
// styled) title, a hairline, and an optional note at the right edge. When the
// two cannot both fit, the title is clipped; the note is dropped only if it
// alone is as wide as the line.
func section(title, note string, width int) string {
	nw := lipgloss.Width(note)
	if nw == 0 || nw+2 >= width {
		title = clipWidth(title, width)
		if fill := width - lipgloss.Width(title) - 1; fill >= 2 {
			return title + " " + hrule(fill)
		}
		return title
	}
	title = clipWidth(title, width-nw-2)
	fill := width - lipgloss.Width(title) - nw - 2
	if fill < 1 {
		return spread(title, note, width)
	}
	return title + " " + hrule(fill) + " " + note
}

// fitHeight pads lines with blanks, or cuts them, to exactly h rows.
func fitHeight(lines []string, h int) []string {
	if len(lines) >= h {
		return lines[:max(0, h)]
	}
	out := make([]string, h)
	copy(out, lines)
	return out
}

// joinColumns sets right beside left with sep between them. left is padded to
// leftW; the result has as many rows as the taller column.
func joinColumns(left []string, leftW int, sep string, right []string) []string {
	n := max(len(left), len(right))
	out := make([]string, n)
	for i := range out {
		var l, r string
		if i < len(left) {
			l = left[i]
		}
		if i < len(right) {
			r = right[i]
		}
		out[i] = fitLine(l, leftW) + sep + r
	}
	return out
}

func indentLines(lines []string, n int) []string {
	pad := strings.Repeat(" ", n)
	out := make([]string, len(lines))
	for i, l := range lines {
		if l != "" {
			out[i] = pad + l
		}
	}
	return out
}

// wrapPlain word-wraps unstyled text to width columns, splitting only words
// that are themselves wider than a line.
func wrapPlain(s string, width int) []string {
	if width <= 0 {
		return nil
	}
	var lines []string
	for _, para := range strings.Split(s, "\n") {
		line := ""
		for _, word := range strings.Fields(para) {
			for lipgloss.Width(word) > width {
				if line != "" {
					lines = append(lines, line)
					line = ""
				}
				head := cutRunes(word, width)
				lines = append(lines, head)
				word = word[len(head):]
			}
			switch {
			case line == "":
				line = word
			case lipgloss.Width(line)+1+lipgloss.Width(word) <= width:
				line += " " + word
			default:
				lines = append(lines, line)
				line = word
			}
		}
		lines = append(lines, line)
	}
	return lines
}

// wrapStyled word-wraps text to width and applies style to each line, with the
// first line prefixed by lead and later lines indented to match it.
func wrapStyled(lead string, text string, width int, style lipgloss.Style) []string {
	leadW := lipgloss.Width(lead)
	wrapped := wrapPlain(text, max(1, width-leadW))
	out := make([]string, len(wrapped))
	for i, l := range wrapped {
		if i == 0 {
			out[i] = lead + style.Render(l)
		} else {
			out[i] = strings.Repeat(" ", leadW) + style.Render(l)
		}
	}
	return out
}

// cutRunes returns the longest prefix of s that is at most width columns wide.
func cutRunes(s string, width int) string {
	w := 0
	for i, r := range s {
		rw := lipgloss.Width(string(r))
		if w+rw > width {
			return s[:i]
		}
		w += rw
	}
	return s
}

// ellipsize shortens unstyled text to width columns, keeping its start.
func ellipsize(s string, width int) string {
	if lipgloss.Width(s) <= width {
		return s
	}
	if width <= 1 {
		return cutRunes(s, width)
	}
	return cutRunes(s, width-1) + "…"
}

// truncate keeps the tail of s (the interesting end of a path), cutting on rune
// boundaries so multi-byte characters are never split.
func truncate(s string, maxLen int) string {
	r := []rune(s)
	if len(r) <= maxLen || maxLen < 4 {
		return s
	}
	return "…" + string(r[len(r)-(maxLen-1):])
}

// keyHint is one keycap and its action in the footer.
type keyHint struct{ key, desc string }

func (h keyHint) render() string {
	return styleKey.Render(h.key) + " " + styleMuted.Render(h.desc)
}

// renderHints lays out the footer: as many hints as fit on the left, most
// important first, and the pinned hints (help, quit) at the right edge.
func renderHints(hints, pinned []keyHint, width int) string {
	const gap = "  "
	right := ""
	for i, h := range pinned {
		if i > 0 {
			right += gap
		}
		right += h.render()
	}
	if lipgloss.Width(right) > width {
		right = ""
	}
	avail := width - lipgloss.Width(right)
	if right != "" {
		avail -= len(gap)
	}
	left := ""
	for _, h := range hints {
		next := h.render()
		if left != "" {
			next = gap + next
		}
		if lipgloss.Width(left)+lipgloss.Width(next) > avail {
			break
		}
		left += next
	}
	return spread(left, right, width)
}

// modalPad is the horizontal padding inside a dialog frame.
func modalPad(width int) int {
	if width < 50 {
		return 1
	}
	return 2
}

// modalInner is the text width available inside a dialog of the given width.
func modalInner(width int) int {
	return max(1, width-2-2*modalPad(width))
}

// modalFrame draws the one frame every dialog shares: a rounded border in the
// accent colour with the title set into its top edge and an optional note at
// the right of that edge.
func modalFrame(title, note string, body []string, width int, accent lipgloss.TerminalColor) []string {
	if width < 8 {
		return body
	}
	edge := fg(accent)
	pad := strings.Repeat(" ", modalPad(width))
	inner := modalInner(width)

	room := width - 4 // corners plus one dash either side
	if note != "" && lipgloss.Width(note)+3 > room/2 {
		note = ""
	}
	if note != "" {
		room -= lipgloss.Width(note) + 3
	}
	title = ellipsize(title, max(0, room-2))
	top := edge.Render("╭─") + " " + styleTitle.Render(title) + " "
	fill := width - 2 - lipgloss.Width(title) - 3
	if note != "" {
		fill -= lipgloss.Width(note) + 3
		top += edge.Render(strings.Repeat("─", max(0, fill))) + " " + styleMuted.Render(note) + " " + edge.Render("─╮")
	} else {
		top += edge.Render(strings.Repeat("─", max(0, fill)) + "╮")
	}

	out := make([]string, 0, len(body)+2)
	out = append(out, top)
	side := edge.Render("│")
	for _, line := range body {
		out = append(out, side+pad+fitLine(line, inner)+pad+side)
	}
	return append(out, edge.Render("╰"+strings.Repeat("─", width-2)+"╯"))
}

// modalRows is the tallest a dialog may be: the body less one row of air
// under the header.
func (l layout) modalRows() int {
	return max(3, l.bodyH-1)
}

// placeModal centres a dialog in the body area, slightly above the middle,
// keeping a row of air under the header whenever there is one to spare.
func placeModal(modal []string, l layout) []string {
	if len(modal) == 0 {
		return nil
	}
	left := max(0, (l.width-lipgloss.Width(modal[0]))/2)
	top := max(0, (l.bodyH-len(modal))/3)
	if top == 0 && len(modal) < l.bodyH {
		top = 1
	}
	out := make([]string, 0, top+len(modal))
	for i := 0; i < top; i++ {
		out = append(out, "")
	}
	return append(out, indentLines(modal, left)...)
}
