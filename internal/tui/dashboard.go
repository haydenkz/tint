package tui

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/charmbracelet/lipgloss"
	"github.com/haydenkz/tint/internal/config"
	"github.com/haydenkz/tint/internal/engine"
	"github.com/haydenkz/tint/internal/planner"
)

// renderHeader is the one-line masthead: the wordmark on the left, the state
// chip and what it refers to on the right. Less important parts are dropped
// first when the terminal is narrow.
func (m AppModel) renderHeader(width int) string {
	mark := wordmark()
	tagline := "  " + styleFaint.Render("tunnel in tunnel")
	chip, detail := m.stateChip()
	readOnly := ""
	if !m.isRoot {
		readOnly = "  " + styleWarn.Render("read-only · run with sudo")
	}
	for _, v := range [][2]string{
		{mark + tagline, chip + detail + readOnly},
		{mark, chip + detail + readOnly},
		{mark, chip + detail},
		{mark, chip},
	} {
		if lipgloss.Width(v[0])+2+lipgloss.Width(v[1]) <= width {
			return spread(v[0], v[1], width)
		}
	}
	return spread(mark, chip, width)
}

// stateChip returns the header's state chip and the detail that follows it.
// "Connected" is claimed only when both tunnels have a fresh handshake.
func (m AppModel) stateChip() (chip, detail string) {
	switch {
	case m.busy && m.op != nil && m.op.kind == opDisconnect:
		return chipWarn.Render(spinner(m.frame) + " Disconnecting…"), ""
	case m.busy:
		return chipWarn.Render(spinner(m.frame) + " Connecting…"), ""
	case m.statusErr != "":
		return chipErr.Render(glyphFail + " State error"), ""
	case m.status != nil && m.status.Active:
		now := time.Now()
		detail = "  " + styleText.Render(m.status.StackName)
		if !m.status.StartedAt.IsZero() {
			detail += styleFaint.Render(" · ") + styleMuted.Render("up "+formatSpan(now.Sub(m.status.StartedAt)))
		}
		return stackHealth(m.status, now).headerChip(), detail
	default:
		return chipIdle.Render(glyphRing + " Disconnected"), ""
	}
}

// renderDashboard fills the body: the stack list beside the main pane on wide
// terminals (a one-line stack strip above it on narrow ones).
func (m AppModel) renderDashboard(l layout) []string {
	h := l.bodyH
	topPad := 0
	if h >= 18 {
		topPad = 1
	}
	paneH := max(1, h-topPad)

	var body []string
	if l.width >= wideLayoutMin {
		side := sidebarWidthFor(l.width)
		sep := " " + styleRule.Render("│") + " "
		mainW := l.width - side - lipgloss.Width(sep)
		body = joinColumns(m.renderSidebar(side, paneH), side, sep, m.renderMainPane(mainW, paneH))
	} else {
		body = m.renderStackStrip(l.width)
		body = append(body, m.renderMainPane(l.width, paneH-len(body))...)
	}

	out := make([]string, 0, h)
	if topPad > 0 {
		out = append(out, "")
	}
	return append(out, fitHeight(body, paneH)...)
}

// renderMainPane renders the main dashboard pane and, only when a transient
// notice is present, pins it on a single quiet line at the bottom.
func (m AppModel) renderMainPane(width, height int) []string {
	if m.notice == nil || m.op != nil || height < 3 {
		return fitHeight(m.renderMain(width, height), height)
	}
	mainH := max(1, height-2)
	out := fitHeight(m.renderMain(width, mainH), mainH)
	return append(out, "", renderNotice(*m.notice, width))
}

func renderNotice(e logEntry, width int) string {
	style := styleMuted
	switch e.Level {
	case "ok":
		style = styleText
	case "warn":
		style = styleWarn
	case "err":
		style = styleErr
	}
	lead := levelGlyph(e.Level) + " "
	return clipWidth(lead+style.Render(ellipsize(e.Message, max(8, width-lipgloss.Width(lead)))), width)
}

// stackMarker is the dot before a stack's name: filled and coloured by health
// for the connected stack, an empty ring otherwise.
func (m AppModel) stackMarker(name string) (glyph string, style lipgloss.Style) {
	if m.activeStackName() != name {
		return glyphRing, styleFaint
	}
	switch stackHealth(m.status, time.Now()) {
	case healthConnected:
		return glyphDot, styleOK
	case healthLinkMissing:
		return glyphDot, styleErr
	case healthUnknown:
		return glyphDot, styleMuted
	default:
		return glyphDot, styleWarn
	}
}

// renderSidebar is the list of stacks, and nothing else: what a stack does is
// the main pane's to say.
func (m AppModel) renderSidebar(width, height int) []string {
	count := ""
	if n := len(m.profiles); n > 0 {
		count = fmt.Sprintf("%d", n)
	}
	lines := []string{section(styleTitle.Render("Stacks"), styleFaint.Render(count), width)}
	rows := max(1, height-len(lines))

	if len(m.profiles) == 0 {
		lines = append(lines, styleMuted.Render("No stacks yet."), styleMuted.Render("Press ")+styleKey.Render("n")+styleMuted.Render(" to create one."))
	}
	// Scroll the list so the selection stays in view.
	start := min(max(0, m.selected-rows/2), max(0, len(m.profiles)-rows))
	for i := start; i < len(m.profiles) && i < start+rows; i++ {
		name := m.profiles[i].Stack.Name
		glyph, markStyle := m.stackMarker(name)
		label := ellipsize(name, width-5)
		if i == m.selected {
			lines = append(lines, styleSelected.Render(" "+glyphCursor+" ")+
				markStyle.Background(colorChipBg).Render(glyph)+
				styleSelected.Render(fitLine(" "+label, width-4)))
			continue
		}
		lines = append(lines, "   "+markStyle.Render(glyph)+" "+styleText.Render(label))
	}
	return fitHeight(lines, height)
}

// renderStackStrip is the stack list on one line, for narrow terminals: the
// selected stack with as many neighbours as fit.
func (m AppModel) renderStackStrip(width int) []string {
	if len(m.profiles) == 0 {
		return nil
	}
	item := func(i int) string {
		name := m.profiles[i].Stack.Name
		glyph, markStyle := m.stackMarker(name)
		if i == m.selected {
			// The cursor glyph marks the selection where there is no colour.
			return styleSelected.Render(" "+glyphCursor+" ") + markStyle.Background(colorChipBg).Render(glyph) +
				styleSelected.Render(" "+ellipsize(name, max(4, width-14))+" ")
		}
		return " " + markStyle.Render(glyph) + " " + styleMuted.Render(name) + " "
	}
	lo, hi := m.selected, m.selected
	strip := item(m.selected)
	budget := width - 4 // room for the ‹ › overflow markers
	for grew := true; grew; {
		grew = false
		if hi+1 < len(m.profiles) {
			if next := item(hi + 1); lipgloss.Width(strip)+lipgloss.Width(next) <= budget {
				strip, hi, grew = strip+next, hi+1, true
			}
		}
		if lo > 0 {
			if prev := item(lo - 1); lipgloss.Width(strip)+lipgloss.Width(prev) <= budget {
				strip, lo, grew = prev+strip, lo-1, true
			}
		}
	}
	left, right := "  ", ""
	if lo > 0 {
		left = styleFaint.Render("‹ ")
	}
	if hi < len(m.profiles)-1 {
		right = styleFaint.Render(" ›")
	}
	return []string{left + strip + right, ""}
}

// renderMain picks the main pane. Every pane is built from the same parts: a
// section heading, rows of label and value, and a card per tunnel.
func (m AppModel) renderMain(width, height int) []string {
	switch {
	case m.op != nil:
		return m.renderOperation(width, height)
	case m.statusErr != "":
		return m.renderStateError(width)
	case m.activeStackName() != "":
		return m.renderActive(width, height)
	case m.selectedProfile() == nil:
		return m.renderWelcome(width, height)
	default:
		return m.renderProfile(width, height)
	}
}

func (m AppModel) renderStateError(width int) []string {
	lines := []string{section(styleErr.Bold(true).Render("Runtime State Unreadable"), "", width), ""}
	lines = append(lines, wrapStyled(styleErr.Render(glyphFail)+" ", m.statusErr, width, styleErr)...)
	lines = append(lines, "")
	lines = append(lines, wrapStyled("", "Tunnels or firewall rules may still be present on this host. Clean up with:", width, styleMuted)...)
	lines = append(lines, "  "+styleText.Render("sudo tint down --force"))
	return lines
}

func modeTag(doubleHop bool) string {
	if doubleHop {
		return styleMuted.Render("Double-Hop")
	}
	return styleMuted.Render("Split-Tunnel")
}

// stack puts blocks under one another with a blank row between them, leaving
// out the empty ones.
func stack(blocks ...[]string) []string {
	var out []string
	for _, b := range blocks {
		if len(b) == 0 {
			continue
		}
		if len(out) > 0 {
			out = append(out, "")
		}
		out = append(out, b...)
	}
	return out
}

// labelWidth is the label column of every row of label and value.
const labelWidth = 9

func kvRow(key, val string, width int) string {
	return styleMuted.Render(fitLine(key, labelWidth)) + " " + styleText.Render(ellipsize(val, max(4, width-labelWidth-1)))
}

// tunnelFacts is what a tunnel card says about one tunnel. A planned tunnel
// and a running one are described by the same rows, so a stack looks the same
// before and after it connects.
type tunnelFacts struct {
	inner      bool
	iface      string
	endpoint   string
	addresses  []string
	routes     []string
	dns        []string
	domains    []string
	defaultDNS bool
	mtu        int
	config     string // the profile's .conf file; only a planned tunnel names it
}

func factsOfState(inner bool, s engine.TunnelState) tunnelFacts {
	return tunnelFacts{
		inner: inner, iface: s.Interface, endpoint: s.Endpoint, addresses: s.Addresses, routes: s.Routes,
		dns: s.DNS, domains: s.DNSDomains, defaultDNS: s.DefaultDNSRoute, mtu: s.MTU,
	}
}

func factsOfPlan(inner bool, t planner.TunnelPlan, conf string) tunnelFacts {
	f := tunnelFacts{inner: inner, iface: t.Interface, domains: t.DNSDomains, defaultDNS: t.DefaultDNSRoute, mtu: t.MTU, config: conf}
	if t.WG != nil {
		f.endpoint = t.WG.PrimaryEndpoint()
		for _, a := range t.WG.Interface.Addresses {
			f.addresses = append(f.addresses, a.String())
		}
	}
	for _, r := range t.Routes {
		f.routes = append(f.routes, r.String())
	}
	for _, d := range t.DNS {
		f.dns = append(f.dns, d.String())
	}
	return f
}

// splitDNS reports whether the tunnel's DNS servers answer only for its own
// domains.
func (f tunnelFacts) splitDNS() bool {
	return len(f.dns) > 0 && len(f.domains) > 0 && !f.defaultDNS
}

func (f tunnelFacts) dnsText() string {
	servers := strings.Join(f.dns, ", ")
	switch {
	case len(f.dns) == 0:
		return "none"
	case f.defaultDNS:
		return servers + " (default)"
	case len(f.domains) > 0:
		return servers + " (" + formatFriendlyDomains(f.domains) + ")"
	default:
		return servers
	}
}

func cardTitle(inner bool) string {
	if inner {
		return styleInnerBold.Render("Inner Tunnel")
	}
	return styleOuterBold.Render("Outer Tunnel")
}

// heading is a card's section line: the tunnel, its interface when there is
// room for it, and note (a handshake badge, say) at the right edge.
func (f tunnelFacts) heading(note string, width int) string {
	title := cardTitle(f.inner)
	if named := title + "  " + styleMuted.Render(f.iface); lipgloss.Width(named)+lipgloss.Width(note)+4 <= width {
		title = named
	}
	return section(title, note, width)
}

// rows are the card's facts, one to a row. Both tunnels always get the same
// rows, so two cards side by side line up.
func (f tunnelFacts) rows(width int) []string {
	list := func(items []string) string {
		if len(items) == 0 {
			return "none"
		}
		return strings.Join(items, ", ")
	}
	endpoint, mtu := "none", "automatic"
	if f.endpoint != "" {
		endpoint = f.endpoint
	}
	if f.mtu > 0 {
		mtu = strconv.Itoa(f.mtu)
	}
	rows := []string{
		kvRow("Endpoint", endpoint, width),
		kvRow("Address", list(f.addresses), width),
		kvRow("Routes", list(f.routes), width),
		kvRow("DNS", f.dnsText(), width),
		kvRow("MTU", mtu, width),
	}
	if f.config != "" {
		rows = append(rows, styleMuted.Render(fitLine("Config", labelWidth))+" "+styleMuted.Render(truncate(f.config, max(8, width-labelWidth-1))))
	}
	return rows
}

// tunnelCard is a tunnel's heading and facts, with extra (its throughput)
// under them.
func tunnelCard(f tunnelFacts, note string, width int, extra []string) []string {
	lines := append([]string{f.heading(note, width)}, f.rows(width)...)
	if len(extra) > 1 {
		lines = append(lines, "") // charts get air; a one-line note does not need it
	}
	return append(lines, extra...)
}

// tunnelCardCompact is a card in two rows: the heading, which also carries
// the endpoint, and detail.
func tunnelCardCompact(f tunnelFacts, note, detail string, width int) []string {
	title := cardTitle(f.inner) + "  " + styleMuted.Render(f.iface+" · "+f.endpoint)
	return []string{section(title, note, width), clipWidth(detail, width)}
}

// twoColumnMin is the pane width from which the two cards sit side by side.
const twoColumnMin = 84

// pairCards sets the outer and inner cards side by side when there is room
// for two columns, and one above the other otherwise.
func pairCards(width int, card func(inner bool, width int) []string) []string {
	if width >= twoColumnMin {
		const gap = 4
		colW := (width - gap) / 2
		return joinColumns(card(false, colW), colW, strings.Repeat(" ", gap), card(true, width-gap-colW))
	}
	return stack(card(false, width), card(true, width))
}

// summaryRows are the rows under a stack's title: its guards and traffic flow,
// plus split DNS when the compact tunnel cards below omit their own DNS row.
func summaryRows(killSwitch, localLAN bool, outer, inner tunnelFacts, doubleHop, compact bool, width int) []string {
	label := func(s string) string { return styleMuted.Render(fitLine(s, labelWidth)) + " " }
	sep := styleFaint.Render(" · ")
	arrow := styleFaint.Render(" → ")
	ksText := styleWarn.Render("kill-switch off")
	if killSwitch {
		ksText = styleOK.Render("kill-switch on")
	}
	lanText := styleMuted.Render("local LAN blocked")
	if localLAN {
		lanText = styleText.Render("local LAN allowed")
	}
	rows := []string{label("Guards") + ksText + sep + lanText}

	nested := styleInner.Render(inner.iface) + styleFaint.Render(" (inside ") + styleOuter.Render(outer.iface) + styleFaint.Render(")")
	if doubleHop {
		rows = append(rows, label("Traffic")+styleText.Render("all traffic")+arrow+nested)
	} else {
		dest := summarizeRoutes(inner.routes)
		colW := min(max(len("internet"), lipgloss.Width(dest)), max(8, width/3))
		rows = append(rows,
			label("Traffic")+styleText.Render(fitLine("internet", colW))+arrow+styleOuter.Render(outer.iface),
			label("")+styleText.Render(fitLine(ellipsize(dest, colW), colW))+arrow+nested)
	}
	if compact && inner.splitDNS() {
		rows = append(rows, label("Split DNS")+styleText.Render(formatFriendlyDomains(inner.domains))+arrow+
			styleText.Render(strings.Join(inner.dns, ", "))+styleFaint.Render(" via ")+styleInner.Render(inner.iface))
	}
	for i, r := range rows {
		rows[i] = clipWidth(r, width)
	}
	return rows
}

// maxChartRows is how tall each throughput chart may grow on a tall terminal.
const maxChartRows = 6

// renderActive is the connected view: the stack's guards, a card per tunnel
// with its live throughput, and the planner's notes. It degrades in steps when
// the terminal is short: shorter charts first, then the compact cards, then
// one-line notes.
func (m AppModel) renderActive(width, height int) []string {
	now := time.Now()
	st := m.status
	outer, inner := factsOfState(false, st.Outer.State), factsOfState(true, st.Inner.State)
	notes := m.activeWarnings()

	title := section(styleTitle.Render(st.StackName), modeTag(st.DoubleHop), width)
	summary := func(compact bool) []string {
		rows := summaryRows(st.KillSwitch, st.AllowLocalLAN, outer, inner, st.DoubleHop, compact, width)
		lines := rows[:1:1]
		// What the header chip cannot say: what happens to traffic meanwhile.
		// It continues the guards row, in the value column.
		indent := strings.Repeat(" ", labelWidth+1)
		switch text, caution := statusNote(st, now); {
		case text == "":
		case caution:
			lines = append(lines, wrapStyled(indent+styleWarn.Render(glyphWarn)+" ", text, width, styleWarn)...)
		default:
			lines = append(lines, wrapStyled(indent, text, width, styleMuted)...)
		}
		return append(lines, rows[1:]...)
	}
	cards := func(chartRows int) []string {
		return pairCards(width, func(in bool, w int) []string {
			t, rate, f := st.Outer, m.outerRate, outer
			if in {
				t, rate, f = st.Inner, m.innerRate, inner
			}
			return tunnelCard(f, tunnelHealthOf(t, now).badge(t, now), w, transferRows(in, t, rate, w, chartRows))
		})
	}

	head := append([]string{title}, summary(false)...)
	for rows := maxChartRows; rows >= 0; rows-- {
		if c := stack(head, cards(rows), notesBlock(notes, width, allWarnings, "p")); len(c) <= height {
			return c
		}
	}
	slim := append(
		tunnelCardCompact(outer, tunnelHealthOf(st.Outer, now).badge(st.Outer, now), transferLine(false, st.Outer, m.outerRate, width), width),
		tunnelCardCompact(inner, tunnelHealthOf(st.Inner, now).badge(st.Inner, now), transferLine(true, st.Inner, m.innerRate, width), width)...)
	head = append([]string{title}, summary(true)...)
	// Too short even for that: the first note stays, on one line straight
	// under the title, and the summary rows give way before the cards do.
	pinned := append([]string{title}, pinnedWarnings(notes, width, 1, "p")...)
	pinned = pinned[:len(pinned):len(pinned)]
	guardsOnly := summary(false)[:1]
	return firstFit(height,
		stack(head, slim, notesBlock(notes, width, allWarnings, "p")),
		stack(head, slim, notesBlock(notes, width, 2, "p")),
		stack(append(pinned, summary(true)...), slim),
		stack(append(pinned, guardsOnly...), slim),
		append(pinned, slim...))
}

// firstFit returns the first candidate of at most rows rows, or the last one
// (the smallest) when none fits.
func firstFit(rows int, candidates ...[]string) []string {
	for _, c := range candidates {
		if len(c) <= rows {
			return c
		}
	}
	return candidates[len(candidates)-1]
}

// allWarnings asks notesBlock for every warning, wrapped, instead of a fixed
// number of one-line rows.
const allWarnings = 0

// notesBlock is the planner's warnings under their own heading: every one in
// full (rows == allWarnings), or one line each in at most rows rows.
func notesBlock(notes []string, width, rows int, moreKey string) []string {
	if len(notes) == 0 {
		return nil
	}
	head := section(styleTitle.Render("Notes"), styleFaint.Render(strconv.Itoa(len(notes))), width)
	if rows == allWarnings {
		return append([]string{head}, wrappedWarnings(notes, width)...)
	}
	return append([]string{head}, pinnedWarnings(notes, width, rows, moreKey)...)
}

// wrappedWarnings is every plan warning in full, wrapped to width.
func wrappedWarnings(warnings []string, width int) []string {
	var lines []string
	for _, w := range warnings {
		lines = append(lines, wrapStyled(styleWarn.Render(glyphWarn)+" ", w, width, styleMuted)...)
	}
	return lines
}

// pinnedWarnings keeps plan warnings on screen in a fixed number of rows: one
// line each, the last of them also counting the ones that did not fit and
// naming the key (if any) that shows them all.
func pinnedWarnings(warnings []string, width, rows int, moreKey string) []string {
	shown := min(rows, len(warnings))
	lines := make([]string, 0, max(0, shown))
	for i := 0; i < shown; i++ {
		more := ""
		if i == shown-1 && len(warnings) > shown {
			more = fmt.Sprintf("+%d more", len(warnings)-shown)
			if moreKey != "" {
				more += " · " + moreKey
			}
			more = styleFaint.Render(more)
		}
		text := ellipsize(warnings[i], max(4, width-3-lipgloss.Width(more)))
		lines = append(lines, spread(styleWarn.Render(glyphWarn)+" "+styleMuted.Render(text), more, width))
	}
	return lines
}

// tunnelInk is the colour of a tunnel's own marks and of its chart fill.
func tunnelInk(inner bool) (accent, fill lipgloss.Style) {
	if inner {
		return styleInner, styleInnerFill
	}
	return styleOuter, styleOuterFill
}

func noCounters(t engine.TunnelLiveStatus) string {
	if !t.LinkUp {
		return "no interface, no counters"
	}
	return "traffic counters need root"
}

// transferRows are a card's received and sent throughput. With chartRows of
// one or more, each is a label line (the kernel's byte total at the left, the
// current rate at the right, and on a taller chart the peak it is scaled to)
// over a chart as wide as the card. With none, each is one line with a
// sparkline in it.
func transferRows(inner bool, t engine.TunnelLiveStatus, rate transferRate, width, chartRows int) []string {
	if t.WG == nil {
		return []string{styleFaint.Render(ellipsize(noCounters(t), width))}
	}
	accent, fill := tunnelInk(inner)
	rx, tx := transferTotals(t)
	if chartRows <= 0 {
		const totalW, rateW = 11, 12
		sparkW := max(0, width-totalW-rateW-3)
		line := func(arrow string, total int64, hist []int64, perSec int64) string {
			pad, bars := sparkline(hist, sparkW)
			return accent.Render(arrow) + " " + styleText.Render(fitLine(humanBytes(total), totalW)) +
				styleFaint.Render(pad) + fill.Render(bars) + " " + styleMuted.Render(fmt.Sprintf("%*s", rateW, humanRate(perSec)))
		}
		return []string{line("↓", rx, rate.rxHist, rate.rxPerSec), line("↑", tx, rate.txHist, rate.txPerSec)}
	}
	series := func(arrow, name string, total int64, hist []int64, perSec int64) []string {
		pads, bars := areaChart(hist, width, chartRows)
		var peak int64
		for _, v := range hist[max(0, len(hist)-width):] {
			peak = max(peak, v)
		}
		left := accent.Render(arrow) + " " + styleMuted.Render(name) + "  " + styleText.Render(humanBytes(total))
		right := styleText.Render(humanRate(perSec))
		if chartRows > 1 && len(hist) > 0 {
			// The peak is the first thing a narrow card gives up.
			if scaled := styleFaint.Render("peak "+humanRate(peak)+" · ") + right; lipgloss.Width(left)+2+lipgloss.Width(scaled) <= width {
				right = scaled
			}
		}
		out := []string{spread(left, right, width)}
		for i := range bars {
			out = append(out, strings.TrimRight(styleFaint.Render(pads[i])+fill.Render(bars[i]), " "))
		}
		return out
	}
	out := series("↓", "Received", rx, rate.rxHist, rate.rxPerSec)
	if chartRows > 1 {
		out = append(out, "")
	}
	return append(out, series("↑", "Sent", tx, rate.txHist, rate.txPerSec)...)
}

// transferLine is both directions of a tunnel's throughput on one line, for
// the compact cards.
func transferLine(inner bool, t engine.TunnelLiveStatus, rate transferRate, width int) string {
	if t.WG == nil {
		return styleFaint.Render(noCounters(t))
	}
	accent, fill := tunnelInk(inner)
	rx, tx := transferTotals(t)
	mtu := ""
	if t.State.MTU > 0 {
		mtu = styleFaint.Render(fmt.Sprintf("MTU %d", t.State.MTU))
	}
	build := func(sparkW int) string {
		part := func(arrow string, total int64, hist []int64, perSec int64) string {
			s := accent.Render(arrow) + " " + styleText.Render(humanBytes(total)) + " "
			if sparkW >= 4 {
				pad, bars := sparkline(hist, sparkW)
				s += styleFaint.Render(pad) + fill.Render(bars) + " "
			}
			return s + styleMuted.Render(humanRate(perSec))
		}
		return part("↓", rx, rate.rxHist, rate.rxPerSec) + "   " + part("↑", tx, rate.txHist, rate.txPerSec)
	}
	// The sparklines take what the numbers and the MTU leave, up to 16 columns.
	room := width - lipgloss.Width(build(0)) - lipgloss.Width(mtu) - 2
	return spread(build(min(max(0, room/2-1), 16)), mtu, width)
}

// renderProfile previews the selected stack while nothing is connected, in the
// same shape the connected view has: its guards and traffic flow, a card per
// tunnel, and the planner's notes.
func (m AppModel) renderProfile(width, height int) []string {
	p := m.selectedProfile()
	pv := m.previews[p.Stack.Name]
	if pv.plan == nil {
		lines := []string{section(styleTitle.Render(p.Stack.Name), styleErr.Render(glyphFail+" cannot connect"), width)}
		lines = append(lines, wrapStyled("", "This stack cannot connect yet: "+pv.err, width, styleErr)...)
		return append(lines, "",
			kvRow("Outer", p.Outer.Config, width),
			kvRow("Inner", p.Inner.Config, width),
			"",
			styleMuted.Render("Press ")+styleKey.Render("e")+styleMuted.Render(" to fix the profile."))
	}
	plan := pv.plan

	lines := []string{section(styleTitle.Render(p.Stack.Name), modeTag(plan.DoubleHop), width)}
	return append(lines, profileDetails(p, plan, width, height-len(lines), "p")...)
}

// profileDetails lists what a plan will build, under the caller's heading: its
// guards and traffic flow, a card per tunnel, and the planner's warnings.
func profileDetails(p *config.StackProfile, plan *planner.StackPlan, width, rows int, moreKey string) []string {
	outer, inner := factsOfPlan(false, plan.Outer, p.Outer.Config), factsOfPlan(true, plan.Inner, p.Inner.Config)
	summary := func(compact bool) []string {
		return summaryRows(plan.KillSwitch, plan.AllowLocalLAN, outer, inner, plan.DoubleHop, compact, width)
	}
	full := pairCards(width, func(in bool, w int) []string {
		if in {
			return tunnelCard(inner, "", w, nil)
		}
		return tunnelCard(outer, "", w, nil)
	})
	planned := func(f tunnelFacts) []string {
		mtu := ""
		if f.mtu > 0 {
			mtu = styleFaint.Render(fmt.Sprintf("MTU %d", f.mtu))
		}
		config := styleMuted.Render(fitLine("Config", labelWidth)) + " " + styleMuted.Render(truncate(f.config, max(8, width-labelWidth-1)))
		return tunnelCardCompact(f, mtu, config, width)
	}
	slim := append(planned(outer), planned(inner)...)
	notes := func(n int) []string { return notesBlock(plan.Warnings, width, n, moreKey) }

	// The same order of retreat as the connected view.
	pinned := pinnedWarnings(plan.Warnings, width, 1, moreKey)
	guardsOnly := summary(false)[:1]
	return firstFit(rows,
		stack(summary(false), full, notes(allWarnings)),
		stack(summary(true), slim, notes(allWarnings)),
		stack(summary(true), slim, notes(2)),
		stack(append(pinned[:len(pinned):len(pinned)], summary(true)...), slim),
		stack(append(pinned[:len(pinned):len(pinned)], guardsOnly...), slim),
		append(pinned[:len(pinned):len(pinned)], slim...),
	)
}

// renderWelcome is the first-run screen.
func (m AppModel) renderWelcome(width, height int) []string {
	lines := []string{section(styleTitle.Render("Get Started"), "", width), ""}
	lines = append(lines, wrapStyled("", "Nest a private WireGuard tunnel (a home server, a VPS) strictly inside your VPN provider's tunnel. tint builds both and pins the routing so the inner tunnel can only ever leave through the outer one.", min(width, 84), styleText)...)

	arrow := styleFaint.Render(" → ")
	example := []string{
		"",
		"  " + styleText.Render(fitLine("internet", 15)) + arrow + styleOuter.Render("outer") + styleMuted.Render(" (your VPN provider)"),
		"  " + styleText.Render(fitLine("private network", 15)) + arrow + styleInner.Render("inner") + styleMuted.Render(" (your own server)") + styleFaint.Render(" inside ") + styleOuter.Render("outer"),
	}

	num := func(n int) string { return styleBrand.Bold(true).Render(fmt.Sprintf(" %d ", n)) }
	steps := []string{
		"",
		num(1) + " Press " + styleKey.Render("n") + styleMuted.Render(" and choose your two WireGuard .conf files"),
		num(2) + styleMuted.Render(" Decide what the inner tunnel carries: a LAN subnet, or everything"),
		num(3) + " Press " + styleKey.Render("x") + styleMuted.Render(" to check this host has what tint needs"),
	}
	if len(lines)+len(example)+len(steps) <= height {
		lines = append(lines, example...)
	}
	return append(lines, steps...)
}
