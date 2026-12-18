package tui

import (
	"fmt"
	"strings"
	"time"

	"github.com/haydenkz/tint/internal/engine"
	"github.com/haydenkz/tint/internal/netops"
)

// tunnelHealth is the live state of one tunnel, derived from kernel telemetry
// rather than from the mere presence of a state file.
type tunnelHealth int

// Ordered from best to worst; stackHealth reports the worst of both tunnels.
const (
	healthConnected   tunnelHealth = iota // recent handshake
	healthUnknown                         // link present, stats unreadable (no privileges)
	healthConnecting                      // link present, no handshake yet
	healthStale                           // last handshake older than staleHandshakeAfter
	healthLinkMissing                     // interface gone
)

// WireGuard re-handshakes about every 2 minutes while traffic flows; anything
// older than this means the peer has likely stopped answering.
const staleHandshakeAfter = 3 * time.Minute

func lastHandshake(t engine.TunnelLiveStatus) time.Time {
	var last time.Time
	if t.WG == nil {
		return last
	}
	for _, p := range t.WG.Peers {
		if p.LastHandshakeTime.After(last) {
			last = p.LastHandshakeTime
		}
	}
	return last
}

func handshakeAge(t engine.TunnelLiveStatus, now time.Time) time.Duration {
	return max(0, now.Sub(lastHandshake(t))).Truncate(time.Second)
}

func tunnelHealthOf(t engine.TunnelLiveStatus, now time.Time) tunnelHealth {
	if t.WG == nil {
		if !t.LinkUp {
			return healthLinkMissing
		}
		return healthUnknown
	}
	last := lastHandshake(t)
	switch {
	case last.IsZero():
		return healthConnecting
	case now.Sub(last) > staleHandshakeAfter:
		return healthStale
	default:
		return healthConnected
	}
}

// stackHealth is the worse of the two tunnels' health; healthConnected only
// when both tunnels have a recent handshake.
func stackHealth(st *engine.StackStatus, now time.Time) tunnelHealth {
	return max(tunnelHealthOf(st.Outer, now), tunnelHealthOf(st.Inner, now))
}

// headerChip is the state chip shown in the header for an active stack.
func (h tunnelHealth) headerChip() string {
	switch h {
	case healthConnected:
		return chipOK.Render(glyphDot + " Connected")
	case healthUnknown:
		return chipIdle.Render(glyphPending + " Active · handshake unknown")
	case healthConnecting:
		return chipWarn.Render(glyphPending + " Connecting… no handshake yet")
	case healthStale:
		return chipWarn.Render(glyphPending + " Stale handshake")
	default:
		return chipErr.Render(glyphFail + " Interface missing")
	}
}

// badge is the per-tunnel handshake status shown on a tunnel card.
func (h tunnelHealth) badge(t engine.TunnelLiveStatus, now time.Time) string {
	switch h {
	case healthConnected:
		return styleOK.Render(glyphDot + " handshake " + formatSpan(handshakeAge(t, now)) + " ago")
	case healthStale:
		return styleWarn.Render(glyphDot + " stale " + formatSpan(handshakeAge(t, now)) + " ago")
	case healthLinkMissing:
		return styleErr.Render(glyphFail + " interface missing")
	case healthUnknown:
		return styleMuted.Render(glyphDot + " up (sudo for stats)")
	default:
		return styleWarn.Render(glyphRing + " waiting for handshake")
	}
}

// statusNote is the line under the guards row that says what the header chip
// cannot: what happens to traffic while the stack is not fully protected. A
// healthy stack with the kill-switch on needs no note, so it gets none.
// caution marks the notes that describe a degraded stack.
func statusNote(st *engine.StackStatus, now time.Time) (text string, caution bool) {
	h := stackHealth(st, now)
	switch {
	case h == healthConnected && st.KillSwitch:
		return "", false
	case h == healthConnected:
		return "Kill-switch off: if the outer tunnel drops, traffic falls back to the normal network.", false
	case h == healthUnknown && st.KillSwitch:
		return "Handshake status needs sudo. Kill-switch on: non-tunnel traffic is blocked.", false
	case h == healthUnknown:
		return "Handshake status needs sudo. Kill-switch off: traffic falls back if the tunnel drops.", false
	case st.KillSwitch:
		return "Tunnels not fully up. Kill-switch on: non-tunnel traffic stays blocked.", true
	default:
		return "Tunnels not fully up. Kill-switch off: traffic may use the normal network.", true
	}
}

// rateHistoryLen is how many status polls of throughput history are kept:
// enough to fill a chart across a very wide terminal.
const rateHistoryLen = 240

// transferRate turns successive kernel byte counters into a throughput and a
// short history of it. Every number shown comes from these samples.
type transferRate struct {
	lastRX   int64
	lastTX   int64
	lastAt   time.Time
	rxPerSec int64
	txPerSec int64
	rxHist   []int64 // one measured sample per status poll, newest last
	txHist   []int64
}

func (r *transferRate) update(dev *netops.WGDeviceStatus, now time.Time) {
	if dev == nil {
		return
	}
	var rx, tx int64
	for _, p := range dev.Peers {
		rx += p.ReceiveBytes
		tx += p.TransmitBytes
	}
	switch dt := now.Sub(r.lastAt).Seconds(); {
	case r.lastAt.IsZero():
		// First reading: nothing to compare it with yet.
	case rx < r.lastRX || tx < r.lastTX:
		// The counters went backwards, so this is a new device: start over
		// rather than carry a rate that was never measured on it.
		*r = transferRate{}
	case dt <= 0.2:
		return // too soon after the last reading to give a stable rate
	default:
		r.rxPerSec = int64(float64(rx-r.lastRX) / dt)
		r.txPerSec = int64(float64(tx-r.lastTX) / dt)
		r.rxHist = pushSample(r.rxHist, r.rxPerSec)
		r.txHist = pushSample(r.txHist, r.txPerSec)
	}
	r.lastRX = rx
	r.lastTX = tx
	r.lastAt = now
}

// pushSample appends v to a bounded history. It always returns a fresh slice
// so copies of the model never share a backing array.
func pushSample(hist []int64, v int64) []int64 {
	if len(hist) >= rateHistoryLen {
		hist = hist[len(hist)-rateHistoryLen+1:]
	}
	out := make([]int64, 0, len(hist)+1)
	return append(append(out, hist...), v)
}

func transferTotals(t engine.TunnelLiveStatus) (rx, tx int64) {
	if t.WG == nil {
		return 0, 0
	}
	for _, p := range t.WG.Peers {
		rx += p.ReceiveBytes
		tx += p.TransmitBytes
	}
	return rx, tx
}

var sparkLevels = []rune("▁▂▃▄▅▆▇█")

// sparkline draws the newest width samples scaled to the largest of them.
// Columns with no sample yet are returned separately as blank padding so they
// are never mistaken for measured zeros.
func sparkline(hist []int64, width int) (pad, bars string) {
	if width <= 0 {
		return "", ""
	}
	if len(hist) > width {
		hist = hist[len(hist)-width:]
	}
	var peak int64
	for _, v := range hist {
		peak = max(peak, v)
	}
	var b strings.Builder
	for _, v := range hist {
		level := 0
		if peak > 0 && v > 0 {
			level = 1 + int(v*int64(len(sparkLevels)-2)/peak)
		}
		b.WriteRune(sparkLevels[level])
	}
	return strings.Repeat("·", width-len(hist)), b.String()
}

// areaChart draws the newest width samples as a filled chart rows cells tall,
// scaled to the largest of them, top row first; one row is exactly sparkline.
// Columns with no sample yet come back separately (dots on the baseline,
// blanks above) so they are never mistaken for measured zeros.
func areaChart(hist []int64, width, rows int) (pads, bars []string) {
	if width <= 0 || rows <= 0 {
		return nil, nil
	}
	if len(hist) > width {
		hist = hist[len(hist)-width:]
	}
	var peak int64
	for _, v := range hist {
		peak = max(peak, v)
	}
	// Heights in eighths of a cell: a measured zero still shows as a hairline.
	cell := len(sparkLevels)
	full := rows * cell
	units := make([]int, len(hist))
	for i, v := range hist {
		units[i] = 1
		if peak > 0 && v > 0 {
			units[i] = 2 + int(v*int64(full-2)/peak)
		}
	}
	missing := width - len(hist)
	for r := rows - 1; r >= 0; r-- {
		var b strings.Builder
		for _, u := range units {
			switch k := u - r*cell; {
			case k <= 0:
				b.WriteByte(' ')
			case k >= cell:
				b.WriteRune(sparkLevels[cell-1])
			default:
				b.WriteRune(sparkLevels[k-1])
			}
		}
		pad := strings.Repeat(" ", missing)
		if r == 0 {
			pad = strings.Repeat("·", missing)
		}
		pads = append(pads, pad)
		bars = append(bars, b.String())
	}
	return pads, bars
}

func humanBytes(b int64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(b)/float64(div), "KMGTPE"[exp])
}

func humanRate(b int64) string {
	return humanBytes(b) + "/s"
}

// formatSpan renders a duration with at most two units: 8s, 4m 09s, 2h 14m, 3d 4h.
func formatSpan(d time.Duration) string {
	d = max(0, d).Truncate(time.Second)
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm %02ds", int(d.Minutes()), int(d.Seconds())%60)
	case d < 24*time.Hour:
		return fmt.Sprintf("%dh %02dm", int(d.Hours()), int(d.Minutes())%60)
	default:
		return fmt.Sprintf("%dd %dh", int(d.Hours())/24, int(d.Hours())%24)
	}
}

// formatFriendlyDomains turns resolved routing domains (~internal) into the
// wildcard form people recognise (*.internal).
func formatFriendlyDomains(domains []string) string {
	out := make([]string, 0, len(domains))
	for _, d := range domains {
		clean := strings.TrimPrefix(d, "~")
		if clean == "." {
			out = append(out, "default")
		} else if clean != "" {
			out = append(out, "*."+clean)
		}
	}
	return strings.Join(out, ", ")
}

func summarizeRoutes(routes []string) string {
	switch len(routes) {
	case 0:
		return "none"
	case 1:
		return routes[0]
	default:
		return fmt.Sprintf("%s +%d", routes[0], len(routes)-1)
	}
}
