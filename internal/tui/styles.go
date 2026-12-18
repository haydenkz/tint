package tui

import (
	"strings"

	"github.com/charmbracelet/lipgloss"
)

// Palette. The outer tunnel is sky, the inner tunnel is mint and the brand
// accent is violet; amber and coral are reserved for warnings and failures.
// A colour means one thing: everything drawn in a tunnel's colour belongs to
// that tunnel, its throughput charts included (in a quieter shade, so the
// largest shapes on screen are not also the loudest). Every colour is adaptive
// so light terminals stay readable, and nothing relies on colour alone: each
// state also has its own glyph and wording.
var (
	colorBrand     = lipgloss.AdaptiveColor{Light: "#6D28D9", Dark: "#A78BFA"}
	colorOuter     = lipgloss.AdaptiveColor{Light: "#0369A1", Dark: "#38BDF8"}
	colorInner     = lipgloss.AdaptiveColor{Light: "#047857", Dark: "#34D399"}
	colorOuterFill = lipgloss.AdaptiveColor{Light: "#7DD3FC", Dark: "#0284C7"} // chart fill
	colorInnerFill = lipgloss.AdaptiveColor{Light: "#6EE7B7", Dark: "#059669"}
	colorWarn      = lipgloss.AdaptiveColor{Light: "#B45309", Dark: "#FBBF24"}
	colorErr       = lipgloss.AdaptiveColor{Light: "#BE123C", Dark: "#FB7185"}
	colorText      = lipgloss.AdaptiveColor{Light: "#0F172A", Dark: "#E2E8F0"}
	colorMuted     = lipgloss.AdaptiveColor{Light: "#475569", Dark: "#94A3B8"}
	colorFaint     = lipgloss.AdaptiveColor{Light: "#94A3B8", Dark: "#64748B"} // tertiary text, idle pipes
	colorRule      = lipgloss.AdaptiveColor{Light: "#CBD5E1", Dark: "#334155"} // hairlines
	colorChipBg    = lipgloss.AdaptiveColor{Light: "#E2E8F0", Dark: "#1E293B"} // keycaps, selection
	colorInk       = lipgloss.AdaptiveColor{Light: "#FFFFFF", Dark: "#0B1120"} // text on filled chips
)

// wordmarkColors runs from the outer tunnel's sky to the inner tunnel's mint.
var wordmarkColors = []lipgloss.AdaptiveColor{
	{Light: "#0369A1", Dark: "#38BDF8"},
	{Light: "#047F93", Dark: "#37C4D9"},
	{Light: "#05877C", Dark: "#36CCB9"},
	{Light: "#047857", Dark: "#34D399"},
}

func fg(c lipgloss.TerminalColor) lipgloss.Style {
	return lipgloss.NewStyle().Foreground(c)
}

func chipStyle(bg, text lipgloss.TerminalColor) lipgloss.Style {
	return lipgloss.NewStyle().Background(bg).Foreground(text).Padding(0, 1)
}

var (
	styleText  = fg(colorText)
	styleMuted = fg(colorMuted)
	styleFaint = fg(colorFaint)
	styleRule  = fg(colorRule)
	styleTitle = fg(colorText).Bold(true)
	styleBrand = fg(colorBrand)

	styleOuter     = fg(colorOuter)
	styleOuterBold = fg(colorOuter).Bold(true)
	styleInner     = fg(colorInner)
	styleInnerBold = fg(colorInner).Bold(true)
	styleOuterFill = fg(colorOuterFill)
	styleInnerFill = fg(colorInnerFill)

	styleOK     = fg(colorInner)
	styleOKBold = fg(colorInner).Bold(true)
	styleWarn   = fg(colorWarn)
	styleErr    = fg(colorErr)

	styleKey      = chipStyle(colorChipBg, colorText).Bold(true)
	styleSelected = lipgloss.NewStyle().Background(colorChipBg).Foreground(colorText).Bold(true)

	chipOK   = chipStyle(colorInner, colorInk).Bold(true)
	chipWarn = chipStyle(colorWarn, colorInk).Bold(true)
	chipErr  = chipStyle(colorErr, colorInk).Bold(true)
	chipIdle = chipStyle(colorChipBg, colorMuted)
)

// Glyphs. Only box drawing, block elements, braille and geometric shapes are
// used, so the interface renders the same in any Unicode terminal font.
const (
	glyphOK      = "✓"
	glyphFail    = "✗"
	glyphWarn    = "!"
	glyphDot     = "●"
	glyphRing    = "○"
	glyphPending = "◌"
	glyphCursor  = "▸"
)

var spinnerFrames = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}

func spinner(frame int) string {
	return spinnerFrames[((frame%len(spinnerFrames))+len(spinnerFrames))%len(spinnerFrames)]
}

// wordmark is the product mark: a mint core held inside sky brackets (one
// tunnel inside another) followed by the name on a sky-to-mint gradient.
func wordmark() string {
	var b strings.Builder
	b.WriteString(styleOuter.Render("(") + styleInner.Render(glyphDot) + styleOuter.Render(")") + " ")
	for i, r := range "tint" {
		b.WriteString(fg(wordmarkColors[i]).Bold(true).Render(string(r)))
	}
	return b.String()
}

// levelGlyph is the marker shown before a log line of the given level.
func levelGlyph(level string) string {
	switch level {
	case "ok":
		return styleOKBold.Render(glyphOK)
	case "warn":
		return styleWarn.Render(glyphWarn)
	case "err":
		return styleErr.Render(glyphFail)
	default:
		return styleFaint.Render("·")
	}
}
