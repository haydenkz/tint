package tui

import (
	"fmt"
	"strings"
	"time"

	"github.com/haydenkz/tint/internal/engine"
)

type opKind int

const (
	opConnect opKind = iota
	opDisconnect
)

type stepState int

const (
	stepRunning   stepState = iota // an "info" event the engine has not moved past yet
	stepDone                       // an "info" event that was followed by further work
	stepFailed                     // the step that was running when the operation failed
	stepMilestone                  // an "ok" event
	stepWarning                    // a "warn" event
	stepError                      // an "err" event
)

type opStep struct {
	state stepState
	text  string
}

// operation is one connect or disconnect as a staged sequence: the engine's
// progress events turned into a checklist that fills in as work completes.
type operation struct {
	kind     opKind
	stack    string
	steps    []opStep
	warnings []string // plan warnings, pinned above the checklist
	started  time.Time
	ended    time.Time
	finished bool
	err      error
	summary  string // what the failure means for the host, once finished
}

func newOperation(kind opKind, stack string, now time.Time) *operation {
	return &operation{kind: kind, stack: stack, started: now}
}

// add records one engine progress event. A new "info" event means the
// previous step finished; an "err" event means the running step failed.
func (o *operation) add(ev engine.ProgressEvent) {
	text := strings.TrimSuffix(strings.TrimSuffix(ev.Message, "..."), "…")
	switch ev.Level {
	case "ok":
		o.steps = append(o.steps, opStep{stepMilestone, text})
	case "warn":
		o.steps = append(o.steps, opStep{stepWarning, text})
	case "err":
		o.closeRunning(stepFailed)
		o.steps = append(o.steps, opStep{stepError, text})
	default:
		o.closeRunning(stepDone)
		o.steps = append(o.steps, opStep{stepRunning, text})
	}
}

// finish closes the operation: whatever was still running either completed
// or is the step that failed.
func (o *operation) finish(err error, summary string, now time.Time) {
	if err != nil {
		o.closeRunning(stepFailed)
	} else {
		o.closeRunning(stepDone)
	}
	o.finished, o.err, o.summary, o.ended = true, err, summary, now
}

func (o *operation) closeRunning(as stepState) {
	for i := range o.steps {
		if o.steps[i].state == stepRunning {
			o.steps[i].state = as
		}
	}
}

func (o *operation) failed() bool {
	return o.finished && o.err != nil
}

func (o *operation) title() string {
	verb := map[opKind][2]string{
		opConnect:    {"Connecting", "Connect failed"},
		opDisconnect: {"Disconnecting", "Disconnect incomplete"},
	}[o.kind]
	name := verb[0]
	if o.failed() {
		name = verb[1]
	}
	if o.stack == "" {
		return name
	}
	return name + " · " + o.stack
}

func (o *operation) elapsed(now time.Time) time.Duration {
	if o.finished {
		return o.ended.Sub(o.started)
	}
	return now.Sub(o.started)
}

func (s opStep) render(frame, width int) []string {
	var lead string
	style := styleText
	switch s.state {
	case stepRunning:
		lead = styleBrand.Render(spinner(frame))
	case stepDone:
		lead, style = styleFaint.Render(glyphOK), styleMuted
	case stepFailed:
		lead, style = styleErr.Render(glyphFail), styleErr
	case stepMilestone:
		lead = styleOKBold.Render(glyphOK)
	case stepWarning:
		lead, style = styleWarn.Render(glyphWarn), styleWarn
	default:
		lead, style = styleErr.Render(glyphFail), styleErr
	}
	return wrapStyled(lead+" ", s.text, width, style)
}

// renderOperation draws the staged sequence into at most height rows. Plan
// warnings stay pinned at the top; when the checklist is longer than the
// space left, its oldest steps give way so the current one is always visible.
func (m AppModel) renderOperation(width, height int) []string {
	o := m.op
	now := time.Now()
	titleStyle := styleTitle
	if o.failed() {
		titleStyle = styleErr.Bold(true)
	}
	lines := []string{section(titleStyle.Render(o.title()), styleMuted.Render(formatSpan(o.elapsed(now))), width), ""}

	pinned := wrappedWarnings(o.warnings, width)
	if len(pinned) > 0 {
		pinned = append(pinned, "")
	}

	var tail []string
	if o.failed() && o.summary != "" {
		tail = append(tail, "")
		tail = append(tail, wrapStyled("", o.summary, width, styleText)...)
	}

	var steps []string
	for _, s := range o.steps {
		steps = append(steps, s.render(m.frame, width)...)
	}
	if len(steps) == 0 && !o.finished {
		steps = append(steps, styleBrand.Render(spinner(m.frame))+" "+styleMuted.Render("Starting"))
	}

	room := height - len(lines) - len(tail)
	if len(pinned)+3 > room {
		// Not enough rows for every warning: keep the first and say how many more.
		pinned = pinned[:min(len(pinned), 1)]
		if len(o.warnings) > 1 && len(pinned) > 0 {
			pinned[0] = clipWidth(pinned[0], width-12) + styleFaint.Render(fmt.Sprintf("  +%d more", len(o.warnings)-1))
		}
	}
	room -= len(pinned)
	if len(steps) > room && room > 0 {
		hidden := len(steps) - room + 1
		steps = append([]string{styleFaint.Render(fmt.Sprintf("  … %d earlier lines (l shows the full log)", hidden))}, steps[hidden:]...)
	}

	lines = append(lines, pinned...)
	lines = append(lines, steps...)
	return append(lines, tail...)
}
