package tui

import (
	"path/filepath"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/haydenkz/tint/internal/config"
	"github.com/haydenkz/tint/internal/engine"
)

// Without root the TUI cannot connect or disconnect, so the footer must not offer it;
// pressing enter anyway explains why instead of starting anything.
func TestReadOnlyFooterDoesNotOfferConnect(t *testing.T) {
	tmp := t.TempDir()
	store := config.NewStoreAt(filepath.Join(tmp, "user"), filepath.Join(tmp, "sys"))
	outer := writeSampleConf(t, tmp, "outer.conf", "10.66.0.2/32", "10.64.0.1", "0.0.0.0/0", "198.51.100.1:51820")
	inner := writeSampleConf(t, tmp, "inner.conf", "10.200.0.2/32", "192.168.1.2", "192.168.1.0/24", "203.0.113.5:51820")
	if _, err := store.Save(&config.StackProfile{
		Stack: config.StackSettings{Name: "home", KillSwitch: true, AllowLocalLAN: true},
		Outer: config.TunnelSettings{Config: outer, Interface: "tint-out"},
		Inner: config.TunnelSettings{Config: inner, Interface: "tint-in"},
	}); err != nil {
		t.Fatal(err)
	}
	eng := &engine.Engine{State: engine.NewStateStore(filepath.Join(tmp, "run"))}

	footer := func(m AppModel) string {
		lines := strings.Split(strings.TrimRight(m.View(), "\n"), "\n")
		return lines[len(lines)-1]
	}
	for _, root := range []bool{true, false} {
		var model tea.Model = newAppModel(eng, store, root)
		model, _ = model.Update(tea.WindowSizeMsg{Width: 120, Height: 36})
		m := model.(AppModel)
		if got := strings.Contains(footer(m), "connect"); got != root {
			t.Errorf("root=%v: footer offers connect=%v: %q", root, got, footer(m))
		}
		if !root {
			if !strings.Contains(m.View(), "run with sudo") {
				t.Errorf("read-only view should say how to get write access:\n%s", m.View())
			}
			next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
			if cmd != nil || next.(AppModel).busy {
				t.Errorf("enter must not start an operation without root")
			}
		}
	}
}
