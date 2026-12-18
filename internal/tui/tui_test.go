package tui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/haydenkz/tint/internal/config"
	"github.com/haydenkz/tint/internal/engine"
	"github.com/haydenkz/tint/internal/netops"
)

func writeSampleConf(t *testing.T, dir, name, addr, dns, allowed, endpoint string) string {
	t.Helper()
	priv := "cGxhY2Vob2xkZXItcHJpdmF0ZS1rZXktMzItYnl0ZXM="
	pub := "cGxhY2Vob2xkZXItcHVibGljLWtleS0tMzItYnl0ZXM="
	raw := "[Interface]\nPrivateKey = " + priv + "\nAddress = " + addr + "\nDNS = " + dns + "\nMTU = 1420\n\n[Peer]\nPublicKey = " + pub + "\nAllowedIPs = " + allowed + "\nEndpoint = " + endpoint + "\n"
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestTUI_EmptyDashboardWizardAndPlanPreview(t *testing.T) {
	tmp := t.TempDir()
	store := config.NewStoreAt(filepath.Join(tmp, "user"), filepath.Join(tmp, "sys"))
	outerConf := writeSampleConf(t, tmp, "mullvad.conf", "10.66.0.2/32", "10.64.0.1", "0.0.0.0/0", "198.51.100.1:51820")
	innerConf := writeSampleConf(t, tmp, "home.conf", "10.200.0.2/32", "192.168.1.2", "192.168.1.0/24", "203.0.113.5:51820")

	eng := &engine.Engine{
		Firewall: netops.NewNFTFirewallClient(),
		DNS:      netops.NewResolvectlDNSClient(),
		Sysctl:   netops.NewProcSysctlClient(),
		State:    engine.NewStateStore(filepath.Join(tmp, "run")),
	}

	var model tea.Model = newAppModel(eng, store, false)
	model, _ = model.Update(tea.WindowSizeMsg{Width: 110, Height: 34})

	// Empty dashboard shows setup prompt
	view := model.View()
	if !strings.Contains(view, "Get Started") {
		t.Fatalf("expected Get Started screen on empty dashboard, got:\n%s", view)
	}

	// Press 'n' to open wizard
	model, _ = model.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("n")})
	m := model.(AppModel)
	if m.mode != viewWizard {
		t.Fatalf("expected wizard mode after pressing 'n'")
	}

	// Fill step 1 directly on the wizard inputs and step through
	m.wizard.nameInput.SetValue("mullvad-home")
	m.wizard.outerPathInput.SetValue(outerConf)
	m.wizard.inspectOuter()
	model, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = model.(AppModel)
	if m.wizard.step != wizStepInner {
		t.Fatalf("expected wizStepInner, got %d (err=%s)", m.wizard.step, m.wizard.outerParseErr)
	}

	// Step 2: inner conf
	m.wizard.innerPathInput.SetValue(innerConf)
	m.wizard.inspectInner()
	model, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = model.(AppModel)
	if m.wizard.step != wizStepRouting {
		t.Fatalf("expected wizStepRouting, got %d (err=%s)", m.wizard.step, m.wizard.innerParseErr)
	}

	// Step 3: set split DNS domain and advance to review
	m.wizard.dnsDomainsInput.SetValue("home.arpa, lan")
	model, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = model.(AppModel)
	if m.wizard.step != wizStepReview {
		t.Fatalf("expected wizStepReview, got %d", m.wizard.step)
	}
	reviewView := m.View()
	if review := strings.Join(strings.Fields(plain(reviewView)), " "); !strings.Contains(review, "Pre-flight Validation Passed") || !strings.Contains(review, "MTU 1340") {
		t.Fatalf("expected pre-flight pass with clamped MTU 1340 in review view:\n%s", reviewView)
	}

	// Save profile
	var cmd tea.Cmd
	model, cmd = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if cmd == nil {
		t.Fatalf("expected wizardSavedMsg cmd")
	}
	model, _ = model.Update(cmd())
	m = model.(AppModel)
	if m.mode != viewDashboard || len(m.profiles) != 1 {
		t.Fatalf("expected return to dashboard with 1 saved profile, mode=%d len=%d", m.mode, len(m.profiles))
	}

	// Open plan preview ('p'), verify top summary, then scroll down to verify nftables block
	model, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("p")})
	m = model.(AppModel)
	if m.mode != viewPlan {
		t.Fatalf("expected viewPlan after pressing 'p'")
	}
	planTop := m.View()
	if !strings.Contains(planTop, "OUTER TUNNEL (tint-out)") || !strings.Contains(planTop, "INNER TUNNEL (tint-in)") {
		t.Fatalf("expected outer & inner sections at top of plan preview:\n%s", planTop)
	}
	model, _ = m.Update(tea.KeyMsg{Type: tea.KeyPgDown})
	planScrolled := model.View()
	if !strings.Contains(planScrolled, "table inet tintvpn") {
		t.Fatalf("expected nftables table after scrolling plan preview:\n%s", planScrolled)
	}

	// Close plan preview and verify narrow terminal render doesn't panic
	model, _ = m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	model, _ = model.Update(tea.WindowSizeMsg{Width: 74, Height: 24})
	if v := model.View(); !strings.Contains(v, "mullvad-home") {
		t.Fatalf("expected saved stack visible on narrow dashboard:\n%s", v)
	}
}

func TestTUI_ConnectedNestedTopologyAndSparkline(t *testing.T) {
	tmp := t.TempDir()
	store := config.NewStoreAt(filepath.Join(tmp, "user"), filepath.Join(tmp, "sys"))
	eng := &engine.Engine{State: engine.NewStateStore(filepath.Join(tmp, "run"))}

	m := newAppModel(eng, store, true)
	m.width = 132
	m.height = 38
	m.status = &engine.StackStatus{
		Active:        true,
		StackName:     "mullvad-home",
		StartedAt:     time.Now().Add(-42 * time.Second),
		KillSwitch:    true,
		AllowLocalLAN: true,
		Outer: engine.TunnelLiveStatus{
			LinkUp: true,
			State: engine.TunnelState{
				Interface:  "tint-out",
				Endpoint:   "198.51.100.1:51820",
				Addresses:  []string{"10.66.12.34/32"},
				MTU:        1420,
				FwMark:     0x746901,
				Table:      51910,
				Routes:     []string{"0.0.0.0/0", "::/0"},
				DNS:        []string{"10.64.0.1"},
				DNSDomains: []string{"~."},
			},
			WG: &netops.WGDeviceStatus{
				Peers: []netops.WGPeerStatus{{
					LastHandshakeTime: time.Now().Add(-8 * time.Second),
					ReceiveBytes:      42_000_000,
					TransmitBytes:     6_400_000,
				}},
			},
		},
		Inner: engine.TunnelLiveStatus{
			LinkUp: true,
			State: engine.TunnelState{
				Interface:  "tint-in",
				Endpoint:   "203.0.113.5:51820",
				Addresses:  []string{"10.200.0.2/32"},
				MTU:        1340,
				FwMark:     0x746902,
				Table:      51920,
				Routes:     []string{"192.168.2.0/24"},
				DNS:        []string{"192.168.2.1"},
				DNSDomains: []string{"~internal"},
			},
			WG: &netops.WGDeviceStatus{
				Peers: []netops.WGPeerStatus{{
					LastHandshakeTime: time.Now().Add(-5 * time.Second),
					ReceiveBytes:      18_300_000,
					TransmitBytes:     2_100_000,
				}},
			},
		},
	}

	out := m.View()

	for _, want := range []string{"tint", "Connected", "Guards", "tint-out", "tint-in", "192.168.2.0/24", "*.internal"} {
		if !strings.Contains(out, want) {
			t.Errorf("connected dashboard missing %q\n%s", want, out)
		}
	}

	// Pressing enter while connected should prompt for disconnect confirmation first.
	var model tea.Model = m
	model, _ = model.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m2 := model.(AppModel)
	if m2.mode != viewConfirmDisconnect {
		t.Fatalf("expected viewConfirmDisconnect on enter while connected, got %d", m2.mode)
	}
	if !strings.Contains(m2.View(), "Disconnect mullvad-home?") {
		t.Fatalf("expected disconnect confirmation prompt, got:\n%s", m2.View())
	}
	// Pressing esc cancels cleanly back to dashboard.
	model, _ = m2.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if model.(AppModel).mode != viewDashboard {
		t.Fatalf("expected esc to cancel disconnect confirmation")
	}
}
