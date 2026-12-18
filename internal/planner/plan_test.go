package planner

import (
	"strings"
	"testing"

	"github.com/haydenkz/tint/internal/config"
)

func sampleWG(t *testing.T, addr, dns, allowed, endpoint string, mtu int) *config.WGConfig {
	t.Helper()
	// Fixed valid 32-byte base64 keys for deterministic tests.
	priv := "cGxhY2Vob2xkZXItcHJpdmF0ZS1rZXktMzItYnl0ZXM="
	pub := "cGxhY2Vob2xkZXItcHVibGljLWtleS0tMzItYnl0ZXM="
	var b strings.Builder
	b.WriteString("[Interface]\n")
	b.WriteString("PrivateKey = " + priv + "\n")
	b.WriteString("Address = " + addr + "\n")
	if dns != "" {
		b.WriteString("DNS = " + dns + "\n")
	}
	if mtu > 0 {
		b.WriteString("MTU = ")
		b.WriteString(itoa(mtu))
		b.WriteString("\n")
	}
	b.WriteString("\n[Peer]\n")
	b.WriteString("PublicKey = " + pub + "\n")
	b.WriteString("AllowedIPs = " + allowed + "\n")
	b.WriteString("Endpoint = " + endpoint + "\n")

	cfg, err := config.ParseWGConfig(strings.NewReader(b.String()))
	if err != nil {
		t.Fatalf("sampleWG parse failed: %v", err)
	}
	return cfg
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var digits []byte
	for n > 0 {
		digits = append([]byte{byte('0' + n%10)}, digits...)
		n /= 10
	}
	return string(digits)
}

func TestBuild_SplitTunnelClampsMTUAndSplitDNS(t *testing.T) {
	outer := sampleWG(t, "10.66.0.2/32", "10.64.0.1", "0.0.0.0/0, ::/0", "198.51.100.1:51820", 1420)
	inner := sampleWG(t, "10.200.0.2/32", "192.168.1.2", "192.168.1.0/24", "203.0.113.5:51820", 1420)

	profile := &config.StackProfile{
		Stack: config.StackSettings{
			Name:          "mullvad-home",
			KillSwitch:    true,
			AllowLocalLAN: true,
		},
		Outer: config.TunnelSettings{Interface: "tint-out"},
		Inner: config.TunnelSettings{
			Interface:  "tint-in",
			DNSDomains: []string{"home.arpa", "~lan"},
		},
	}

	plan, err := Build(profile, outer, inner)
	if err != nil {
		t.Fatalf("Build failed: %v", err)
	}
	if plan.DoubleHop {
		t.Fatalf("expected split-tunnel mode, got DoubleHop=true")
	}
	if plan.Outer.MTU != 1420 {
		t.Fatalf("expected outer MTU 1420, got %d", plan.Outer.MTU)
	}
	if plan.Inner.MTU != 1340 {
		t.Fatalf("expected inner MTU auto-clamped to 1340, got %d", plan.Inner.MTU)
	}
	if !plan.Outer.DefaultDNSRoute || len(plan.Outer.DNSDomains) != 1 || plan.Outer.DNSDomains[0] != "~." {
		t.Fatalf("unexpected outer DNS config: %+v", plan.Outer)
	}
	if plan.Inner.DefaultDNSRoute || len(plan.Inner.DNSDomains) != 2 || plan.Inner.DNSDomains[0] != "~home.arpa" || plan.Inner.DNSDomains[1] != "~lan" {
		t.Fatalf("unexpected inner DNS config: %+v", plan.Inner)
	}
	if plan.Inner.WG.Peers[0].PersistentKeepalive != DefaultInnerKeepaliveSec {
		t.Fatalf("expected default inner keepalive %d, got %d", DefaultInnerKeepaliveSec, plan.Inner.WG.Peers[0].PersistentKeepalive)
	}
	// Verify blackhole anti-leak rule exists for both IPv4 & IPv6.
	blackholes := 0
	for _, r := range plan.Rules {
		if r.Blackhole && r.FwMark == InnerMark {
			blackholes++
		}
	}
	if blackholes != 2 {
		t.Fatalf("expected 2 blackhole rules (v4+v6), got %d", blackholes)
	}
}

func TestBuild_DetectsDNSOverlapAndUncoveredEndpoint(t *testing.T) {
	// Outer only covers 10.0.0.0/8, inner endpoint is 203.0.113.5 -> should fail!
	outerNarrow := sampleWG(t, "10.66.0.2/32", "10.64.0.1", "10.0.0.0/8", "198.51.100.1:51820", 1420)
	inner := sampleWG(t, "10.200.0.2/32", "", "192.168.1.0/24", "203.0.113.5:51820", 0)
	profile := &config.StackProfile{Stack: config.StackSettings{Name: "bad"}}

	if _, err := Build(profile, outerNarrow, inner); err == nil {
		t.Fatalf("expected error when outer AllowedIPs does not cover inner endpoint")
	}

	// Inner AllowedIPs overlaps Mullvad DNS 10.64.0.1 -> should warn!
	outerFull := sampleWG(t, "10.66.0.2/32", "10.64.0.1", "0.0.0.0/0", "198.51.100.1:51820", 1420)
	innerOverlap := sampleWG(t, "10.200.0.2/32", "", "10.0.0.0/8", "203.0.113.5:51820", 0)

	plan, err := Build(profile, outerFull, innerOverlap)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	foundDNSWarn := false
	for _, w := range plan.Warnings {
		if strings.Contains(w, "10.64.0.1") {
			foundDNSWarn = true
		}
	}
	if !foundDNSWarn {
		t.Fatalf("expected warning about overlapping outer DNS 10.64.0.1, got: %v", plan.Warnings)
	}
}

func TestBuild_InnerDNSWithoutDomainsSkippedInSplitMode(t *testing.T) {
	outer := sampleWG(t, "10.66.0.2/32", "10.64.0.1", "0.0.0.0/0", "198.51.100.1:51820", 1420)
	inner := sampleWG(t, "10.200.0.2/32", "192.168.1.2", "192.168.1.0/24", "203.0.113.5:51820", 0)
	profile := &config.StackProfile{Stack: config.StackSettings{Name: "split"}}

	plan, err := Build(profile, outer, inner)
	if err != nil {
		t.Fatalf("Build failed: %v", err)
	}
	if len(plan.Inner.DNS) != 0 {
		t.Fatalf("expected inner DNS skipped when no dns_domains set, got %v", plan.Inner.DNS)
	}
}
