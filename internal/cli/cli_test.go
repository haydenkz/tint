package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/haydenkz/tint/internal/config"
	"github.com/haydenkz/tint/internal/engine"
	"github.com/haydenkz/tint/internal/netops"
	"github.com/haydenkz/tint/internal/planner"
)

const (
	testPriv = "cGxhY2Vob2xkZXItcHJpdmF0ZS1rZXktMzItYnl0ZXM="
	testPub  = "cGxhY2Vob2xkZXItcHVibGljLWtleS0tMzItYnl0ZXM="
)

func writeConf(t *testing.T, dir, name, addr, dns, allowed, endpoint string) string {
	t.Helper()
	var b strings.Builder
	b.WriteString("[Interface]\nPrivateKey = " + testPriv + "\nAddress = " + addr + "\n")
	if dns != "" {
		b.WriteString("DNS = " + dns + "\n")
	}
	b.WriteString("MTU = 1420\n\n[Peer]\nPublicKey = " + testPub + "\nAllowedIPs = " + allowed + "\nEndpoint = " + endpoint + "\n")
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func changedSet(names ...string) func(string) bool {
	m := map[string]bool{}
	for _, n := range names {
		m[n] = true
	}
	return func(n string) bool { return m[n] }
}

func noLoad(string) (*config.StackProfile, error) {
	return nil, errors.New("loader must not be called")
}

func TestResolveUpProfile_OnlyChangedFlagsOverride(t *testing.T) {
	dir := t.TempDir()
	profPath := filepath.Join(dir, "home.toml")
	prof := `[stack]
name = "home"
kill_switch = false
allow_local_lan = true
handshake_timeout = "25s"

[outer]
config = "outer.conf"
interface = "p-out"
mtu = 1400

[inner]
config = "inner.conf"
interface = "p-in"
mtu = 1300
allowed_ips = ["10.0.0.0/8"]
dns = ["10.0.0.1"]
dns_domains = ["lan"]
`
	if err := os.WriteFile(profPath, []byte(prof), 0o600); err != nil {
		t.Fatal(err)
	}
	load := func(name string) (*config.StackProfile, error) { return config.LoadProfileFile(name) }

	// Flag values for unchanged flags must be ignored even if non-zero.
	f := upFlags{
		outerConf:       "/should/not/apply.conf",
		innerConf:       "/override/inner.conf",
		outerIface:      config.DefaultOuterInterface,
		innerIface:      "x-in",
		outerMTU:        1500,
		innerMTU:        1280,
		innerAllowedIPs: []string{"192.168.1.0/24"},
		innerDNS:        []string{"9.9.9.9"},
		innerDNSDomains: []string{"other"},
		killSwitch:      true,
		noLocalLAN:      true,
	}
	p, err := resolveUpProfile(load, []string{profPath}, f,
		changedSet("inner", "inner-iface", "inner-mtu", "inner-allowed-ips", "kill-switch", "no-local-lan"))
	if err != nil {
		t.Fatal(err)
	}

	if got, want := p.Outer.Config, filepath.Join(dir, "outer.conf"); got != want {
		t.Errorf("outer config = %q, want %q (unchanged flag must not override)", got, want)
	}
	if p.Inner.Config != "/override/inner.conf" {
		t.Errorf("inner config = %q", p.Inner.Config)
	}
	if p.Outer.Interface != "p-out" {
		t.Errorf("outer iface = %q, want profile value p-out (flag default must not clobber)", p.Outer.Interface)
	}
	if p.Inner.Interface != "x-in" {
		t.Errorf("inner iface = %q", p.Inner.Interface)
	}
	if p.Outer.MTU != 1400 || p.Inner.MTU != 1280 {
		t.Errorf("MTUs = %d/%d, want 1400/1280", p.Outer.MTU, p.Inner.MTU)
	}
	if !reflect.DeepEqual(p.Inner.AllowedIPs, []string{"192.168.1.0/24"}) {
		t.Errorf("inner allowed ips = %v", p.Inner.AllowedIPs)
	}
	if !reflect.DeepEqual(p.Inner.DNS, []string{"10.0.0.1"}) || !reflect.DeepEqual(p.Inner.DNSDomains, []string{"lan"}) {
		t.Errorf("inner DNS/domains overridden without flags: %v %v", p.Inner.DNS, p.Inner.DNSDomains)
	}
	if !p.Stack.KillSwitch {
		t.Error("kill switch not enabled by --kill-switch")
	}
	if p.Stack.AllowLocalLAN {
		t.Error("--no-local-lan did not disable AllowLocalLAN")
	}
	if p.Stack.HandshakeTimeout != "25s" {
		t.Errorf("handshake timeout = %q", p.Stack.HandshakeTimeout)
	}
}

func TestApplyUpFlags_FalseValuesOverride(t *testing.T) {
	p := adHocProfile()
	p.Stack.KillSwitch = true
	p.Stack.AllowLocalLAN = false
	applyUpFlags(p, upFlags{killSwitch: false, noLocalLAN: false}, changedSet("kill-switch", "no-local-lan"))
	if p.Stack.KillSwitch {
		t.Error("--kill-switch=false did not disable kill switch")
	}
	if !p.Stack.AllowLocalLAN {
		t.Error("--no-local-lan=false did not re-enable local LAN")
	}

	p = adHocProfile()
	applyUpFlags(p, upFlags{outerIface: "o", outerMTU: 1380, innerDNS: []string{"1.1.1.1"}, innerDNSDomains: []string{"home.arpa"}, outerConf: "/o.conf"},
		changedSet("outer-iface", "outer-mtu", "inner-dns", "inner-dns-domains", "outer"))
	if p.Outer.Interface != "o" || p.Outer.MTU != 1380 || p.Outer.Config != "/o.conf" {
		t.Errorf("outer overrides not applied: %+v", p.Outer)
	}
	if !reflect.DeepEqual(p.Inner.DNS, []string{"1.1.1.1"}) || !reflect.DeepEqual(p.Inner.DNSDomains, []string{"home.arpa"}) {
		t.Errorf("inner DNS overrides not applied: %+v", p.Inner)
	}
}

func TestResolveUpProfile_AdHocDefaults(t *testing.T) {
	p, err := resolveUpProfile(noLoad, nil, upFlags{outerConf: "/a.conf", innerConf: "/b.conf"}, changedSet("outer", "inner"))
	if err != nil {
		t.Fatal(err)
	}
	if p.Stack.Name != "ad-hoc" || !p.Stack.AllowLocalLAN || p.Stack.KillSwitch {
		t.Errorf("ad-hoc stack defaults wrong: %+v", p.Stack)
	}
	if p.Stack.HandshakeTimeout != config.DefaultHandshakeTimeout {
		t.Errorf("handshake timeout = %q", p.Stack.HandshakeTimeout)
	}
	if p.Outer.Interface != config.DefaultOuterInterface || p.Inner.Interface != config.DefaultInnerInterface {
		t.Errorf("interfaces = %q/%q", p.Outer.Interface, p.Inner.Interface)
	}
	if p.Outer.MTU != 0 || p.Inner.MTU != 0 || p.Inner.AllowedIPs != nil {
		t.Errorf("unexpected overrides in ad-hoc profile: %+v %+v", p.Outer, p.Inner)
	}
}

func TestResolveUpProfile_MissingConfs(t *testing.T) {
	for _, tc := range []struct {
		name    string
		f       upFlags
		changed []string
	}{
		{"none", upFlags{}, nil},
		{"outer only", upFlags{outerConf: "/a.conf"}, []string{"outer"}},
		{"inner only", upFlags{innerConf: "/b.conf"}, []string{"inner"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := resolveUpProfile(noLoad, nil, tc.f, changedSet(tc.changed...))
			if err == nil || !strings.Contains(err.Error(), "--outer and --inner") {
				t.Fatalf("want missing-conf error, got %v", err)
			}
		})
	}

	loadErr := errors.New("boom")
	_, err := resolveUpProfile(func(string) (*config.StackProfile, error) { return nil, loadErr }, []string{"x"}, upFlags{}, changedSet())
	if !errors.Is(err, loadErr) {
		t.Fatalf("load error not propagated: %v", err)
	}
}

func TestUpTimeout(t *testing.T) {
	if d, err := upTimeout(false, 0); err != nil || d != 0 {
		t.Errorf("unset: got %v %v, want 0 (use profile)", d, err)
	}
	if d, err := upTimeout(false, 3*time.Second); err != nil || d != 0 {
		t.Errorf("unset with value: got %v %v, want 0", d, err)
	}
	if d, err := upTimeout(true, 30*time.Second); err != nil || d != 30*time.Second {
		t.Errorf("set: got %v %v", d, err)
	}
	for _, v := range []time.Duration{0, -time.Second} {
		if _, err := upTimeout(true, v); err == nil {
			t.Errorf("set to %v: want error", v)
		}
	}
	fl := newUpCmd().Flags().Lookup("timeout")
	if fl == nil || fl.DefValue != "0s" {
		t.Fatalf("--timeout default must be 0 so the profile value applies, got %+v", fl)
	}
	if !strings.Contains(fl.Usage, "handshake_timeout") {
		t.Errorf("--timeout help does not mention the profile setting: %q", fl.Usage)
	}
}

func buildTestPlan(t *testing.T, outerEndpoint string) *planner.StackPlan {
	t.Helper()
	dir := t.TempDir()
	outer := writeConf(t, dir, "outer.conf", "10.66.0.2/32", "10.64.0.1", "0.0.0.0/0, ::/0", outerEndpoint)
	// DNS without dns_domains makes the planner emit a warning.
	inner := writeConf(t, dir, "inner.conf", "10.200.0.2/32", "192.168.1.2", "192.168.1.0/24", "203.0.113.5:51820")
	p, err := resolveUpProfile(noLoad, nil, upFlags{outerConf: outer, innerConf: inner}, changedSet("outer", "inner"))
	if err != nil {
		t.Fatal(err)
	}
	ow, err := config.ParseWGConfigFile(p.Outer.Config)
	if err != nil {
		t.Fatal(err)
	}
	iw, err := config.ParseWGConfigFile(p.Inner.Config)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := planner.Build(p, ow, iw)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Warnings) == 0 {
		t.Fatal("test plan expected to carry planner warnings")
	}
	return plan
}

func TestRenderDryRun_HostnameEndpointPlaceholderLabelled(t *testing.T) {
	plan := buildTestPlan(t, "vpn.example.com:51820")
	var out bytes.Buffer
	renderDryRun(&out, plan, netops.NewNFTFirewallClient())
	s := out.String()

	if !strings.Contains(s, dryRunPlaceholderIP) {
		t.Fatalf("placeholder not used in rendered table:\n%s", s)
	}
	if !strings.Contains(s, "[contains placeholder endpoint "+dryRunPlaceholderIP+"]") {
		t.Errorf("table header does not flag the placeholder:\n%s", s)
	}
	if !strings.Contains(s, "# NOTE: outer endpoint vpn.example.com:51820 is a hostname") || !strings.Contains(s, "PLACEHOLDER") {
		t.Errorf("placeholder note missing:\n%s", s)
	}
	for _, w := range plan.Warnings {
		if n := strings.Count(s, w); n != 1 {
			t.Errorf("warning %q printed %d times, want exactly once", w, n)
		}
	}
}

func TestRenderDryRun_IPEndpointNoPlaceholder(t *testing.T) {
	plan := buildTestPlan(t, "192.0.2.10:51820")
	var out bytes.Buffer
	renderDryRun(&out, plan, netops.NewNFTFirewallClient())
	s := out.String()

	if strings.Contains(s, dryRunPlaceholderIP) || strings.Contains(s, "PLACEHOLDER") || strings.Contains(s, "placeholder") {
		t.Errorf("IP endpoint output mentions a placeholder:\n%s", s)
	}
	if !strings.Contains(s, "192.0.2.10") {
		t.Errorf("real endpoint missing from table:\n%s", s)
	}
	if !strings.Contains(s, "GENERATED NFTABLES TABLE (inet tintvpn)\n") || !strings.Contains(s, "WARNINGS") {
		t.Errorf("missing table header or warnings section:\n%s", s)
	}
}

// TestUpCommand_DryRunFlags drives the real cobra command so flag names and the
// RunE wiring are covered; --dry-run needs no root and touches nothing.
func TestUpCommand_DryRunFlags(t *testing.T) {
	dir := t.TempDir()
	outer := writeConf(t, dir, "outer.conf", "10.66.0.2/32", "", "0.0.0.0/0, ::/0", "192.0.2.10:51820")
	inner := writeConf(t, dir, "inner.conf", "10.200.0.2/32", "", "10.0.0.0/8", "203.0.113.5:51820")

	cmd := newUpCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs([]string{"--outer", outer, "--inner", inner, "--dry-run", "--kill-switch", "--no-local-lan",
		"--outer-iface", "wo", "--inner-iface", "wi", "--inner-mtu", "1300", "--inner-allowed-ips", "192.168.7.0/24"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("dry-run failed: %v\n%s", err, out.String())
	}
	s := out.String()
	for _, want := range []string{"Kill-Switch=ON", "Allow Local LAN=OFF", "OUTER TUNNEL (wo)", "INNER TUNNEL (wi)", "MTU      : 1300", "192.168.7.0/24"} {
		if !strings.Contains(s, want) {
			t.Errorf("dry-run output missing %q:\n%s", want, s)
		}
	}

	cmd = newUpCmd()
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs([]string{"--outer", outer, "--dry-run"})
	if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "--outer and --inner") {
		t.Fatalf("want missing --inner error, got %v", err)
	}

	cmd = newUpCmd()
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs([]string{"--outer", outer, "--inner", inner, "--dry-run", "--timeout", "0s"})
	if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "--timeout") {
		t.Fatalf("want --timeout error, got %v", err)
	}
}

func TestReportUp(t *testing.T) {
	st := &engine.RuntimeState{
		StackName: "home",
		Outer:     engine.TunnelState{Interface: "tint-out", Endpoint: "192.0.2.10:51820"},
		Inner:     engine.TunnelState{Interface: "tint-in", Routes: []string{"192.168.1.0/24"}},
	}

	var out bytes.Buffer
	if err := reportUp(&out, st, nil, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `Stack "home" is UP`) {
		t.Errorf("success banner missing: %q", out.String())
	}

	out.Reset()
	if err := reportUp(&out, st, nil, true); err != nil {
		t.Fatal(err)
	}
	s := out.String()
	if strings.Contains(s, "is UP") || !strings.Contains(s, "CONFIGURED") || !strings.Contains(s, "NOT verified") {
		t.Errorf("--no-wait banner must not claim connection: %q", s)
	}

	out.Reset()
	hsErr := fmt.Errorf("inner tunnel: %w", engine.ErrHandshakeTimeout)
	err := reportUp(&out, nil, hsErr, false)
	if err == nil || !errors.Is(err, engine.ErrHandshakeTimeout) {
		t.Fatalf("handshake timeout must stay a failure wrapping ErrHandshakeTimeout, got %v", err)
	}
	if !strings.Contains(err.Error(), "nothing was left configured") {
		t.Errorf("handshake failure message lacks rollback note: %v", err)
	}
	if out.Len() != 0 {
		t.Errorf("banner printed on failure: %q", out.String())
	}

	other := errors.New("netlink: permission denied")
	if err := reportUp(&out, nil, other, false); err != other {
		t.Errorf("other errors must pass through unchanged, got %v", err)
	}
	if out.Len() != 0 {
		t.Errorf("banner printed on failure: %q", out.String())
	}
	if err := reportUp(&out, nil, nil, false); err == nil {
		t.Error("nil state without error must fail")
	}
}

func TestDownError(t *testing.T) {
	base := errors.Join(errors.New("delete link tint-in: busy"), errors.New("nft: table busy"))

	if downError(nil, false, true) != nil {
		t.Error("nil error must stay nil")
	}

	err := downError(base, false, true)
	if !errors.Is(err, base) || !strings.Contains(err.Error(), "tint down --force") || !strings.Contains(err.Error(), "Retry") {
		t.Errorf("partial teardown hint missing: %v", err)
	}
	if !strings.Contains(err.Error(), "delete link tint-in: busy") {
		t.Errorf("underlying errors hidden: %v", err)
	}

	err = downError(base, true, false)
	if !errors.Is(err, base) || !strings.Contains(err.Error(), "tint down --force") {
		t.Errorf("force failure hint missing: %v", err)
	}

	noStack := errors.New("no active stack found (use --force to clean up any stale resources)")
	if err := downError(noStack, false, false); err != noStack {
		t.Errorf("no-stack error must pass through unchanged: %v", err)
	}
}

func TestRunDown_NoActiveStack(t *testing.T) {
	eng := &engine.Engine{State: engine.NewStateStore(t.TempDir())}
	err := runDown(context.Background(), eng, false)
	if err == nil || strings.Contains(err.Error(), "Teardown did not complete") {
		t.Fatalf("want plain no-active-stack error, got %v", err)
	}
}

type fakeNetlink struct {
	netops.NetlinkClient
	links map[string]bool
}

func (f *fakeNetlink) LinkExists(iface string) (bool, error) { return f.links[iface], nil }

type fakeWG struct {
	netops.WGClient
	devs map[string]*netops.WGDeviceStatus
}

func (f *fakeWG) DeviceStatus(iface string) (*netops.WGDeviceStatus, error) {
	if d, ok := f.devs[iface]; ok {
		return d, nil
	}
	return nil, fmt.Errorf("device %q not found", iface)
}

func (f *fakeWG) Close() error { return nil }

func activeState(start time.Time) *engine.RuntimeState {
	return &engine.RuntimeState{
		StackName:     "home",
		StartedAt:     start,
		KillSwitch:    true,
		AllowLocalLAN: true,
		Outer: engine.TunnelState{Interface: "tint-out", Endpoint: "192.0.2.10:51820", ResolvedIP: "192.0.2.10",
			Addresses: []string{"10.66.0.2/32"}, MTU: 1420, FwMark: 0x1, Table: 1000, Routes: []string{"0.0.0.0/0"}},
		Inner: engine.TunnelState{Interface: "tint-in", Endpoint: "203.0.113.5:51820", ResolvedIP: "203.0.113.5",
			Addresses: []string{"10.200.0.2/32"}, MTU: 1340, FwMark: 0x2, Table: 1001, Routes: []string{"192.168.1.0/24"},
			DNS: []string{"192.168.1.2"}, DNSDomains: []string{"lan"}},
	}
}

func newStatusEngine(t *testing.T, st *engine.RuntimeState, links map[string]bool, devs map[string]*netops.WGDeviceStatus) *engine.Engine {
	t.Helper()
	store := engine.NewStateStore(t.TempDir())
	if st != nil {
		if err := store.Save(st); err != nil {
			t.Fatal(err)
		}
	}
	eng := &engine.Engine{State: store, Netlink: &fakeNetlink{links: links}}
	if devs != nil {
		eng.WG = &fakeWG{devs: devs}
	}
	return eng
}

func section(s, label string) string {
	i := strings.Index(s, label+" (")
	if i < 0 {
		return ""
	}
	rest := s[i:]
	if j := strings.Index(rest[1:], "\n\n"); j >= 0 {
		return rest[:j+1]
	}
	return rest
}

func TestStatus_Text(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	ctx := context.Background()
	bothUp := map[string]bool{"tint-out": true, "tint-in": true}

	t.Run("inactive", func(t *testing.T) {
		var out bytes.Buffer
		if err := runStatus(ctx, newStatusEngine(t, nil, nil, nil), &out, false, now); err != nil {
			t.Fatal(err)
		}
		if strings.TrimSpace(out.String()) != "tint: disconnected (no active stack)" {
			t.Errorf("got %q", out.String())
		}
	})

	t.Run("connected and no handshake", func(t *testing.T) {
		devs := map[string]*netops.WGDeviceStatus{
			"tint-out": {Name: "tint-out", Peers: []netops.WGPeerStatus{{Endpoint: "192.0.2.10:51820", LastHandshakeTime: now.Add(-5 * time.Second), ReceiveBytes: 10, TransmitBytes: 20}}},
			"tint-in":  {Name: "tint-in", Peers: []netops.WGPeerStatus{{Endpoint: "203.0.113.5:51820"}}},
		}
		var out bytes.Buffer
		if err := runStatus(ctx, newStatusEngine(t, activeState(now.Add(-time.Hour)), bothUp, devs), &out, false, now); err != nil {
			t.Fatal(err)
		}
		s := out.String()
		if !strings.Contains(s, "Stack      : home (split-tunnel)") || !strings.Contains(s, "Uptime     : 1h0m0s") {
			t.Errorf("header wrong:\n%s", s)
		}
		if o := section(s, "OUTER"); !strings.Contains(o, "[CONNECTED (handshake 5s ago)]") {
			t.Errorf("outer not shown connected:\n%s", o)
		}
		in := section(s, "INNER")
		if !strings.Contains(in, "[CONFIGURED: no handshake yet]") || strings.Contains(in, "CONNECTED") {
			t.Errorf("inner must be configured-without-handshake:\n%s", in)
		}
		if !strings.Contains(in, "handshake=none yet") {
			t.Errorf("inner peer line wrong:\n%s", in)
		}
	})

	t.Run("stale, missing link and unknown stats", func(t *testing.T) {
		devs := map[string]*netops.WGDeviceStatus{
			"tint-out": {Name: "tint-out", Peers: []netops.WGPeerStatus{{LastHandshakeTime: now.Add(-10 * time.Minute)}}},
		}
		var out bytes.Buffer
		eng := newStatusEngine(t, activeState(now), map[string]bool{"tint-out": true}, devs)
		if err := runStatus(ctx, eng, &out, false, now); err != nil {
			t.Fatal(err)
		}
		s := out.String()
		if !strings.Contains(section(s, "OUTER"), "[CONFIGURED: handshake stale (last 10m0s ago)]") {
			t.Errorf("stale outer not flagged:\n%s", s)
		}
		in := section(s, "INNER")
		if !strings.Contains(in, "[DOWN: interface missing]") || !strings.Contains(in, "run with sudo") {
			t.Errorf("inner missing link not flagged:\n%s", in)
		}

		out.Reset()
		eng = newStatusEngine(t, activeState(now), bothUp, nil) // unprivileged: no WG client
		if err := runStatus(ctx, eng, &out, false, now); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), "[CONFIGURED: handshake unknown") || strings.Contains(out.String(), "CONNECTED") {
			t.Errorf("unknown handshake must not read as connected:\n%s", out.String())
		}
	})
}

func TestStatus_JSONStable(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	devs := map[string]*netops.WGDeviceStatus{
		"tint-out": {Name: "tint-out", Peers: []netops.WGPeerStatus{{LastHandshakeTime: now}}},
		"tint-in":  {Name: "tint-in", Peers: []netops.WGPeerStatus{{}}},
	}
	eng := newStatusEngine(t, activeState(now), map[string]bool{"tint-out": true, "tint-in": true}, devs)
	var out bytes.Buffer
	if err := runStatus(context.Background(), eng, &out, true, now); err != nil {
		t.Fatal(err)
	}
	st, err := eng.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want, _ := json.MarshalIndent(st, "", "  ")
	if strings.TrimSpace(out.String()) != string(want) {
		t.Errorf("JSON output is not the plain StackStatus encoding:\n%s", out.String())
	}
	var m map[string]any
	if err := json.Unmarshal(out.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"active", "stack_name", "started_at", "double_hop", "kill_switch", "allow_local_lan", "outer", "inner"} {
		if _, ok := m[k]; !ok {
			t.Errorf("JSON key %q missing", k)
		}
	}
}

func TestStatus_LoadError(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "state.json"), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	eng := &engine.Engine{State: engine.NewStateStore(dir)}
	if err := runStatus(context.Background(), eng, &bytes.Buffer{}, false, time.Now()); err == nil {
		t.Fatal("want error for corrupt state")
	}
}

func TestWriteCheck(t *testing.T) {
	var out bytes.Buffer
	items := []engine.CheckItem{
		{Name: "Privileges", Status: "warn", Details: "unprivileged"},
		{Name: "nftables (nft)", Status: "ok", Details: "Available"},
	}
	if err := writeCheck(&out, items); err != nil {
		t.Fatalf("warn/ok must not fail: %v", err)
	}
	want := "[WARN] Privileges           unprivileged\n[OK  ] nftables (nft)       Available\n"
	if out.String() != want {
		t.Errorf("got\n%q\nwant\n%q", out.String(), want)
	}

	out.Reset()
	items = append(items, engine.CheckItem{Name: "Kernel WireGuard", Status: "fail", Details: "not detected"})
	err := writeCheck(&out, items)
	if err == nil {
		t.Fatal("fail item must make check exit non-zero")
	}
	if !strings.Contains(out.String(), "[FAIL] Kernel WireGuard") {
		t.Errorf("fail line missing:\n%s", out.String())
	}
}

func TestRootCommandWiring(t *testing.T) {
	root := newRootCmd()
	want := map[string]bool{"tui": false, "up": false, "down": false, "status": false, "check": false, "version": false}
	for _, c := range root.Commands() {
		if _, ok := want[c.Name()]; ok {
			want[c.Name()] = true
		}
	}
	for n, ok := range want {
		if !ok {
			t.Errorf("subcommand %q not registered", n)
		}
	}
	if err := requireRoot("x"); os.Geteuid() != 0 && (err == nil || !strings.Contains(err.Error(), "sudo")) {
		t.Errorf("requireRoot unprivileged: %v", err)
	}
}
