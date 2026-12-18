package engine

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/haydenkz/tint/internal/config"
	"github.com/haydenkz/tint/internal/netops"
	"github.com/haydenkz/tint/internal/planner"
)

type fakeWG struct {
	devices    map[string]netops.WGDeviceConfig
	handshakes map[string]time.Time
	failOn     string
	// handshakeAfter hides handshakes until DeviceStatus has been called more than
	// this many times (simulates a handshake that completes during the wait).
	handshakeAfter int
	statusCalls    int
}

func newFakeWG() *fakeWG {
	return &fakeWG{
		devices:    make(map[string]netops.WGDeviceConfig),
		handshakes: make(map[string]time.Time),
	}
}

func (f *fakeWG) ConfigureDevice(iface string, cfg netops.WGDeviceConfig) error {
	if f.failOn == iface {
		return errors.New("simulated wg configure failure")
	}
	f.devices[iface] = cfg
	return nil
}

func (f *fakeWG) DeviceStatus(iface string) (*netops.WGDeviceStatus, error) {
	f.statusCalls++
	cfg, ok := f.devices[iface]
	if !ok {
		return nil, errors.New("device not found")
	}
	st := &netops.WGDeviceStatus{
		Name:         iface,
		FirewallMark: cfg.FirewallMark,
	}
	hs := f.handshakes[iface]
	if f.statusCalls <= f.handshakeAfter {
		hs = time.Time{}
	}
	for _, p := range cfg.Peers {
		ep := ""
		if p.Endpoint != nil {
			ep = p.Endpoint.String()
		}
		st.Peers = append(st.Peers, netops.WGPeerStatus{
			PublicKey:         p.PublicKey.String(),
			Endpoint:          ep,
			LastHandshakeTime: hs,
			ReceiveBytes:      1024,
			TransmitBytes:     512,
		})
	}
	return st, nil
}

func (f *fakeWG) Devices() ([]netops.WGDeviceStatus, error) {
	var out []netops.WGDeviceStatus
	for name, cfg := range f.devices {
		out = append(out, netops.WGDeviceStatus{Name: name, FirewallMark: cfg.FirewallMark})
	}
	return out, nil
}

func (f *fakeWG) Close() error { return nil }

type fakeNetlink struct {
	links  map[string]int
	routes map[int][]netip.Prefix
	rules  []planner.RuleSpec // tint-owned rules
	// foreign holds rules tint did not create; ListRulesByPriorityRange never returns
	// them (per the netops contract) but DelRule would remove an exact match.
	foreign    []planner.RuleSpec
	deleted    []string         // DeleteLink call order
	delLinkErr map[string]error // injected DeleteLink failures
	delRuleErr func(planner.RuleSpec) error
}

func newFakeNetlink() *fakeNetlink {
	return &fakeNetlink{
		links:  make(map[string]int),
		routes: make(map[int][]netip.Prefix),
	}
}

func (f *fakeNetlink) CreateWGLink(iface string, mtu int) error {
	f.links[iface] = mtu
	return nil
}
func (f *fakeNetlink) DeleteLink(iface string) error {
	f.deleted = append(f.deleted, iface)
	if err := f.delLinkErr[iface]; err != nil {
		return err
	}
	delete(f.links, iface)
	return nil
}
func (f *fakeNetlink) LinkExists(iface string) (bool, error) {
	_, ok := f.links[iface]
	return ok, nil
}
func (f *fakeNetlink) AddAddress(iface string, addr netip.Prefix) error { return nil }
func (f *fakeNetlink) SetLinkUp(iface string) error                     { return nil }
func (f *fakeNetlink) AddRoute(iface string, dst netip.Prefix, table int) error {
	f.routes[table] = append(f.routes[table], dst)
	return nil
}
func (f *fakeNetlink) FlushTable(table int) error {
	delete(f.routes, table)
	return nil
}
func (f *fakeNetlink) AddRule(rule planner.RuleSpec) error {
	f.rules = append(f.rules, rule)
	return nil
}

// ruleKey identifies a rule by every kernel-visible selector/action field (Stage and
// Description are tint metadata the kernel does not store).
func ruleKey(r planner.RuleSpec) planner.RuleSpec {
	r.Stage = ""
	r.Description = ""
	return r
}

func removeRule(rules []planner.RuleSpec, rule planner.RuleSpec) []planner.RuleSpec {
	var kept []planner.RuleSpec
	for _, r := range rules {
		if ruleKey(r) == ruleKey(rule) {
			continue
		}
		kept = append(kept, r)
	}
	return kept
}

func (f *fakeNetlink) DelRule(rule planner.RuleSpec) error {
	if f.delRuleErr != nil {
		if err := f.delRuleErr(rule); err != nil {
			return err
		}
	}
	f.rules = removeRule(f.rules, rule)
	f.foreign = removeRule(f.foreign, rule)
	return nil
}
func (f *fakeNetlink) ListRulesByPriorityRange(minPrio, maxPrio int) ([]planner.RuleSpec, error) {
	var out []planner.RuleSpec
	for _, r := range f.rules {
		if r.Priority >= minPrio && r.Priority <= maxPrio {
			out = append(out, ruleKey(r))
		}
	}
	return out, nil
}

type fakeFirewall struct {
	applied   bool
	lastCfg   netops.FirewallConfig
	removeErr error
}

func (f *fakeFirewall) Render(cfg netops.FirewallConfig) string { return "" }
func (f *fakeFirewall) Apply(cfg netops.FirewallConfig) error {
	f.applied = true
	f.lastCfg = cfg
	return nil
}
func (f *fakeFirewall) Remove() error {
	if f.removeErr != nil {
		return f.removeErr
	}
	f.applied = false
	return nil
}
func (f *fakeFirewall) Available() bool { return true }

type fakeDNS struct {
	configured  map[string][]string
	failOn      string
	unavailable bool
	statusErr   error
}

func newFakeDNS() *fakeDNS {
	return &fakeDNS{configured: make(map[string][]string)}
}

func (f *fakeDNS) ConfigureLink(iface string, servers []netip.Addr, domains []string, defaultRoute bool) error {
	if f.failOn == iface {
		return errors.New("simulated dns failure")
	}
	f.configured[iface] = domains
	return nil
}
func (f *fakeDNS) RevertLink(iface string) error {
	delete(f.configured, iface)
	return nil
}
func (f *fakeDNS) CompetingDefaultDNSLinks(exclude ...string) ([]string, error) {
	if f.statusErr != nil {
		return nil, f.statusErr
	}
	return nil, nil
}
func (f *fakeDNS) Available() bool { return !f.unavailable }

type fakeSysctl struct {
	val int
}

func (f *fakeSysctl) GetInt(key string) (int, error)   { return f.val, nil }
func (f *fakeSysctl) SetInt(key string, val int) error { f.val = val; return nil }

type fakeResolver struct {
	viaDNSCalledWith []netip.Addr
	systemCalls      int
}

func (f *fakeResolver) ResolveSystem(ctx context.Context, host string, preferV4 bool) (netip.Addr, error) {
	f.systemCalls++
	return netip.MustParseAddr("198.51.100.1"), nil
}
func (f *fakeResolver) ResolveViaDNS(ctx context.Context, host string, dnsServers []netip.Addr, preferV4 bool) (netip.Addr, error) {
	f.viaDNSCalledWith = append([]netip.Addr(nil), dnsServers...)
	return netip.MustParseAddr("203.0.113.5"), nil
}

func buildTestPlan(t *testing.T) *planner.StackPlan {
	t.Helper()
	priv := "cGxhY2Vob2xkZXItcHJpdmF0ZS1rZXktMzItYnl0ZXM="
	pub := "cGxhY2Vob2xkZXItcHVibGljLWtleS0tMzItYnl0ZXM="
	outerRaw := "[Interface]\nPrivateKey = " + priv + "\nAddress = 10.66.0.2/32\nDNS = 10.64.0.1\nMTU = 1420\n[Peer]\nPublicKey = " + pub + "\nAllowedIPs = 0.0.0.0/0\nEndpoint = mullvad.example:51820\n"
	innerRaw := "[Interface]\nPrivateKey = " + priv + "\nAddress = 10.200.0.2/32\nDNS = 192.168.1.2\nMTU = 1420\n[Peer]\nPublicKey = " + pub + "\nAllowedIPs = 192.168.1.0/24\nEndpoint = home.example:51820\n"

	outerCfg, err := config.ParseWGConfig(strings.NewReader(outerRaw))
	if err != nil {
		t.Fatal(err)
	}
	innerCfg, err := config.ParseWGConfig(strings.NewReader(innerRaw))
	if err != nil {
		t.Fatal(err)
	}
	profile := &config.StackProfile{
		Stack: config.StackSettings{Name: "mullvad-home", KillSwitch: true, AllowLocalLAN: true},
		Outer: config.TunnelSettings{Interface: "tint-out"},
		Inner: config.TunnelSettings{Interface: "tint-in", DNSDomains: []string{"home.arpa"}},
	}
	plan, err := planner.Build(profile, outerCfg, innerCfg)
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

func TestEngine_UpStatusDownHappyPath(t *testing.T) {
	wg := newFakeWG()
	wg.handshakes["tint-out"] = time.Now()
	wg.handshakes["tint-in"] = time.Now()
	nl := newFakeNetlink()
	fw := &fakeFirewall{}
	dns := newFakeDNS()
	sys := &fakeSysctl{val: 0}
	res := &fakeResolver{}

	eng := &Engine{
		WG:       wg,
		Netlink:  nl,
		Firewall: fw,
		DNS:      dns,
		Sysctl:   sys,
		Resolver: res,
		State:    NewStateStore(t.TempDir()),
	}

	plan := buildTestPlan(t)
	st, err := eng.Up(context.Background(), plan, UpOptions{WaitForHandshake: true, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("Up failed: %v", err)
	}
	if st.StackName != "mullvad-home" {
		t.Fatalf("unexpected stack name: %s", st.StackName)
	}
	if sys.val != 1 {
		t.Fatalf("expected src_valid_mark enabled to 1, got %d", sys.val)
	}
	if !fw.applied {
		t.Fatalf("expected firewall to be applied")
	}
	if len(res.viaDNSCalledWith) != 1 || res.viaDNSCalledWith[0] != netip.MustParseAddr("10.64.0.1") {
		t.Fatalf("expected inner hostname resolved via outer DNS 10.64.0.1, got %v", res.viaDNSCalledWith)
	}
	if nl.links["tint-out"] != 1420 || nl.links["tint-in"] != 1340 {
		t.Fatalf("unexpected MTUs: %+v", nl.links)
	}

	status, err := eng.Status(context.Background())
	if err != nil || !status.Active || status.Outer.WG == nil || status.Inner.WG == nil {
		t.Fatalf("unexpected Status: %+v (err=%v)", status, err)
	}

	if err := eng.Down(context.Background(), false, nil); err != nil {
		t.Fatalf("Down failed: %v", err)
	}
	if len(nl.links) != 0 || len(nl.rules) != 0 || fw.applied || len(dns.configured) != 0 {
		t.Fatalf("incomplete cleanup after Down: links=%v rules=%d fw=%v dns=%v", nl.links, len(nl.rules), fw.applied, dns.configured)
	}
	if sys.val != 0 {
		t.Fatalf("expected src_valid_mark restored to 0, got %d", sys.val)
	}
}

func TestEngine_RollbackOnInnerFailure(t *testing.T) {
	wg := newFakeWG()
	wg.failOn = "tint-in"
	nl := newFakeNetlink()
	fw := &fakeFirewall{}
	dns := newFakeDNS()
	sys := &fakeSysctl{val: 0}
	res := &fakeResolver{}

	eng := &Engine{
		WG:       wg,
		Netlink:  nl,
		Firewall: fw,
		DNS:      dns,
		Sysctl:   sys,
		Resolver: res,
		State:    NewStateStore(t.TempDir()),
	}

	plan := buildTestPlan(t)
	if _, err := eng.Up(context.Background(), plan, UpOptions{}); err == nil {
		t.Fatalf("expected Up to fail on tint-in configure")
	}

	// Verify EVERYTHING created before tint-in was rolled back cleanly!
	if len(nl.links) != 0 {
		t.Fatalf("rollback left links behind: %v", nl.links)
	}
	if len(nl.rules) != 0 {
		t.Fatalf("rollback left rules behind: %v", nl.rules)
	}
	if fw.applied {
		t.Fatalf("rollback left nftables table applied")
	}
	if len(dns.configured) != 0 {
		t.Fatalf("rollback left DNS configured: %v", dns.configured)
	}
	if sys.val != 0 {
		t.Fatalf("rollback failed to restore src_valid_mark to 0, got %d", sys.val)
	}
	if st, _ := eng.State.Load(); st != nil {
		t.Fatalf("state file should not exist after failed Up")
	}
}
