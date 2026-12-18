//go:build integration

package integration

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/haydenkz/tint/internal/config"
	"github.com/haydenkz/tint/internal/engine"
	"github.com/haydenkz/tint/internal/netops"
	"github.com/haydenkz/tint/internal/planner"
	"github.com/vishvananda/netns"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Addresses used by every scenario.
const (
	outerSrvIP    = "198.51.100.1"        // "Mullvad" endpoint on the client's physical LAN
	outerSrvIP6   = "2001:db8:1::1"       // same host over IPv6
	lanNeighbour  = "198.51.100.50"       // unused address on the client's physical LAN
	internetIP    = "192.0.2.100"         // "internet" host on outer-srv, off the client\'s LAN
	internetIP6   = "2001:db8:ffff::100"  // "internet" host over IPv6
	outerDNSIP    = "10.64.0.1"           // resolver that only exists inside the outer tunnel
	innerSrvIP    = "203.0.113.5"         // "home server" endpoint, behind outer-srv
	homeLANHost   = "192.168.50.10"       // host on the home LAN, behind inner-srv
	deadEndpoint  = "198.51.100.77:51820" // nothing listens here
	innerEndpoint = innerSrvIP + ":51821"
)

// managedRuleRE matches `ip rule` lines whose priority lies in tint's managed range.
var managedRuleRE = regexp.MustCompile(`(?m)^10[1-5]\d\d:.*$`)

// topology is three network namespaces:
//
//	client <-veth-> outer-srv ("VPN provider") <-veth-> inner-srv ("home server")
//
// The client can only reach inner-srv through outer-srv. outer-srv counts every inner
// WireGuard packet that arrives un-nested on the client-facing link, and (when
// strictForward is set) refuses to forward anything from that link, so the home LAN is
// reachable only if the inner tunnel really runs inside the outer one.
type topology struct {
	t                  *testing.T
	orig, cli, out, in netns.NsHandle
	outerClientKey     wgtypes.Key
	outerSrvKey        wgtypes.Key
	innerClientKey     wgtypes.Key
	innerSrvKey        wgtypes.Key
	stateDir           string
}

type topoOpts struct {
	ipv6          bool // dual-stack client LAN with an IPv6 "internet" host
	strictForward bool // outer-srv drops forwarding from the client-facing link
}

// stackOpts describes one client-side stack to plan.
type stackOpts struct {
	outerEndpoint string
	outerAllowed  string
	outerDNS      string
	innerAllowed  string
	killSwitch    bool
	allowLAN      bool
	outerIface    string
	innerIface    string
}

func run(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func mustRun(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := run(name, args...)
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
	return out
}

// logRun runs a command for its diagnostic output and returns it even on failure.
func logRun(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := run(name, args...)
	suffix := ""
	if err != nil {
		suffix = fmt.Sprintf("  [%v]", err)
	}
	t.Logf("$ %s %s%s\n%s", name, strings.Join(args, " "), suffix, out)
	return out
}

func mustNFT(t *testing.T, script string) {
	t.Helper()
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("nft: %v\n%s\n--- script ---\n%s", err, out, script)
	}
}

func mustWriteSysctl(t *testing.T, path, val string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(val+"\n"), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func ping(args ...string) bool {
	_, err := run("ping", args...)
	return err == nil
}

// noopDNS stands in for systemd-resolved, which is not reachable from a test namespace.
type noopDNS struct{}

func (noopDNS) ConfigureLink(string, []netip.Addr, []string, bool) error { return nil }
func (noopDNS) RevertLink(string) error                                  { return nil }
func (noopDNS) CompetingDefaultDNSLinks(...string) ([]string, error)     { return nil, nil }
func (noopDNS) Available() bool                                          { return true }

// inNS runs fn with the calling (locked) OS thread switched into namespace h.
func (tp *topology) inNS(h netns.NsHandle, fn func()) {
	prev, err := netns.Get()
	if err != nil {
		tp.t.Fatalf("get netns: %v", err)
	}
	defer prev.Close()
	if err := netns.Set(h); err != nil {
		tp.t.Fatalf("set netns: %v", err)
	}
	defer func() { _ = netns.Set(prev) }()
	fn()
}

// counter reads a named nftables counter on outer-srv.
func (tp *topology) counter(name string) int {
	n := -1
	tp.inNS(tp.out, func() {
		out := mustRun(tp.t, "nft", "list", "counter", "inet", "probe", name)
		m := regexp.MustCompile(`packets (\d+)`).FindStringSubmatch(out)
		if m == nil {
			tp.t.Fatalf("cannot parse counter %s: %s", name, out)
		}
		n, _ = strconv.Atoi(m[1])
	})
	return n
}

func wgServer(t *testing.T, iface string, mtu int, priv wgtypes.Key, port int, peerPub wgtypes.Key, allowed, addr string) {
	t.Helper()
	nl := netops.NewLinuxNetlinkClient()
	wg, err := netops.NewKernelWGClient()
	if err != nil {
		t.Fatal(err)
	}
	defer wg.Close()
	if err := nl.CreateWGLink(iface, mtu); err != nil {
		t.Fatal(err)
	}
	if err := wg.ConfigureDevice(iface, netops.WGDeviceConfig{
		PrivateKey: priv,
		ListenPort: port,
		Peers: []netops.WGPeerConfig{{
			PublicKey:  peerPub,
			AllowedIPs: []netip.Prefix{netip.MustParsePrefix(allowed)},
		}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := nl.AddAddress(iface, netip.MustParsePrefix(addr)); err != nil {
		t.Fatal(err)
	}
	if err := nl.SetLinkUp(iface); err != nil {
		t.Fatal(err)
	}
}

// newTopology builds the three namespaces. The caller must hold runtime.LockOSThread.
func newTopology(t *testing.T, tag string, o topoOpts) *topology {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("requires root or an unprivileged user namespace (see README: Testing)")
	}
	orig, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	tp := &topology{t: t, orig: orig, stateDir: filepath.Join(t.TempDir(), "run")}
	t.Cleanup(func() { _ = netns.Set(orig) })

	names := map[string]string{}
	mk := func(role string) netns.NsHandle {
		name := fmt.Sprintf("tint%d-%s-%s", os.Getpid(), tag, role)
		names[role] = name
		h, err := netns.NewNamed(name)
		if err != nil {
			t.Fatalf("create netns %s: %v", name, err)
		}
		t.Cleanup(func() {
			_ = h.Close()
			_ = netns.DeleteNamed(name)
		})
		return h
	}
	tp.cli, tp.out, tp.in = mk("cli"), mk("out"), mk("in")
	if err := netns.Set(orig); err != nil {
		t.Fatal(err)
	}

	for _, k := range []*wgtypes.Key{&tp.outerClientKey, &tp.outerSrvKey, &tp.innerClientKey, &tp.innerSrvKey} {
		if *k, err = wgtypes.GeneratePrivateKey(); err != nil {
			t.Fatal(err)
		}
	}

	a, b := "ta"+tag, "tb"+tag
	mustRun(t, "ip", "link", "add", a, "type", "veth", "peer", "name", b)
	mustRun(t, "ip", "link", "set", a, "netns", names["cli"], "name", "v-cli")
	mustRun(t, "ip", "link", "set", b, "netns", names["out"], "name", "v-out-cli")
	mustRun(t, "ip", "link", "add", a, "type", "veth", "peer", "name", b)
	mustRun(t, "ip", "link", "set", a, "netns", names["out"], "name", "v-out-in")
	mustRun(t, "ip", "link", "set", b, "netns", names["in"], "name", "v-in-out")

	tp.inNS(tp.out, func() {
		mustRun(t, "ip", "link", "set", "lo", "up")
		mustRun(t, "ip", "addr", "add", outerSrvIP+"/24", "dev", "v-out-cli")
		mustRun(t, "ip", "link", "set", "v-out-cli", "up")
		mustRun(t, "ip", "addr", "add", "203.0.113.1/24", "dev", "v-out-in")
		mustRun(t, "ip", "link", "set", "v-out-in", "up")
		mustRun(t, "ip", "addr", "add", internetIP+"/32", "dev", "lo")
		mustRun(t, "ip", "addr", "add", outerDNSIP+"/32", "dev", "lo")
		mustWriteSysctl(t, "/proc/sys/net/ipv4/ip_forward", "1")
		if o.ipv6 {
			mustRun(t, "ip", "-6", "addr", "add", outerSrvIP6+"/64", "dev", "v-out-cli", "nodad")
			mustRun(t, "ip", "-6", "addr", "add", internetIP6+"/128", "dev", "lo", "nodad")
		}
		wgServer(t, "wg-provider", 1420, tp.outerSrvKey, 51820, tp.outerClientKey.PublicKey(), "10.66.0.2/32", "10.66.0.1/24")
		forwardRule := ""
		if o.strictForward {
			forwardRule = `iifname "v-out-cli" counter drop`
		}
		mustNFT(t, fmt.Sprintf(`table ip nat {
	chain post {
		type nat hook postrouting priority srcnat; policy accept;
		oifname "v-out-in" masquerade
	}
}
table inet probe {
	counter inner_wg_unnested { packets 0 bytes 0 }
	counter v6_cleartext { packets 0 bytes 0 }
	chain pre {
		type filter hook prerouting priority raw; policy accept;
		iifname "v-out-cli" udp dport 51821 counter name "inner_wg_unnested"
		iifname "v-out-cli" ip6 daddr %s icmpv6 type echo-request counter name "v6_cleartext"
	}
	chain forwarding {
		type filter hook forward priority filter; policy accept;
		%s
	}
}
`, internetIP6, forwardRule))
	})

	tp.inNS(tp.in, func() {
		mustRun(t, "ip", "link", "set", "lo", "up")
		mustRun(t, "ip", "addr", "add", homeLANHost+"/32", "dev", "lo")
		mustRun(t, "ip", "addr", "add", innerSrvIP+"/24", "dev", "v-in-out")
		mustRun(t, "ip", "link", "set", "v-in-out", "up")
		mustRun(t, "ip", "route", "add", "default", "via", "203.0.113.1")
		wgServer(t, "wg-home", 1340, tp.innerSrvKey, 51821, tp.innerClientKey.PublicKey(), "10.200.0.2/32", "10.200.0.1/24")
	})

	tp.inNS(tp.cli, func() {
		mustRun(t, "ip", "link", "set", "lo", "up")
		mustRun(t, "ip", "addr", "add", "198.51.100.2/24", "dev", "v-cli")
		mustRun(t, "ip", "link", "set", "v-cli", "up")
		mustRun(t, "ip", "route", "add", "default", "via", outerSrvIP)
		// Strict reverse-path filtering, as on most distributions.
		mustWriteSysctl(t, "/proc/sys/net/ipv4/conf/all/rp_filter", "1")
		mustWriteSysctl(t, "/proc/sys/net/ipv4/conf/default/rp_filter", "1")
		if o.ipv6 {
			mustRun(t, "ip", "-6", "addr", "add", "2001:db8:1::2/64", "dev", "v-cli", "nodad")
			mustRun(t, "ip", "-6", "route", "add", "default", "via", outerSrvIP6, "dev", "v-cli")
		}
	})
	return tp
}

// plan compiles a client stack against this topology's keys.
func (tp *topology) plan(o stackOpts) *planner.StackPlan {
	tp.t.Helper()
	if o.outerEndpoint == "" {
		o.outerEndpoint = outerSrvIP + ":51820"
	}
	if o.outerAllowed == "" {
		o.outerAllowed = "0.0.0.0/0"
	}
	if o.innerAllowed == "" {
		o.innerAllowed = "192.168.50.0/24"
	}
	if o.outerIface == "" {
		o.outerIface = config.DefaultOuterInterface
	}
	if o.innerIface == "" {
		o.innerIface = config.DefaultInnerInterface
	}
	dnsLine := ""
	if o.outerDNS != "" {
		dnsLine = "DNS = " + o.outerDNS + "\n"
	}
	outerRaw := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.66.0.2/32\n%sMTU = 1420\n\n[Peer]\nPublicKey = %s\nAllowedIPs = %s\nEndpoint = %s\n",
		tp.outerClientKey.String(), dnsLine, tp.outerSrvKey.PublicKey().String(), o.outerAllowed, o.outerEndpoint)
	innerRaw := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.200.0.2/32\n\n[Peer]\nPublicKey = %s\nAllowedIPs = %s\nEndpoint = %s\n",
		tp.innerClientKey.String(), tp.innerSrvKey.PublicKey().String(), o.innerAllowed, innerEndpoint)
	outerCfg, err := config.ParseWGConfig(strings.NewReader(outerRaw))
	if err != nil {
		tp.t.Fatal(err)
	}
	innerCfg, err := config.ParseWGConfig(strings.NewReader(innerRaw))
	if err != nil {
		tp.t.Fatal(err)
	}
	profile := &config.StackProfile{
		Stack: config.StackSettings{Name: "e2e", KillSwitch: o.killSwitch, AllowLocalLAN: o.allowLAN},
		Outer: config.TunnelSettings{Interface: o.outerIface},
		Inner: config.TunnelSettings{Interface: o.innerIface},
	}
	p, err := planner.Build(profile, outerCfg, innerCfg)
	if err != nil {
		tp.t.Fatalf("planner.Build: %v", err)
	}
	tp.t.Logf("planner warnings: %q", p.Warnings)
	return p
}

// newEngine must be called inside the client namespace.
func (tp *topology) newEngine() *engine.Engine {
	tp.t.Helper()
	eng, err := engine.NewSystemEngine()
	if err != nil {
		tp.t.Fatal(err)
	}
	eng.State = engine.NewStateStore(tp.stateDir)
	eng.DNS = noopDNS{}
	tp.t.Cleanup(func() { _ = eng.Close() })
	return eng
}

// up must be called inside the client namespace.
func (tp *topology) up(plan *planner.StackPlan, timeout time.Duration) (*engine.Engine, error) {
	tp.t.Helper()
	eng := tp.newEngine()
	_, err := eng.Up(context.Background(), plan, engine.UpOptions{
		WaitForHandshake: true,
		Timeout:          timeout,
		Progress: func(ev engine.ProgressEvent) {
			tp.t.Logf("  [%s] %s", ev.Level, ev.Message)
		},
	})
	return eng, err
}

// assertNothingLeft checks, inside the client namespace, that no tint-managed kernel
// state or state file survives.
func (tp *topology) assertNothingLeft(ifaces ...string) {
	t := tp.t
	t.Helper()
	if len(ifaces) == 0 {
		ifaces = []string{config.DefaultOuterInterface, config.DefaultInnerInterface}
	}
	for _, fam := range []string{"-4", "-6"} {
		if left := managedRuleRE.FindAllString(mustRun(t, "ip", fam, "rule", "show"), -1); len(left) > 0 {
			t.Errorf("policy rules left behind (%s):\n%s", fam, strings.Join(left, "\n"))
		}
	}
	for _, table := range []string{strconv.Itoa(planner.OuterTable), strconv.Itoa(planner.InnerTable)} {
		for _, fam := range []string{"-4", "-6"} {
			if out, _ := run("ip", fam, "route", "show", "table", table); out != "" && !strings.Contains(out, "does not exist") {
				t.Errorf("routes left behind in table %s (%s):\n%s", table, fam, out)
			}
		}
	}
	if tables := mustRun(t, "nft", "list", "tables"); strings.Contains(tables, netops.NFTTableName) {
		t.Errorf("nftables table left behind:\n%s", tables)
	}
	links := mustRun(t, "ip", "-br", "link", "show")
	for _, iface := range ifaces {
		if regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(iface) + `\b`).MatchString(links) {
			t.Errorf("link %s left behind:\n%s", iface, links)
		}
	}
	if _, err := os.Stat(filepath.Join(tp.stateDir, "state.json")); err == nil {
		t.Errorf("state file left behind")
	}
}
