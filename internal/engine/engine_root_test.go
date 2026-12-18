package engine

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/haydenkz/tint/internal/netops"
	"github.com/haydenkz/tint/internal/planner"
)

// TestRoot_HandshakeTimeoutRollsBackKernelState drives Up against the real kernel
// (run inside `unshare -Urn`) with unreachable peers and checks that the timeout
// leaves no interface, rule, nft table, sysctl change or state file behind.
func TestRoot_HandshakeTimeoutRollsBackKernelState(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root/CAP_NET_ADMIN (run inside an unprivileged user+net namespace)")
	}
	wg, err := netops.NewKernelWGClient()
	if err != nil {
		t.Skipf("wgctrl unavailable: %v", err)
	}
	defer wg.Close()
	fw := netops.NewNFTFirewallClient()
	if !fw.Available() {
		t.Skip("nft not installed")
	}
	nl := netops.NewLinuxNetlinkClient()
	sys := netops.NewProcSysctlClient()
	prev, err := sys.GetInt(netops.SysctlSrcValidMark)
	if err != nil {
		t.Skipf("sysctl unreadable: %v", err)
	}

	eng := &Engine{
		WG:       wg,
		Netlink:  nl,
		Firewall: fw,
		DNS:      newFakeDNS(), // systemd-resolved is not reachable in the sandbox
		Sysctl:   sys,
		Resolver: &fakeResolver{},
		State:    NewStateStore(t.TempDir()),
	}
	plan := buildTestPlan(t)

	_, err = eng.Up(context.Background(), plan, UpOptions{WaitForHandshake: true, Timeout: 300 * time.Millisecond})
	if !errors.Is(err, ErrHandshakeTimeout) {
		t.Fatalf("want ErrHandshakeTimeout, got %v", err)
	}
	for _, iface := range []string{plan.Outer.Interface, plan.Inner.Interface} {
		if ok, _ := nl.LinkExists(iface); ok {
			t.Errorf("%s left behind", iface)
		}
	}
	if rules, err := nl.ListRulesByPriorityRange(planner.PrioRangeMin, planner.PrioRangeMax); err != nil || len(rules) != 0 {
		t.Errorf("rules left behind: %+v (err=%v)", rules, err)
	}
	if out, err := exec.Command("nft", "list", "table", "inet", "tintvpn").CombinedOutput(); err == nil {
		t.Errorf("nft table left behind:\n%s", out)
	}
	if v, _ := sys.GetInt(netops.SysctlSrcValidMark); v != prev {
		t.Errorf("src_valid_mark not restored: %d != %d", v, prev)
	}
	if st, _ := eng.State.Load(); st != nil {
		t.Errorf("state file left behind")
	}
}
