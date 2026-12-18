//go:build integration

// Package integration runs TintVPN's engine against real kernel WireGuard, policy
// routing and nftables inside throwaway network namespaces. Nothing on the host's own
// network is touched. See README ("Testing") for how to run it with or without root.
package integration

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/haydenkz/tint/internal/config"
	"github.com/haydenkz/tint/internal/engine"
)

// The home LAN must be reachable through the nested tunnel, the provider must never
// see an inner WireGuard packet outside the outer tunnel, and Down must remove
// everything. outer-srv refuses to forward from the physical link, so reaching the
// home LAN at all proves the nesting.
func TestNetNS_NestedWireGuardEndToEnd(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	tp := newTopology(t, "e2e", topoOpts{strictForward: true})
	plan := tp.plan(stackOpts{killSwitch: true, allowLAN: false})

	tp.inNS(tp.cli, func() {
		eng, err := tp.up(plan, 8*time.Second)
		if err != nil {
			t.Fatalf("Up: %v", err)
		}
		logRun(t, "ip", "rule", "show")

		if !ping("-c", "2", "-W", "2", homeLANHost) {
			t.Errorf("home LAN not reachable through the nested tunnel")
		}
		// 1340 (inner MTU) - 28 bytes of IP+ICMP header, don't-fragment set.
		if !ping("-c", "1", "-W", "2", "-M", "do", "-s", "1312", homeLANHost) {
			t.Errorf("full-size packet does not fit the clamped inner MTU")
		}
		if !ping("-c", "2", "-W", "2", internetIP) {
			t.Errorf("internet not reachable through the outer tunnel")
		}
		// Kill-switch on, local LAN off: a LAN neighbour must be unreachable directly.
		if out := logRun(t, "ip", "route", "get", lanNeighbour); !strings.Contains(out, config.DefaultOuterInterface) {
			t.Errorf("allow_local_lan=false but a LAN address is not routed into the outer tunnel: %q", out)
		}

		st, err := eng.Status(context.Background())
		if err != nil || !st.Active || st.Outer.WG == nil || st.Inner.WG == nil {
			t.Fatalf("Status: %+v (err=%v)", st, err)
		}
		if st.Outer.WG.Peers[0].LastHandshakeTime.IsZero() || st.Inner.WG.Peers[0].LastHandshakeTime.IsZero() {
			t.Errorf("expected live handshakes on both tunnels")
		}

		if err := eng.Down(context.Background(), false, nil); err != nil {
			t.Fatalf("Down: %v", err)
		}
		tp.assertNothingLeft()
	})
	if n := tp.counter("inner_wg_unnested"); n != 0 {
		t.Errorf("%d inner WireGuard packets were seen un-nested on the physical link", n)
	}
}

// The headline guarantee: remove the outer tunnel underneath a live inner tunnel on a
// network where a direct path to the home server physically works. No inner packet may
// reach the wire, with both guards and with the policy-routing guard alone.
func TestNetNS_InnerNeverLeaksWhenOuterRemoved(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	tp := newTopology(t, "leak", topoOpts{})
	plan := tp.plan(stackOpts{killSwitch: false, allowLAN: true})

	tp.inNS(tp.cli, func() {
		eng, err := tp.up(plan, 8*time.Second)
		if err != nil {
			t.Fatalf("Up: %v", err)
		}
		if !ping("-c", "2", "-W", "2", homeLANHost) {
			t.Fatalf("home LAN not reachable before the experiment")
		}
		c0 := tp.counter("inner_wg_unnested")

		mustRun(t, "ip", "link", "del", config.DefaultOuterInterface)
		ping("-c", "3", "-W", "1", homeLANHost)
		c1 := tp.counter("inner_wg_unnested")
		if c1 != c0 {
			t.Errorf("LEAK with both guards active: %d inner WireGuard packets left via the physical NIC", c1-c0)
		}

		mustRun(t, "nft", "delete", "table", "inet", "tintvpn")
		ping("-c", "3", "-W", "1", homeLANHost)
		c2 := tp.counter("inner_wg_unnested")
		if c2 != c1 {
			t.Errorf("LEAK with only the blackhole rule: %d packets", c2-c1)
		}

		// Prove the detector works: drop the routing guard too, and packets must show up.
		mustRun(t, "ip", "rule", "del", "priority", "10200")
		mustRun(t, "ip", "rule", "del", "priority", "10210")
		ping("-c", "3", "-W", "1", homeLANHost)
		if c3 := tp.counter("inner_wg_unnested"); c3 == c2 {
			t.Errorf("leak detector did not register a deliberate leak; the results above prove nothing")
		}
		_ = eng.Down(context.Background(), true, nil)
	})
}

// An IPv4-only outer config on a dual-stack network must not let IPv6 leave in the
// clear, kill-switch or not, and the planner must say so. The local LAN stays usable.
func TestNetNS_UncarriedFamilyIsBlocked(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	tp := newTopology(t, "fam", topoOpts{ipv6: true})

	for _, killSwitch := range []bool{false, true} {
		plan := tp.plan(stackOpts{outerAllowed: "0.0.0.0/0", killSwitch: killSwitch, allowLAN: true})
		warned := false
		for _, w := range plan.Warnings {
			if strings.Contains(w, "IPv6") {
				warned = true
			}
		}
		if !warned {
			t.Errorf("kill-switch=%v: planner did not warn that IPv6 is not carried by the outer tunnel", killSwitch)
		}
		tp.inNS(tp.cli, func() {
			eng, err := tp.up(plan, 8*time.Second)
			if err != nil {
				t.Fatalf("kill-switch=%v: Up: %v", killSwitch, err)
			}
			logRun(t, "ip", "-6", "rule", "show")
			logRun(t, "ip", "-6", "route", "get", internetIP6)
			before := tp.counter("v6_cleartext")
			reached := ping("-6", "-c", "2", "-W", "1", internetIP6)
			if leaked := tp.counter("v6_cleartext") - before; leaked != 0 || reached {
				t.Errorf("kill-switch=%v: IPv6 LEAK: %d packets left the physical NIC in the clear (ping ok=%v)", killSwitch, leaked, reached)
			}
			// With the kill-switch on, only private/link-local ranges count as "LAN",
			// so the globally addressed on-link neighbour is checked without it.
			if !killSwitch && !ping("-6", "-c", "2", "-W", "2", outerSrvIP6) {
				t.Errorf("allow_local_lan=true but an on-link IPv6 neighbour is unreachable")
			}
			if !killSwitch && !ping("-c", "2", "-W", "2", outerSrvIP) {
				t.Errorf("allow_local_lan=true but an on-link IPv4 neighbour is unreachable")
			}
			if !ping("-c", "2", "-W", "2", internetIP) {
				t.Errorf("kill-switch=%v: IPv4 internet not reachable through the outer tunnel", killSwitch)
			}
			if err := eng.Down(context.Background(), false, nil); err != nil {
				t.Fatalf("Down: %v", err)
			}
			tp.assertNothingLeft()
		})
	}
}

// With the kill-switch on, the outer tunnel must still come up over an IPv6 endpoint,
// whether or not local-LAN access is allowed (neighbour discovery must not be dropped).
func TestNetNS_KillSwitchIPv6EndpointConnects(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	for _, allowLAN := range []bool{true, false} {
		tag := "v6lan"
		if !allowLAN {
			tag = "v6nolan"
		}
		tp := newTopology(t, tag, topoOpts{ipv6: true, strictForward: true})
		plan := tp.plan(stackOpts{
			outerEndpoint: "[" + outerSrvIP6 + "]:51820",
			outerAllowed:  "0.0.0.0/0, ::/0",
			killSwitch:    true,
			allowLAN:      allowLAN,
		})
		tp.inNS(tp.cli, func() {
			eng, err := tp.up(plan, 8*time.Second)
			if err != nil {
				logRun(t, "ip", "-6", "neigh", "show")
				t.Fatalf("allow_local_lan=%v: Up over an IPv6 endpoint: %v", allowLAN, err)
			}
			if !ping("-c", "2", "-W", "2", homeLANHost) {
				t.Errorf("allow_local_lan=%v: home LAN not reachable", allowLAN)
			}
			if err := eng.Down(context.Background(), false, nil); err != nil {
				t.Fatalf("Down: %v", err)
			}
		})
	}
}

// Double-hop (inner carries the default route) with a provider resolver that only
// exists inside the outer tunnel: it must stay reachable through the OUTER tunnel
// while everything else goes through the inner one.
func TestNetNS_DoubleHopOuterDNSPinned(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	tp := newTopology(t, "dns", topoOpts{})
	plan := tp.plan(stackOpts{outerDNS: outerDNSIP, innerAllowed: "0.0.0.0/0", allowLAN: true})

	tp.inNS(tp.cli, func() {
		eng, err := tp.up(plan, 8*time.Second)
		if err != nil {
			t.Fatalf("Up: %v", err)
		}
		logRun(t, "ip", "rule", "show")
		if out := logRun(t, "ip", "route", "get", outerDNSIP); !strings.Contains(out, config.DefaultOuterInterface) {
			t.Errorf("outer resolver %s is not routed via the outer tunnel: %q", outerDNSIP, out)
		}
		if !ping("-c", "2", "-W", "2", outerDNSIP) {
			t.Errorf("outer resolver %s unreachable in double-hop mode", outerDNSIP)
		}
		if out := logRun(t, "ip", "route", "get", "1.1.1.1"); !strings.Contains(out, config.DefaultInnerInterface) {
			t.Errorf("double-hop: general traffic is not routed via the inner tunnel: %q", out)
		}
		if err := eng.Down(context.Background(), false, nil); err != nil {
			t.Fatalf("Down: %v", err)
		}
		tp.assertNothingLeft()
	})
}

// Double-hop with allow_local_lan: hosts on the physical LAN stay directly reachable
// (the inner default route must not capture them), everything else goes inner.
func TestNetNS_DoubleHopAllowLocalLAN(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	tp := newTopology(t, "lan", topoOpts{})
	plan := tp.plan(stackOpts{innerAllowed: "0.0.0.0/0", killSwitch: true, allowLAN: true})

	tp.inNS(tp.cli, func() {
		eng, err := tp.up(plan, 8*time.Second)
		if err != nil {
			t.Fatalf("Up: %v", err)
		}
		if out := logRun(t, "ip", "rule", "show", "priority", "10300"); !strings.Contains(out, "suppress_prefixlength 0") {
			t.Errorf("rule 10300 lacks suppress_prefixlength 0 in the kernel: %q", out)
		}
		if out := logRun(t, "ip", "route", "get", lanNeighbour); !strings.Contains(out, "v-cli") {
			t.Errorf("allow_local_lan=true but LAN host %s is routed via a tunnel: %q", lanNeighbour, out)
		}
		if out := logRun(t, "ip", "route", "get", "1.1.1.1"); !strings.Contains(out, config.DefaultInnerInterface) {
			t.Errorf("double-hop: general traffic is not routed via the inner tunnel: %q", out)
		}
		if err := eng.Down(context.Background(), false, nil); err != nil {
			t.Fatalf("Down: %v", err)
		}
	})
}

// A dead outer endpoint must make Up fail and leave the host exactly as it was,
// instead of reporting success with the kill-switch holding the host offline.
func TestNetNS_UpRollsBackWithoutHandshake(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	tp := newTopology(t, "dead", topoOpts{})
	plan := tp.plan(stackOpts{outerEndpoint: deadEndpoint, killSwitch: true, allowLAN: false})

	tp.inNS(tp.cli, func() {
		_, err := tp.up(plan, 3*time.Second)
		if err == nil {
			t.Fatalf("Up reported success although the outer tunnel never handshook")
		}
		if !errors.Is(err, engine.ErrHandshakeTimeout) {
			t.Errorf("Up error does not wrap ErrHandshakeTimeout: %v", err)
		}
		tp.assertNothingLeft()
		if !ping("-c", "1", "-W", "2", internetIP) {
			t.Errorf("host is offline after a failed Up (rollback incomplete)")
		}
	})
}

// `down --force` without a state file must find custom-named interfaces and remove
// only what tint created, sparing a foreign rule inside the managed priority range.
func TestNetNS_ForceSweepCustomNamesSparesForeignRules(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	tp := newTopology(t, "force", topoOpts{})
	plan := tp.plan(stackOpts{killSwitch: true, allowLAN: true, outerIface: "wgx-out", innerIface: "wgx-in"})

	tp.inNS(tp.cli, func() {
		eng, err := tp.up(plan, 8*time.Second)
		if err != nil {
			t.Fatalf("Up: %v", err)
		}
		if err := os.Remove(filepath.Join(tp.stateDir, "state.json")); err != nil {
			t.Fatalf("remove state: %v", err)
		}
		mustRun(t, "ip", "rule", "add", "priority", "10350", "from", "all", "lookup", "123")

		if err := eng.Down(context.Background(), true, nil); err != nil {
			t.Fatalf("Down --force: %v", err)
		}
		rules := mustRun(t, "ip", "rule", "show")
		if !strings.Contains(rules, "10350:") {
			t.Errorf("force sweep deleted a rule tint did not create:\n%s", rules)
		}
		mustRun(t, "ip", "rule", "del", "priority", "10350")
		tp.assertNothingLeft("wgx-out", "wgx-in")
	})
}

// A stack brought up by a tint version that did not yet tag its rules (and that lost
// suppress_prefixlength on rule 10300) must still be torn down completely by Down.
func TestNetNS_DownRemovesRulesOfPreUpgradeStack(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	tp := newTopology(t, "legacy", topoOpts{})
	plan := tp.plan(stackOpts{killSwitch: true, allowLAN: true})

	tp.inNS(tp.cli, func() {
		eng, err := tp.up(plan, 8*time.Second)
		if err != nil {
			t.Fatalf("Up: %v", err)
		}
		// Re-create every managed rule the way the old version left it in the kernel.
		for _, fam := range []string{"-4", "-6"} {
			for _, line := range managedRuleRE.FindAllString(mustRun(t, "ip", fam, "rule", "show"), -1) {
				prio, rest, _ := strings.Cut(line, ":")
				var fields []string
				toks := strings.Fields(rest)
				for i := 0; i < len(toks); i++ {
					if toks[i] == "proto" || (prio == "10300" && toks[i] == "suppress_prefixlength") {
						i++ // skip the keyword and its value
						continue
					}
					fields = append(fields, toks[i])
				}
				mustRun(t, "ip", fam, "rule", "del", "priority", prio)
				mustRun(t, "ip", append([]string{fam, "rule", "add", "priority", prio}, fields...)...)
			}
			if out := mustRun(t, "ip", fam, "-d", "rule", "show"); strings.Contains(out, "proto 116") {
				t.Fatalf("simulation failed, tagged rules remain (%s):\n%s", fam, out)
			}
		}
		// ...and its state file, which has no rules_tagged marker.
		statePath := filepath.Join(tp.stateDir, "state.json")
		raw, err := os.ReadFile(statePath)
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		delete(doc, "rules_tagged")
		if raw, err = json.Marshal(doc); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(statePath, raw, 0o644); err != nil {
			t.Fatal(err)
		}

		if err := eng.Down(context.Background(), false, nil); err != nil {
			t.Fatalf("Down: %v", err)
		}
		tp.assertNothingLeft()
	})
}
