package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/haydenkz/tint/internal/config"
	"github.com/haydenkz/tint/internal/netops"
	"github.com/haydenkz/tint/internal/planner"
)

// ErrHandshakeTimeout is returned (wrapped) by Up when UpOptions.WaitForHandshake is
// set and a tunnel does not complete its WireGuard handshake in time. Up has rolled
// everything back by the time it returns this error.
var ErrHandshakeTimeout = errors.New("handshake timed out")

// defaultHandshakeTimeout applies when neither UpOptions.Timeout nor
// plan.HandshakeTimeout is positive, so a zero value never times out instantly.
const defaultHandshakeTimeout = 10 * time.Second

// handshakePollInterval is a variable so tests can poll faster.
var handshakePollInterval = 250 * time.Millisecond

// ProgressEvent is emitted during staged Up/Down operations for CLI/TUI streaming.
type ProgressEvent struct {
	Level   string // "info", "ok", "warn", "err"
	Message string
}

// ProgressFunc receives live progress updates during Up/Down.
type ProgressFunc func(ProgressEvent)

// UpOptions tunes Up behavior.
type UpOptions struct {
	WaitForHandshake bool
	Timeout          time.Duration
	Progress         ProgressFunc
}

// TunnelLiveStatus combines persisted state metadata with live kernel telemetry.
type TunnelLiveStatus struct {
	State      TunnelState            `json:"state"`
	LinkUp     bool                   `json:"link_up"`
	WG         *netops.WGDeviceStatus `json:"wg,omitempty"`
	StatsError string                 `json:"stats_error,omitempty"`
}

// StackStatus is returned by Engine.Status.
type StackStatus struct {
	Active        bool             `json:"active"`
	StackName     string           `json:"stack_name,omitempty"`
	StartedAt     time.Time        `json:"started_at,omitempty"`
	DoubleHop     bool             `json:"double_hop"`
	KillSwitch    bool             `json:"kill_switch"`
	AllowLocalLAN bool             `json:"allow_local_lan"`
	Outer         TunnelLiveStatus `json:"outer"`
	Inner         TunnelLiveStatus `json:"inner"`
}

// CheckItem represents a single host diagnostic check.
type CheckItem struct {
	Name    string
	Status  string // "ok", "warn", "fail"
	Details string
}

// Engine orchestrates staged nested WireGuard tunnel lifecycle.
type Engine struct {
	WG       netops.WGClient
	Netlink  netops.NetlinkClient
	Firewall netops.FirewallClient
	DNS      netops.DNSClient
	Sysctl   netops.SysctlClient
	Resolver netops.EndpointResolver
	State    *StateStore
}

// NewSystemEngine constructs an Engine wired to live Linux kernel backends.
func NewSystemEngine() (*Engine, error) {
	wg, err := netops.NewKernelWGClient()
	if err != nil {
		return nil, err
	}
	return &Engine{
		WG:       wg,
		Netlink:  netops.NewLinuxNetlinkClient(),
		Firewall: netops.NewNFTFirewallClient(),
		DNS:      netops.NewResolvectlDNSClient(),
		Sysctl:   netops.NewProcSysctlClient(),
		Resolver: NewNetEndpointResolver(),
		State:    NewStateStore(DefaultStateDir),
	}, nil
}

// Close releases underlying netlink sockets.
func (e *Engine) Close() error {
	if e.WG != nil {
		return e.WG.Close()
	}
	return nil
}

func emit(fn ProgressFunc, level, format string, args ...any) {
	if fn != nil {
		fn(ProgressEvent{Level: level, Message: fmt.Sprintf(format, args...)})
	}
}

// Up executes the staged WireGuard-in-WireGuard bring-up with full LIFO rollback on error.
func (e *Engine) Up(ctx context.Context, plan *planner.StackPlan, opts UpOptions) (_ *RuntimeState, retErr error) {
	unlock, err := e.State.Lock()
	if err != nil {
		return nil, err
	}
	defer unlock()

	existing, err := e.State.Load()
	if err != nil {
		return nil, fmt.Errorf("%w — run 'tint down --force' to clean up", err)
	}
	if existing != nil {
		return nil, fmt.Errorf("stack %q is already active (interfaces %s, %s) — run 'tint down' first",
			existing.StackName, existing.Outer.Interface, existing.Inner.Interface)
	}

	// Preflight: everything below must hold before the host is touched, so a missing
	// dependency fails here instead of halfway through and forcing a rollback.
	if e.WG == nil || e.Netlink == nil || e.Firewall == nil || e.Sysctl == nil || e.Resolver == nil {
		return nil, fmt.Errorf("engine is not fully initialised (WireGuard/netlink control requires root)")
	}
	if !e.Firewall.Available() {
		return nil, fmt.Errorf("nft binary not found — install nftables for inner anti-leak and rp_filter support")
	}
	if len(plan.Outer.DNS) > 0 || len(plan.Inner.DNS) > 0 {
		if e.DNS == nil || !e.DNS.Available() {
			return nil, fmt.Errorf("this stack sets DNS servers (outer: [%s], inner: [%s]) but systemd-resolved (resolvectl) is not available — "+
				"install/enable systemd-resolved, or remove DNS from the tunnel configs",
				joinAddrs(plan.Outer.DNS), joinAddrs(plan.Inner.DNS))
		}
		if _, err := e.DNS.CompetingDefaultDNSLinks(); err != nil {
			return nil, fmt.Errorf("this stack sets DNS servers (outer: [%s], inner: [%s]) but systemd-resolved is not responding (%w) — "+
				"start/enable systemd-resolved, or remove DNS from the tunnel configs",
				joinAddrs(plan.Outer.DNS), joinAddrs(plan.Inner.DNS), err)
		}
	}

	// Ensure interfaces don't already exist on the host.
	for _, iface := range []string{plan.Outer.Interface, plan.Inner.Interface} {
		exists, err := e.Netlink.LinkExists(iface)
		if err != nil {
			return nil, fmt.Errorf("check interface %q: %w", iface, err)
		}
		if exists {
			return nil, fmt.Errorf("interface %q already exists — run 'tint down --force' to clean up stale interfaces", iface)
		}
	}

	// LIFO rollback stack executed if any setup step fails (including a handshake
	// timeout or context cancellation while waiting).
	type rollbackStep struct {
		desc string
		fn   func() error
	}
	var rollbacks []rollbackStep
	addRollback := func(desc string, fn func() error) {
		rollbacks = append(rollbacks, rollbackStep{desc: desc, fn: fn})
	}
	succeeded := false
	defer func() {
		if succeeded {
			return
		}
		emit(opts.Progress, "warn", "Rolling back partial setup...")
		var rbErrs []error
		for i := len(rollbacks) - 1; i >= 0; i-- {
			if err := rollbacks[i].fn(); err != nil {
				emit(opts.Progress, "err", "Rollback step failed: %s: %v", rollbacks[i].desc, err)
				rbErrs = append(rbErrs, fmt.Errorf("%s: %w", rollbacks[i].desc, err))
			}
		}
		if len(rbErrs) > 0 {
			emit(opts.Progress, "err", "Rollback incomplete — run 'tint down --force' to remove leftovers")
			retErr = errors.Join(retErr, fmt.Errorf("rollback incomplete (run 'tint down --force'): %w", errors.Join(rbErrs...)))
		}
	}()

	// Step 1: Resolve OUTER peer endpoints via system DNS before altering routing.
	emit(opts.Progress, "info", "Resolving outer endpoint(s)...")
	outerPeers, outerUDPEndpoints, outerPrimaryIP, err := e.resolvePeers(ctx, plan.Outer, nil)
	if err != nil {
		return nil, fmt.Errorf("outer endpoint resolution: %w", err)
	}
	emit(opts.Progress, "ok", "Outer endpoint resolved: %s", outerPrimaryIP)

	// Step 2: Ensure net.ipv4.conf.all.src_valid_mark = 1 for strict rp_filter=1 compatibility.
	prevSrcValidMark, err := e.Sysctl.GetInt(netops.SysctlSrcValidMark)
	changedSrcValidMark := false
	if err == nil && prevSrcValidMark != 1 {
		emit(opts.Progress, "info", "Enabling %s=1 for strict rp_filter compatibility", netops.SysctlSrcValidMark)
		if err := e.Sysctl.SetInt(netops.SysctlSrcValidMark, 1); err != nil {
			return nil, err
		}
		changedSrcValidMark = true
		addRollback("restore "+netops.SysctlSrcValidMark, func() error {
			return e.Sysctl.SetInt(netops.SysctlSrcValidMark, prevSrcValidMark)
		})
	}

	// Step 3: Create and configure OUTER WireGuard interface + routes.
	emit(opts.Progress, "info", "Creating outer tunnel %s (MTU %d, fwmark 0x%08x)...",
		plan.Outer.Interface, plan.Outer.MTU, plan.Outer.FwMark)
	if err := e.bringUpInterface(plan.Outer, outerPeers); err != nil {
		return nil, fmt.Errorf("bring up outer %s: %w", plan.Outer.Interface, err)
	}
	addRollback("remove outer tunnel "+plan.Outer.Interface, func() error {
		return errors.Join(e.Netlink.FlushTable(plan.Outer.Table), e.Netlink.DeleteLink(plan.Outer.Interface))
	})

	// Step 4: Install OUTER policy routing rules (including inner fwmark -> outer table + blackhole).
	var installedRules []planner.RuleSpec
	emit(opts.Progress, "info", "Installing outer & inner anti-leak policy routing rules...")
	for _, r := range plan.Rules {
		if r.Stage != "outer" {
			continue
		}
		if err := e.Netlink.AddRule(r); err != nil {
			return nil, fmt.Errorf("install outer rule: %w", err)
		}
		ruleCopy := r
		installedRules = append(installedRules, ruleCopy)
		addRollback(fmt.Sprintf("delete rule prio %d (IPv%d)", ruleCopy.Priority, ruleCopy.Family), func() error {
			return e.Netlink.DelRule(ruleCopy)
		})
	}

	// Step 5: Load atomic nftables inet tintvpn table (conntrack mark restore + inner anti-leak + optional kill-switch).
	emit(opts.Progress, "info", "Applying nftables table inet tintvpn (anti-leak=ON, kill-switch=%v)...", plan.KillSwitch)
	fwCfg := netops.FirewallConfig{
		OuterInterface: plan.Outer.Interface,
		InnerInterface: plan.Inner.Interface,
		OuterMark:      plan.Outer.FwMark,
		InnerMark:      plan.Inner.FwMark,
		OuterEndpoints: outerUDPEndpoints,
		KillSwitch:     plan.KillSwitch,
		AllowLocalLAN:  plan.AllowLocalLAN,
	}
	if err := e.Firewall.Apply(fwCfg); err != nil {
		return nil, fmt.Errorf("apply nftables: %w", err)
	}
	addRollback("remove nftables table", e.Firewall.Remove)

	// Step 6: Configure outer DNS via systemd-resolved (if configured).
	if len(plan.Outer.DNS) > 0 {
		emit(opts.Progress, "info", "Configuring outer DNS on %s (%s)...", plan.Outer.Interface, joinAddrs(plan.Outer.DNS))
		if err := e.DNS.ConfigureLink(plan.Outer.Interface, plan.Outer.DNS, plan.Outer.DNSDomains, plan.Outer.DefaultDNSRoute); err != nil {
			return nil, fmt.Errorf("configure outer DNS: %w", err)
		}
		addRollback("revert DNS on "+plan.Outer.Interface, func() error {
			return e.DNS.RevertLink(plan.Outer.Interface)
		})
	}

	// Step 7: Resolve INNER peer endpoints THROUGH the outer tunnel (using outer DNS).
	emit(opts.Progress, "info", "Resolving inner endpoint(s) via outer tunnel...")
	innerPeers, _, innerPrimaryIP, err := e.resolvePeers(ctx, plan.Inner, plan.Outer.DNS)
	if err != nil {
		return nil, fmt.Errorf("inner endpoint resolution via outer tunnel: %w", err)
	}
	// Verify resolved inner endpoint IP is covered by outer AllowedIPs.
	for _, p := range innerPeers {
		if p.Endpoint == nil {
			continue
		}
		if addr, ok := netip.AddrFromSlice(p.Endpoint.IP); ok {
			addr = addr.Unmap()
			if !plan.Outer.WG.CoversAddr(addr) {
				return nil, fmt.Errorf("resolved inner endpoint %s is not covered by outer AllowedIPs", addr)
			}
		}
	}
	emit(opts.Progress, "ok", "Inner endpoint resolved via outer: %s", innerPrimaryIP)

	// Step 8: Create and configure INNER WireGuard interface + routes.
	emit(opts.Progress, "info", "Creating inner tunnel %s (MTU %d, fwmark 0x%08x)...",
		plan.Inner.Interface, plan.Inner.MTU, plan.Inner.FwMark)
	if err := e.bringUpInterface(plan.Inner, innerPeers); err != nil {
		return nil, fmt.Errorf("bring up inner %s: %w", plan.Inner.Interface, err)
	}
	addRollback("remove inner tunnel "+plan.Inner.Interface, func() error {
		return errors.Join(e.Netlink.FlushTable(plan.Inner.Table), e.Netlink.DeleteLink(plan.Inner.Interface))
	})

	// Step 9: Install INNER policy routing rules.
	emit(opts.Progress, "info", "Installing inner split-tunnel policy routing rules...")
	for _, r := range plan.Rules {
		if r.Stage != "inner" {
			continue
		}
		if err := e.Netlink.AddRule(r); err != nil {
			return nil, fmt.Errorf("install inner rule: %w", err)
		}
		ruleCopy := r
		installedRules = append(installedRules, ruleCopy)
		addRollback(fmt.Sprintf("delete rule prio %d (IPv%d)", ruleCopy.Priority, ruleCopy.Family), func() error {
			return e.Netlink.DelRule(ruleCopy)
		})
	}

	// Step 10: Configure inner split DNS via systemd-resolved (if configured).
	if len(plan.Inner.DNS) > 0 {
		emit(opts.Progress, "info", "Configuring inner split DNS on %s (%s -> %s)...",
			plan.Inner.Interface, joinAddrs(plan.Inner.DNS), strings.Join(plan.Inner.DNSDomains, " "))
		if err := e.DNS.ConfigureLink(plan.Inner.Interface, plan.Inner.DNS, plan.Inner.DNSDomains, plan.Inner.DefaultDNSRoute); err != nil {
			return nil, fmt.Errorf("configure inner DNS: %w", err)
		}
		addRollback("revert DNS on "+plan.Inner.Interface, func() error {
			return e.DNS.RevertLink(plan.Inner.Interface)
		})
	}

	// Step 11: Assemble runtime state (non-sensitive metadata only).
	st := &RuntimeState{
		StackName:     plan.StackName,
		StartedAt:     time.Now().UTC(),
		DoubleHop:     plan.DoubleHop,
		KillSwitch:    plan.KillSwitch,
		AllowLocalLAN: plan.AllowLocalLAN,
		Outer: TunnelState{
			Interface:       plan.Outer.Interface,
			ConfigPath:      plan.Outer.ConfigPath,
			Endpoint:        plan.Outer.WG.PrimaryEndpoint(),
			ResolvedIP:      outerPrimaryIP,
			Addresses:       prefixesToStrings(plan.Outer.WG.Interface.Addresses),
			MTU:             plan.Outer.MTU,
			FwMark:          plan.Outer.FwMark,
			Table:           plan.Outer.Table,
			Routes:          prefixesToStrings(plan.Outer.Routes),
			DNS:             addrsToStrings(plan.Outer.DNS),
			DNSDomains:      plan.Outer.DNSDomains,
			DefaultDNSRoute: plan.Outer.DefaultDNSRoute,
		},
		Inner: TunnelState{
			Interface:       plan.Inner.Interface,
			ConfigPath:      plan.Inner.ConfigPath,
			Endpoint:        plan.Inner.WG.PrimaryEndpoint(),
			ResolvedIP:      innerPrimaryIP,
			Addresses:       prefixesToStrings(plan.Inner.WG.Interface.Addresses),
			MTU:             plan.Inner.MTU,
			FwMark:          plan.Inner.FwMark,
			Table:           plan.Inner.Table,
			Routes:          prefixesToStrings(plan.Inner.Routes),
			DNS:             addrsToStrings(plan.Inner.DNS),
			DNSDomains:      plan.Inner.DNSDomains,
			DefaultDNSRoute: plan.Inner.DefaultDNSRoute,
		},
		Rules:                installedRules,
		RulesTagged:          true,
		PrevSrcValidMark:     prevSrcValidMark,
		ChangedSrcValidMark:  changedSrcValidMark,
		FirewallTableApplied: true,
	}

	emit(opts.Progress, "ok", "Tunnels configured (%s -> %s)", plan.Inner.Interface, plan.Outer.Interface)

	// Step 12: Optionally wait for both handshakes. A failure here rolls everything
	// back: with the kill-switch on, a half-working stack would leave the host offline
	// while reporting success.
	if opts.WaitForHandshake {
		timeout := opts.Timeout
		if timeout <= 0 {
			timeout = plan.HandshakeTimeout
		}
		if timeout <= 0 {
			timeout = defaultHandshakeTimeout
		}
		if err := e.waitForHandshakes(ctx, st, timeout, opts.Progress); err != nil {
			return nil, err
		}
	}

	// Step 13: Persist runtime state only once the stack is fully up.
	if err := e.State.Save(st); err != nil {
		return nil, fmt.Errorf("save runtime state: %w", err)
	}
	succeeded = true
	return st, nil
}

func (e *Engine) bringUpInterface(tp planner.TunnelPlan, peers []netops.WGPeerConfig) error {
	if err := e.Netlink.CreateWGLink(tp.Interface, tp.MTU); err != nil {
		return err
	}
	// cleanup undoes this function's own partial work; its failures are surfaced
	// alongside the original error instead of being dropped.
	cleanup := func(err error, flush bool) error {
		var cerrs []error
		if flush {
			if ferr := e.Netlink.FlushTable(tp.Table); ferr != nil {
				cerrs = append(cerrs, fmt.Errorf("cleanup: flush table %d: %w", tp.Table, ferr))
			}
		}
		if derr := e.Netlink.DeleteLink(tp.Interface); derr != nil {
			cerrs = append(cerrs, fmt.Errorf("cleanup: delete link %s: %w", tp.Interface, derr))
		}
		return errors.Join(append([]error{err}, cerrs...)...)
	}
	if err := e.WG.ConfigureDevice(tp.Interface, netops.WGDeviceConfig{
		PrivateKey:   tp.WG.Interface.PrivateKey,
		ListenPort:   tp.WG.Interface.ListenPort,
		FirewallMark: int(tp.FwMark),
		Peers:        peers,
	}); err != nil {
		return cleanup(err, false)
	}
	for _, addr := range tp.WG.Interface.Addresses {
		if err := e.Netlink.AddAddress(tp.Interface, addr); err != nil {
			return cleanup(err, false)
		}
	}
	if err := e.Netlink.SetLinkUp(tp.Interface); err != nil {
		return cleanup(err, false)
	}
	for _, dst := range tp.Routes {
		if err := e.Netlink.AddRoute(tp.Interface, dst, tp.Table); err != nil {
			return cleanup(err, true)
		}
	}
	return nil
}

func (e *Engine) resolvePeers(ctx context.Context, tp planner.TunnelPlan, viaDNS []netip.Addr) ([]netops.WGPeerConfig, []net.UDPAddr, string, error) {
	preferV4 := tp.WG.HasIPv4Address() || !tp.WG.HasIPv6Address()
	peers := make([]netops.WGPeerConfig, 0, len(tp.WG.Peers))
	var endpoints []net.UDPAddr
	primaryIP := ""

	for _, p := range tp.WG.Peers {
		var ep *net.UDPAddr
		if p.EndpointHost != "" {
			var ip netip.Addr
			var err error
			if tp.Role == "inner" {
				ip, err = e.Resolver.ResolveViaDNS(ctx, p.EndpointHost, viaDNS, preferV4)
			} else {
				ip, err = e.Resolver.ResolveSystem(ctx, p.EndpointHost, preferV4)
			}
			if err != nil {
				return nil, nil, "", err
			}
			ep = &net.UDPAddr{
				IP:   net.IP(ip.AsSlice()),
				Port: p.EndpointPort,
			}
			endpoints = append(endpoints, *ep)
			if primaryIP == "" {
				primaryIP = ep.String()
			}
		}
		peers = append(peers, netops.WGPeerConfig{
			PublicKey:           p.PublicKey,
			PresharedKey:        p.PresharedKey,
			Endpoint:            ep,
			AllowedIPs:          p.AllowedIPs,
			PersistentKeepalive: time.Duration(p.PersistentKeepalive) * time.Second,
		})
	}
	return peers, endpoints, primaryIP, nil
}

func (e *Engine) waitForHandshakes(ctx context.Context, st *RuntimeState, timeout time.Duration, progress ProgressFunc) error {
	emit(progress, "info", "Waiting up to %s for outer & inner handshakes...", timeout)
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	ticker := time.NewTicker(handshakePollInterval)
	defer ticker.Stop()

	outerDone := false
	innerDone := false
	var outerErr, innerErr error

	check := func() bool {
		if !outerDone {
			dev, err := e.WG.DeviceStatus(st.Outer.Interface)
			outerErr = err
			if err == nil && hasHandshake(dev) {
				outerDone = true
				emit(progress, "ok", "Outer (%s) handshake established", st.Outer.Interface)
			}
		}
		if !innerDone {
			dev, err := e.WG.DeviceStatus(st.Inner.Interface)
			innerErr = err
			if err == nil && hasHandshake(dev) {
				innerDone = true
				emit(progress, "ok", "Inner (%s) handshake established via %s", st.Inner.Interface, st.Outer.Interface)
			}
		}
		return outerDone && innerDone
	}
	statusNote := func(err error) string {
		if err != nil {
			return fmt.Sprintf(" (last status query error: %v)", err)
		}
		return ""
	}

	if check() {
		return nil
	}
	for {
		select {
		case <-ctx.Done():
			emit(progress, "err", "Handshake wait cancelled")
			return fmt.Errorf("waiting for handshakes: %w", ctx.Err())
		case <-deadline.C:
			// One last look so a handshake that landed right at the deadline counts.
			if check() {
				return nil
			}
			if !outerDone {
				emit(progress, "err", "Timed out waiting for outer (%s) handshake", st.Outer.Interface)
				return fmt.Errorf("%w: outer tunnel %s got no handshake from %s (%s) within %s%s — "+
					"check that the outer endpoint is reachable over UDP from this network and that the outer keys are valid",
					ErrHandshakeTimeout, st.Outer.Interface, st.Outer.Endpoint, st.Outer.ResolvedIP, timeout, statusNote(outerErr))
			}
			emit(progress, "err", "Outer connected, but timed out waiting for inner (%s) handshake", st.Inner.Interface)
			return fmt.Errorf("%w: outer tunnel %s is up, but inner tunnel %s got no handshake from %s (%s) within %s%s — "+
				"verify the inner (home/VPS) endpoint, that its UDP port is reachable from the outer VPN exit, and the inner keys",
				ErrHandshakeTimeout, st.Outer.Interface, st.Inner.Interface, st.Inner.Endpoint, st.Inner.ResolvedIP, timeout, statusNote(innerErr))
		case <-ticker.C:
			if check() {
				return nil
			}
		}
	}
}

func hasHandshake(dev *netops.WGDeviceStatus) bool {
	if dev == nil {
		return false
	}
	for _, p := range dev.Peers {
		if !p.LastHandshakeTime.IsZero() {
			return true
		}
	}
	return false
}

// teardownStep runs teardown actions, keeping going past failures and recording each
// one so the caller can report honestly.
type teardownStep struct {
	progress ProgressFunc
	errs     []error
}

func (t *teardownStep) do(desc string, err error) {
	if err == nil {
		return
	}
	emit(t.progress, "err", "%s failed: %v", desc, err)
	t.errs = append(t.errs, fmt.Errorf("%s: %w", desc, err))
}

// Down tears down the active TintVPN stack. With force=true it additionally sweeps
// any tint-owned interfaces, rules and nftables state, even if the state file is
// missing or corrupt. If any step fails, the state file is kept and the joined
// error is returned so the operation can be retried.
func (e *Engine) Down(ctx context.Context, force bool, progress ProgressFunc) error {
	unlock, err := e.State.Lock()
	if err != nil {
		return err
	}
	defer unlock()

	st, loadErr := e.State.Load()
	if loadErr != nil && !force {
		return fmt.Errorf("%w (use 'tint down --force' to clean up)", loadErr)
	}
	if st == nil && loadErr == nil && !force {
		return fmt.Errorf("no active TintVPN stack found (use --force to clean up any stale resources)")
	}
	if loadErr != nil {
		emit(progress, "warn", "State file unreadable (%v); sweeping instead", loadErr)
	}

	t := &teardownStep{progress: progress}
	if st != nil {
		e.teardownFromState(st, t)
	}
	if force {
		e.forceSweep(t)
	}

	if len(t.errs) > 0 {
		emit(progress, "err", "Teardown incomplete (%d step(s) failed); state kept — retry 'tint down' or use 'tint down --force'", len(t.errs))
		return fmt.Errorf("teardown incomplete: %w", errors.Join(t.errs...))
	}
	if err := e.State.Remove(); err != nil {
		emit(progress, "err", "Removing state file failed: %v", err)
		return err
	}
	if st != nil {
		emit(progress, "ok", "Stack %q disconnected cleanly", st.StackName)
	} else {
		emit(progress, "ok", "Force cleanup complete")
	}
	return nil
}

func (e *Engine) teardownFromState(st *RuntimeState, t *teardownStep) {
	progress := t.progress
	emit(progress, "info", "Tearing down stack %q...", st.StackName)

	// 1. Revert DNS before removing links, on the links tint configured it for.
	revertErr := make(map[string]error)
	for _, tun := range []TunnelState{st.Inner, st.Outer} {
		if len(tun.DNS) == 0 && len(tun.DNSDomains) == 0 {
			continue
		}
		if e.DNS == nil {
			revertErr[tun.Interface] = errors.New("DNS client unavailable")
		} else if err := e.DNS.RevertLink(tun.Interface); err != nil {
			revertErr[tun.Interface] = err
		}
	}

	// 2. Delete inner tunnel first so inner packets stop immediately.
	emit(progress, "info", "Removing inner tunnel %s...", st.Inner.Interface)
	t.do(fmt.Sprintf("flush table %d", st.Inner.Table), e.Netlink.FlushTable(st.Inner.Table))
	e.removeLink(t, st.Inner.Interface, revertErr[st.Inner.Interface])

	// 3. Delete outer tunnel.
	emit(progress, "info", "Removing outer tunnel %s...", st.Outer.Interface)
	t.do(fmt.Sprintf("flush table %d", st.Outer.Table), e.Netlink.FlushTable(st.Outer.Table))
	e.removeLink(t, st.Outer.Interface, revertErr[st.Outer.Interface])

	// 4. Delete all managed ip rules.
	emit(progress, "info", "Removing policy routing rules...")
	for _, r := range st.Rules {
		t.do(fmt.Sprintf("delete rule prio %d (IPv%d)", r.Priority, r.Family), e.Netlink.DelRule(r))
	}
	if !st.RulesTagged {
		// Brought up by a tint version that did not tag its rules: DelRule above only
		// matches tagged rules, so remove the untagged form of what the state recorded.
		e.removeLegacyRules(st.Rules, t)
	}

	// 5. Remove nftables inet tintvpn table.
	emit(progress, "info", "Removing nftables table inet tintvpn...")
	t.do("remove nftables table", e.Firewall.Remove())

	// 6. Restore sysctl if we changed it.
	if st.ChangedSrcValidMark {
		t.do("restore "+netops.SysctlSrcValidMark, e.Sysctl.SetInt(netops.SysctlSrcValidMark, st.PrevSrcValidMark))
	}
}

// removeLink deletes iface. A DNS revert that failed for it (revertErr) only counts as a
// teardown failure if the link is still there afterwards: systemd-resolved discards a
// link's DNS settings when the link disappears, so nothing of tint's is left behind.
func (e *Engine) removeLink(t *teardownStep, iface string, revertErr error) {
	delErr := e.Netlink.DeleteLink(iface)
	t.do("delete link "+iface, delErr)
	switch {
	case revertErr == nil:
	case delErr != nil:
		t.do("revert DNS on "+iface, revertErr)
	default:
		emit(t.progress, "warn", "Could not revert DNS on %s (%v); its settings were dropped with the interface", iface, revertErr)
	}
}

// sweepInterfaces returns the inner then outer interface candidates: the default
// names plus every WireGuard device carrying a tint fwmark (custom --outer-iface etc).
func (e *Engine) sweepInterfaces(t *teardownStep) []string {
	inner := []string{config.DefaultInnerInterface}
	outer := []string{config.DefaultOuterInterface}
	if e.WG == nil {
		t.do("discover WireGuard devices", errors.New("WireGuard control unavailable; only default interface names can be swept"))
	} else if devs, err := e.WG.Devices(); err != nil {
		t.do("discover WireGuard devices", err)
	} else {
		for _, d := range devs {
			switch uint32(d.FirewallMark) {
			case planner.InnerMark:
				inner = append(inner, d.Name)
			case planner.OuterMark:
				outer = append(outer, d.Name)
			}
		}
	}
	seen := make(map[string]bool)
	var out []string
	for _, name := range append(inner, outer...) {
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		out = append(out, name)
	}
	return out
}

func (e *Engine) forceSweep(t *teardownStep) {
	emit(t.progress, "warn", "Running force cleanup of TintVPN interfaces, rules, and nftables...")
	for _, iface := range e.sweepInterfaces(t) {
		exists, err := e.Netlink.LinkExists(iface)
		if err != nil {
			t.do("check link "+iface, err)
			continue
		}
		if !exists {
			continue
		}
		emit(t.progress, "info", "Removing interface %s...", iface)
		var revertErr error
		if e.DNS != nil {
			revertErr = e.DNS.RevertLink(iface)
		}
		e.removeLink(t, iface, revertErr)
	}
	t.do(fmt.Sprintf("flush table %d", planner.InnerTable), e.Netlink.FlushTable(planner.InnerTable))
	t.do(fmt.Sprintf("flush table %d", planner.OuterTable), e.Netlink.FlushTable(planner.OuterTable))

	rules, err := e.Netlink.ListRulesByPriorityRange(planner.PrioRangeMin, planner.PrioRangeMax)
	if err != nil {
		t.do("list tint policy rules", err)
	}
	for _, r := range rules {
		t.do(fmt.Sprintf("delete rule prio %d (IPv%d)", r.Priority, r.Family), e.Netlink.DelRule(r))
	}
	e.sweepLegacyRules(t)
	t.do("remove nftables table", e.Firewall.Remove())
}

// legacyRuleCleaner is implemented by netlink clients that can find and remove policy
// rules installed by tint versions that predate rule ownership tagging.
type legacyRuleCleaner interface {
	ListUntaggedRulesByPriorityRange(minPrio, maxPrio int) ([]planner.RuleSpec, error)
	RemoveUntaggedRules(specs []planner.RuleSpec) (int, error)
}

// removeLegacyRules deletes the untagged kernel rules matching specs.
func (e *Engine) removeLegacyRules(specs []planner.RuleSpec, t *teardownStep) {
	cleaner, ok := e.Netlink.(legacyRuleCleaner)
	if !ok || len(specs) == 0 {
		return
	}
	n, err := cleaner.RemoveUntaggedRules(specs)
	t.do("remove policy rules from an earlier tint version", err)
	if n > 0 {
		emit(t.progress, "info", "Removed %d policy rule(s) installed by an earlier tint version", n)
	}
}

// sweepLegacyRules removes untagged rules in tint's priority range that are
// unmistakably tint's (see isLegacyTintRule); anything else untagged is left alone.
func (e *Engine) sweepLegacyRules(t *teardownStep) {
	cleaner, ok := e.Netlink.(legacyRuleCleaner)
	if !ok {
		return
	}
	untagged, err := cleaner.ListUntaggedRulesByPriorityRange(planner.PrioRangeMin, planner.PrioRangeMax)
	if err != nil {
		t.do("list untagged policy rules", err)
	}
	var legacy []planner.RuleSpec
	for _, r := range untagged {
		if isLegacyTintRule(r) {
			legacy = append(legacy, r)
		}
	}
	e.removeLegacyRules(legacy, t)
}

// isLegacyTintRule recognises an untagged rule that only a pre-tagging tint could have
// installed: it uses one of tint's fwmarks or routing tables, or is exactly the
// local-LAN rule at its fixed priority.
func isLegacyTintRule(r planner.RuleSpec) bool {
	const mainTable = 254
	if r.FwMark == planner.OuterMark || r.FwMark == planner.InnerMark {
		return true
	}
	if r.Blackhole || r.Unreachable {
		return false
	}
	if r.Table == planner.OuterTable || r.Table == planner.InnerTable {
		return true
	}
	return r.Priority == planner.PrioLocalLAN && r.Table == mainTable && r.SuppressPrefixlen == 0 &&
		r.FwMark == 0 && !r.Dst.IsValid()
}

// Status returns combined persisted state + live kernel WireGuard telemetry.
func (e *Engine) Status(ctx context.Context) (*StackStatus, error) {
	st, err := e.State.Load()
	if err != nil {
		return nil, err
	}
	if st == nil {
		return &StackStatus{Active: false}, nil
	}

	res := &StackStatus{
		Active:        true,
		StackName:     st.StackName,
		StartedAt:     st.StartedAt,
		DoubleHop:     st.DoubleHop,
		KillSwitch:    st.KillSwitch,
		AllowLocalLAN: st.AllowLocalLAN,
		Outer:         TunnelLiveStatus{State: st.Outer},
		Inner:         TunnelLiveStatus{State: st.Inner},
	}

	if e.Netlink != nil {
		res.Outer.LinkUp, _ = e.Netlink.LinkExists(st.Outer.Interface)
		res.Inner.LinkUp, _ = e.Netlink.LinkExists(st.Inner.Interface)
	}
	if e.WG != nil {
		if dev, err := e.WG.DeviceStatus(st.Outer.Interface); err == nil {
			res.Outer.WG = dev
		} else {
			res.Outer.StatsError = err.Error()
		}
		if dev, err := e.WG.DeviceStatus(st.Inner.Interface); err == nil {
			res.Inner.WG = dev
		} else {
			res.Inner.StatsError = err.Error()
		}
	}
	return res, nil
}

// Check runs host prerequisite & environment diagnostics.
func (e *Engine) Check(ctx context.Context) []CheckItem {
	var items []CheckItem

	// 1. Privileges
	if os.Geteuid() == 0 {
		items = append(items, CheckItem{Name: "Privileges", Status: "ok", Details: "Running as root (CAP_NET_ADMIN available)"})
	} else {
		items = append(items, CheckItem{Name: "Privileges", Status: "warn", Details: "Running unprivileged (setup/preview works; use sudo tint to connect)"})
	}

	// 2. Kernel WireGuard module
	if _, err := os.Stat("/sys/module/wireguard"); err == nil {
		items = append(items, CheckItem{Name: "Kernel WireGuard", Status: "ok", Details: "wireguard kernel module loaded"})
	} else if out, err := exec.Command("modinfo", "-n", "wireguard").Output(); err == nil && strings.TrimSpace(string(out)) != "" {
		items = append(items, CheckItem{Name: "Kernel WireGuard", Status: "ok", Details: "wireguard module available (autoloads on link create)"})
	} else {
		items = append(items, CheckItem{Name: "Kernel WireGuard", Status: "fail", Details: "wireguard kernel module not detected"})
	}

	// 3. nftables
	if e.Firewall != nil && e.Firewall.Available() {
		items = append(items, CheckItem{Name: "nftables (nft)", Status: "ok", Details: "Available (required for inner anti-leak & rp_filter mark restore)"})
	} else {
		items = append(items, CheckItem{Name: "nftables (nft)", Status: "fail", Details: "nft binary not found in PATH"})
	}

	// 4. systemd-resolved (resolvectl)
	if e.DNS != nil && e.DNS.Available() {
		var exclude []string
		if st, _ := e.State.Load(); st != nil {
			exclude = append(exclude, st.Outer.Interface, st.Inner.Interface)
		}
		competing, err := e.DNS.CompetingDefaultDNSLinks(exclude...)
		if err != nil {
			items = append(items, CheckItem{
				Name:    "systemd-resolved",
				Status:  "warn",
				Details: fmt.Sprintf("resolvectl found, but systemd-resolved is not responding (%v); stacks with DNS servers will refuse to connect", err),
			})
		} else {
			items = append(items, CheckItem{Name: "systemd-resolved", Status: "ok", Details: "resolvectl available and systemd-resolved is running"})
			if len(competing) > 0 {
				items = append(items, CheckItem{
					Name:    "Competing DNS VPN",
					Status:  "warn",
					Details: fmt.Sprintf("Interface(s) %s currently claim default DNS route (~.); disconnect or pause their DNS to avoid split-brain DNS", strings.Join(competing, ", ")),
				})
			} else {
				items = append(items, CheckItem{Name: "Competing DNS VPN", Status: "ok", Details: "No other interfaces claiming global DNS route (~.)"})
			}
		}
	} else {
		items = append(items, CheckItem{Name: "systemd-resolved", Status: "warn", Details: "resolvectl not found; stacks whose tunnel configs set DNS servers will refuse to connect (only DNS-less configs work)"})
	}

	// 5. sysctl src_valid_mark
	if e.Sysctl != nil {
		if v, err := e.Sysctl.GetInt(netops.SysctlSrcValidMark); err == nil {
			if v == 1 {
				items = append(items, CheckItem{Name: "src_valid_mark", Status: "ok", Details: "net.ipv4.conf.all.src_valid_mark = 1"})
			} else {
				items = append(items, CheckItem{Name: "src_valid_mark", Status: "warn", Details: "Currently 0; TintVPN will enable it automatically on connect"})
			}
		}
	}

	return items
}

func prefixesToStrings(pfxs []netip.Prefix) []string {
	out := make([]string, len(pfxs))
	for i, p := range pfxs {
		out[i] = p.String()
	}
	return out
}

func addrsToStrings(addrs []netip.Addr) []string {
	out := make([]string, len(addrs))
	for i, a := range addrs {
		out[i] = a.String()
	}
	return out
}

func joinAddrs(addrs []netip.Addr) string {
	return strings.Join(addrsToStrings(addrs), ", ")
}
