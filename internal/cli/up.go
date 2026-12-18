package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/haydenkz/tint/internal/config"
	"github.com/haydenkz/tint/internal/engine"
	"github.com/haydenkz/tint/internal/netops"
	"github.com/haydenkz/tint/internal/planner"
	"github.com/spf13/cobra"
)

// dryRunPlaceholderIP stands in for outer endpoints given as hostnames in --dry-run,
// which never resolves anything (RFC 5737 TEST-NET-2).
const dryRunPlaceholderIP = "198.51.100.1"

// upFlags holds the raw values of every `tint up` flag.
type upFlags struct {
	outerConf       string
	innerConf       string
	outerIface      string
	innerIface      string
	outerMTU        int
	innerMTU        int
	innerAllowedIPs []string
	innerDNS        []string
	innerDNSDomains []string
	killSwitch      bool
	noLocalLAN      bool
	timeout         time.Duration
	noWait          bool
	dryRun          bool
}

// adHocProfile is the base profile used when `tint up` is run without a profile name.
func adHocProfile() *config.StackProfile {
	return &config.StackProfile{
		Stack: config.StackSettings{
			Name:             "ad-hoc",
			AllowLocalLAN:    true,
			HandshakeTimeout: config.DefaultHandshakeTimeout,
		},
		Outer: config.TunnelSettings{Interface: config.DefaultOuterInterface},
		Inner: config.TunnelSettings{Interface: config.DefaultInnerInterface},
	}
}

// applyUpFlags overlays only the flags the user explicitly set (changed reports
// that) on top of profile, so unset flags never clobber profile values.
func applyUpFlags(profile *config.StackProfile, f upFlags, changed func(name string) bool) {
	if changed("outer") {
		profile.Outer.Config = f.outerConf
	}
	if changed("inner") {
		profile.Inner.Config = f.innerConf
	}
	if changed("outer-iface") {
		profile.Outer.Interface = f.outerIface
	}
	if changed("inner-iface") {
		profile.Inner.Interface = f.innerIface
	}
	if changed("outer-mtu") {
		profile.Outer.MTU = f.outerMTU
	}
	if changed("inner-mtu") {
		profile.Inner.MTU = f.innerMTU
	}
	if changed("inner-allowed-ips") {
		profile.Inner.AllowedIPs = f.innerAllowedIPs
	}
	if changed("inner-dns") {
		profile.Inner.DNS = f.innerDNS
	}
	if changed("inner-dns-domains") {
		profile.Inner.DNSDomains = f.innerDNSDomains
	}
	if changed("kill-switch") {
		profile.Stack.KillSwitch = f.killSwitch
	}
	if changed("no-local-lan") {
		profile.Stack.AllowLocalLAN = !f.noLocalLAN
	}
}

// resolveUpProfile loads the named profile (or the ad-hoc defaults when args is
// empty), applies explicit flag overrides and checks both .conf paths are set.
func resolveUpProfile(load func(string) (*config.StackProfile, error), args []string, f upFlags, changed func(string) bool) (*config.StackProfile, error) {
	var profile *config.StackProfile
	if len(args) == 1 {
		p, err := load(args[0])
		if err != nil {
			return nil, err
		}
		profile = p
	} else {
		profile = adHocProfile()
	}

	applyUpFlags(profile, f, changed)

	if profile.Outer.Config == "" || profile.Inner.Config == "" {
		return nil, fmt.Errorf("both outer and inner .conf files are required (pass a saved profile name or --outer and --inner)")
	}
	return profile, nil
}

// upTimeout returns the handshake timeout to pass to engine.UpOptions. Zero means
// "use the plan's HandshakeTimeout" (from the profile), so the flag only wins when set.
func upTimeout(flagSet bool, v time.Duration) (time.Duration, error) {
	if !flagSet {
		return 0, nil
	}
	if v <= 0 {
		return 0, fmt.Errorf("--timeout must be a positive duration (got %s)", v)
	}
	return v, nil
}

// dryRunEndpoints maps the outer peers to the UDP endpoints the firewall would
// allow. Hostnames are only resolved at connect time, so they get a placeholder
// address; the returned notes name each substitution.
func dryRunEndpoints(plan *planner.StackPlan) ([]net.UDPAddr, []string) {
	var eps []net.UDPAddr
	var notes []string
	for _, p := range plan.Outer.WG.Peers {
		if ip := net.ParseIP(p.EndpointHost); ip != nil {
			eps = append(eps, net.UDPAddr{IP: ip, Port: p.EndpointPort})
		} else if p.EndpointPort > 0 {
			eps = append(eps, net.UDPAddr{IP: net.ParseIP(dryRunPlaceholderIP), Port: p.EndpointPort})
			notes = append(notes, fmt.Sprintf("outer endpoint %s:%d is a hostname; it is resolved only at connect time, so the table below uses the PLACEHOLDER address %s in its place",
				p.EndpointHost, p.EndpointPort, dryRunPlaceholderIP))
		}
	}
	return eps, notes
}

// renderDryRun writes the plan summary (which already includes planner warnings)
// and the nftables table that `tint up` would apply.
func renderDryRun(w io.Writer, plan *planner.StackPlan, fw netops.FirewallClient) {
	fmt.Fprint(w, planner.FormatSummary(plan))
	eps, notes := dryRunEndpoints(plan)
	header := "\nGENERATED NFTABLES TABLE (inet tintvpn)"
	if len(notes) > 0 {
		header += " [contains placeholder endpoint " + dryRunPlaceholderIP + "]"
	}
	fmt.Fprintln(w, header)
	for _, n := range notes {
		fmt.Fprintf(w, "# NOTE: %s\n", n)
	}
	fmt.Fprint(w, fw.Render(netops.FirewallConfig{
		OuterInterface: plan.Outer.Interface,
		InnerInterface: plan.Inner.Interface,
		OuterMark:      plan.Outer.FwMark,
		InnerMark:      plan.Inner.FwMark,
		OuterEndpoints: eps,
		KillSwitch:     plan.KillSwitch,
		AllowLocalLAN:  plan.AllowLocalLAN,
	}))
}

// reportUp turns the result of engine.Up into user output and the command error.
func reportUp(w io.Writer, st *engine.RuntimeState, err error, noWait bool) error {
	if err != nil {
		if errors.Is(err, engine.ErrHandshakeTimeout) {
			return fmt.Errorf("%w\nThe stack was NOT brought up: every change was rolled back and nothing was left configured.\nCheck the endpoints and keys, or raise --timeout / handshake_timeout", err)
		}
		return err
	}
	if st == nil {
		return fmt.Errorf("tint up: engine returned no state")
	}
	if noWait {
		fmt.Fprintf(w, "\nStack %q is CONFIGURED: %s (%s) -> %s (%s)\nHandshakes were NOT verified (--no-wait); run 'tint status' to confirm the tunnels are connected.\n",
			st.StackName,
			st.Inner.Interface, strings.Join(st.Inner.Routes, ","),
			st.Outer.Interface, st.Outer.Endpoint)
		return nil
	}
	fmt.Fprintf(w, "\nStack %q is UP: %s (%s) -> %s (%s)\n",
		st.StackName,
		st.Inner.Interface, strings.Join(st.Inner.Routes, ","),
		st.Outer.Interface, st.Outer.Endpoint)
	return nil
}

func newUpCmd() *cobra.Command {
	var f upFlags

	cmd := &cobra.Command{
		Use:   "up [profile]",
		Short: "Bring up a nested outer + inner WireGuard tunnel stack",
		Example: `  sudo tint up mullvad-home
  sudo tint up --outer mullvad.conf --inner home.conf --inner-allowed-ips 192.168.1.0/24 --kill-switch
  tint up --outer mullvad.conf --inner home.conf --dry-run`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			changed := cmd.Flags().Changed
			load := func(name string) (*config.StackProfile, error) {
				return config.NewDefaultStore().Load(name)
			}
			profile, err := resolveUpProfile(load, args, f, changed)
			if err != nil {
				return err
			}
			timeout, err := upTimeout(changed("timeout"), f.timeout)
			if err != nil {
				return err
			}

			outerWG, err := config.ParseWGConfigFile(profile.Outer.Config)
			if err != nil {
				return fmt.Errorf("outer config: %w", err)
			}
			innerWG, err := config.ParseWGConfigFile(profile.Inner.Config)
			if err != nil {
				return fmt.Errorf("inner config: %w", err)
			}

			plan, err := planner.Build(profile, outerWG, innerWG)
			if err != nil {
				return err
			}

			out := cmd.OutOrStdout()
			if f.dryRun {
				renderDryRun(out, plan, netops.NewNFTFirewallClient())
				return nil
			}

			if err := requireRoot("tint up"); err != nil {
				return err
			}

			for _, w := range plan.Warnings {
				fmt.Fprintf(cmd.ErrOrStderr(), "[!] %s\n", w)
			}

			eng, err := engine.NewSystemEngine()
			if err != nil {
				return err
			}
			defer eng.Close()

			ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer cancel()

			st, err := eng.Up(ctx, plan, engine.UpOptions{
				WaitForHandshake: !f.noWait,
				Timeout:          timeout,
				Progress:         printProgress,
			})
			return reportUp(out, st, err, f.noWait)
		},
	}

	cmd.Flags().StringVar(&f.outerConf, "outer", "", "Path to outer WireGuard .conf (e.g. Mullvad)")
	cmd.Flags().StringVar(&f.innerConf, "inner", "", "Path to inner WireGuard .conf (e.g. Home Server / VPS)")
	cmd.Flags().StringVar(&f.outerIface, "outer-iface", config.DefaultOuterInterface, "Outer interface name (max 15 chars)")
	cmd.Flags().StringVar(&f.innerIface, "inner-iface", config.DefaultInnerInterface, "Inner interface name (max 15 chars)")
	cmd.Flags().IntVar(&f.outerMTU, "outer-mtu", 0, "Override outer tunnel MTU")
	cmd.Flags().IntVar(&f.innerMTU, "inner-mtu", 0, "Override inner tunnel MTU (default: auto-clamped to outer - 80)")
	cmd.Flags().StringSliceVar(&f.innerAllowedIPs, "inner-allowed-ips", nil, "Override inner AllowedIPs (e.g. 192.168.1.0/24)")
	cmd.Flags().StringSliceVar(&f.innerDNS, "inner-dns", nil, "Override inner DNS servers")
	cmd.Flags().StringSliceVar(&f.innerDNSDomains, "inner-dns-domains", nil, "Split-DNS routing domains for inner tunnel (e.g. home.arpa,lan)")
	cmd.Flags().BoolVar(&f.killSwitch, "kill-switch", false, "Enable full nftables kill-switch blocking non-tunnel egress")
	cmd.Flags().BoolVar(&f.noLocalLAN, "no-local-lan", false, "Do not exempt local physical LAN routes")
	cmd.Flags().DurationVar(&f.timeout, "timeout", 0, "Timeout waiting for outer & inner handshakes (default: the profile's handshake_timeout, 10s if unset)")
	cmd.Flags().BoolVar(&f.noWait, "no-wait", false, "Return once interfaces/routes are configured, without verifying handshakes")
	cmd.Flags().BoolVar(&f.dryRun, "dry-run", false, "Validate and print routing rules + nftables without modifying the system")

	return cmd
}

func printProgress(ev engine.ProgressEvent) {
	prefix := "[•]"
	switch ev.Level {
	case "ok":
		prefix = "[✓]"
	case "warn":
		prefix = "[!]"
	case "err":
		prefix = "[✗]"
	}
	fmt.Printf("%s %s\n", prefix, ev.Message)
}
