package cli

import (
	"fmt"
	"os"

	"github.com/haydenkz/tint/internal/config"
	"github.com/haydenkz/tint/internal/engine"
	"github.com/haydenkz/tint/internal/netops"
	"github.com/haydenkz/tint/internal/tui"
	"github.com/spf13/cobra"
)

// Version can be overridden at build time via:
// go build -ldflags "-X github.com/haydenkz/tint/internal/cli.Version=..."
var Version = "0.1.0"

// Execute runs the root tint CLI/TUI command.
func Execute() error {
	return newRootCmd().Execute()
}

func newRootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:   "tint",
		Short: "Tunnel in Tunnel — WireGuard-in-WireGuard TUI & CLI client for Linux",
		Long: `tint (Tunnel IN Tunnel) nests an inner WireGuard tunnel (e.g. Home Server or VPS
for private LAN access) strictly inside an outer WireGuard tunnel (e.g. Mullvad)
using Linux kernel WireGuard, fwmark-chained policy routing, nftables anti-leak &
kill-switch, automatic inner MTU clamping, and systemd-resolved split DNS.

Run 'tint' (or 'sudo tint') with no arguments to launch the interactive TUI.`,
		SilenceUsage: true,
		// main prints the returned error once; without this cobra prints it a second time.
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runTUI()
		},
	}

	tuiCmd := &cobra.Command{
		Use:   "tui",
		Short: "Launch the interactive terminal UI (default when no subcommand is given)",
		RunE: func(cmd *cobra.Command, args []string) error {
			return runTUI()
		},
	}

	versionCmd := &cobra.Command{
		Use:   "version",
		Short: "Print tint version",
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Printf("tint %s\n", Version)
		},
	}

	root.AddCommand(tuiCmd, newUpCmd(), newDownCmd(), newStatusCmd(), newCheckCmd(), versionCmd)
	return root
}

func runTUI() error {
	eng := newEngineGraceful()
	defer eng.Close()
	store := config.NewDefaultStore()
	return tui.Run(eng, store)
}

// newEngineGraceful constructs a live Engine, degrading WG gracefully if non-root
// so profile setup, dry-run previews, and host checks work without sudo.
func newEngineGraceful() *engine.Engine {
	eng, err := engine.NewSystemEngine()
	if err == nil {
		return eng
	}
	return &engine.Engine{
		Netlink:  netops.NewLinuxNetlinkClient(),
		Firewall: netops.NewNFTFirewallClient(),
		DNS:      netops.NewResolvectlDNSClient(),
		Sysctl:   netops.NewProcSysctlClient(),
		Resolver: engine.NewNetEndpointResolver(),
		State:    engine.NewStateStore(engine.DefaultStateDir),
	}
}

func requireRoot(action string) error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("%s requires root privileges (CAP_NET_ADMIN) — re-run with sudo", action)
	}
	return nil
}
