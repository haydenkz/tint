package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/haydenkz/tint/internal/engine"
	"github.com/spf13/cobra"
)

// staleHandshakeAfter mirrors WireGuard's REJECT_AFTER_TIME: a session whose last
// handshake is older than this can no longer carry traffic until it re-handshakes.
const staleHandshakeAfter = 180 * time.Second

func newStatusCmd() *cobra.Command {
	var asJSON bool

	cmd := &cobra.Command{
		Use:   "status",
		Short: "Show active nested WireGuard stack status and live telemetry",
		RunE: func(cmd *cobra.Command, args []string) error {
			eng := newEngineGraceful()
			defer eng.Close()
			return runStatus(context.Background(), eng, cmd.OutOrStdout(), asJSON, time.Now())
		},
	}

	cmd.Flags().BoolVar(&asJSON, "json", false, "Output status as JSON")
	return cmd
}

func runStatus(ctx context.Context, eng *engine.Engine, w io.Writer, asJSON bool, now time.Time) error {
	st, err := eng.Status(ctx)
	if err != nil {
		return err
	}
	if asJSON {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(st)
	}
	writeStatus(w, st, now)
	return nil
}

func writeStatus(w io.Writer, st *engine.StackStatus, now time.Time) {
	if !st.Active {
		fmt.Fprintln(w, "tint: disconnected (no active stack)")
		return
	}

	mode := "split-tunnel"
	if st.DoubleHop {
		mode = "double-hop"
	}
	fmt.Fprintf(w, "Stack      : %s (%s)\n", st.StackName, mode)
	fmt.Fprintf(w, "Uptime     : %s\n", now.Sub(st.StartedAt).Truncate(time.Second))
	fmt.Fprintf(w, "Guards     : inner-anti-leak=ON  kill-switch=%v  local-lan=%v\n\n", st.KillSwitch, st.AllowLocalLAN)

	writeTunnelStatus(w, "OUTER", st.Outer, now)
	fmt.Fprintln(w)
	writeTunnelStatus(w, "INNER", st.Inner, now)
}

// tunnelState summarises one tunnel. LinkUp only means the interface exists;
// only a recent peer handshake means the tunnel actually carries traffic.
func tunnelState(t engine.TunnelLiveStatus, now time.Time) string {
	if !t.LinkUp {
		return "DOWN: interface missing"
	}
	if t.WG == nil {
		return "CONFIGURED: handshake unknown (run with sudo for live stats)"
	}
	var last time.Time
	for _, p := range t.WG.Peers {
		if p.LastHandshakeTime.After(last) {
			last = p.LastHandshakeTime
		}
	}
	if last.IsZero() {
		return "CONFIGURED: no handshake yet"
	}
	age := now.Sub(last).Truncate(time.Second)
	if age > staleHandshakeAfter {
		return fmt.Sprintf("CONFIGURED: handshake stale (last %s ago)", age)
	}
	return fmt.Sprintf("CONNECTED (handshake %s ago)", age)
}

func writeTunnelStatus(w io.Writer, label string, t engine.TunnelLiveStatus, now time.Time) {
	fmt.Fprintf(w, "%s (%s) [%s]\n", label, t.State.Interface, tunnelState(t, now))
	fmt.Fprintf(w, "  Endpoint : %s (resolved %s)\n", t.State.Endpoint, t.State.ResolvedIP)
	fmt.Fprintf(w, "  Address  : %s   MTU: %d   FwMark: 0x%08x  Table: %d\n",
		strings.Join(t.State.Addresses, ", "), t.State.MTU, t.State.FwMark, t.State.Table)
	fmt.Fprintf(w, "  Routes   : %s\n", strings.Join(t.State.Routes, ", "))
	if len(t.State.DNS) > 0 {
		fmt.Fprintf(w, "  DNS      : %s (%s)\n", strings.Join(t.State.DNS, ", "), strings.Join(t.State.DNSDomains, " "))
	}
	if t.WG != nil {
		for _, p := range t.WG.Peers {
			hs := "none yet"
			if !p.LastHandshakeTime.IsZero() {
				hs = now.Sub(p.LastHandshakeTime).Truncate(time.Second).String() + " ago"
			}
			fmt.Fprintf(w, "  Peer     : %s  handshake=%s  rx=%d B  tx=%d B\n",
				p.Endpoint, hs, p.ReceiveBytes, p.TransmitBytes)
		}
	} else if t.StatsError != "" {
		fmt.Fprintf(w, "  Peer     : (run with sudo for live handshake/transfer stats)\n")
	}
}
