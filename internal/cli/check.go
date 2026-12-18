package cli

import (
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/haydenkz/tint/internal/engine"
	"github.com/spf13/cobra"
)

func newCheckCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "check",
		Short: "Check host kernel WireGuard, nftables, systemd-resolved, and competing VPNs",
		RunE: func(cmd *cobra.Command, args []string) error {
			eng := newEngineGraceful()
			defer eng.Close()
			return writeCheck(cmd.OutOrStdout(), eng.Check(context.Background()))
		},
	}
}

// writeCheck prints the check items and fails if any required prerequisite failed.
func writeCheck(w io.Writer, items []engine.CheckItem) error {
	hasFail := false
	for _, it := range items {
		if it.Status == "fail" {
			hasFail = true
		}
		fmt.Fprintf(w, "[%-4s] %-20s %s\n", strings.ToUpper(it.Status), it.Name, it.Details)
	}
	if hasFail {
		return fmt.Errorf("one or more required host prerequisites failed")
	}
	return nil
}
