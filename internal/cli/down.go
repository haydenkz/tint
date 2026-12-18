package cli

import (
	"context"
	"fmt"

	"github.com/haydenkz/tint/internal/engine"
	"github.com/spf13/cobra"
)

func newDownCmd() *cobra.Command {
	var force bool

	cmd := &cobra.Command{
		Use:   "down",
		Short: "Tear down the active nested WireGuard stack",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireRoot("tint down"); err != nil {
				return err
			}
			eng, err := engine.NewSystemEngine()
			if err != nil {
				return err
			}
			defer eng.Close()

			return runDown(context.Background(), eng, force)
		},
	}

	cmd.Flags().BoolVar(&force, "force", false, "Also sweep leftovers when state is missing: WireGuard interfaces carrying tint's fwmarks (any name), tint-owned policy rules and routes, and the nftables table")
	return cmd
}

func runDown(ctx context.Context, eng *engine.Engine, force bool) error {
	err := eng.Down(ctx, force, printProgress)
	if err == nil {
		return nil
	}
	stateKept := false
	if st, lerr := eng.State.Load(); lerr == nil && st != nil {
		stateKept = true
	}
	return downError(err, force, stateKept)
}

// downError adds a recovery hint to a failed teardown. Down keeps the state file
// when a step fails, so a surviving state file means resources may still be left.
func downError(err error, force, stateKept bool) error {
	switch {
	case err == nil:
		return nil
	case stateKept:
		return fmt.Errorf("%w\nTeardown did not complete; tint kept its state so it can finish the job.\nRetry 'sudo tint down', or run 'sudo tint down --force' to sweep all tint interfaces, rules and nftables", err)
	case force:
		return fmt.Errorf("%w\nForce cleanup did not complete; some tint resources may remain. Retry 'sudo tint down --force'", err)
	default:
		return err
	}
}
