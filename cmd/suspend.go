/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package cmd

import (
	"fmt"
	"os"
	"syscall"

	"github.com/daeuniverse/dae/cmd/internal"
	"github.com/spf13/cobra"
)

var (
	suspendCmd = &cobra.Command{
		Use:   "suspend [pid]",
		Short: "To suspend dae. This command puts dae into no-load state. Recover it by 'dae reload'.",
		Run: func(cmd *cobra.Command, args []string) {
			internal.AutoSu()
			pid := resolveDaemonPID(cmd, args)
			abortMarkerCreated := false
			if abort {
				if err := createReloadAbortMarker(AbortFile); err != nil {
					fmt.Println("Failed to create abort marker:", err)
					os.Exit(1)
				}
				abortMarkerCreated = true
			}
			if err := syscall.Kill(pid, syscall.SIGUSR2); err != nil {
				// The signal never reached dae, so nothing will consume the
				// marker; leaving it behind would abort the connections of the
				// next unrelated reload.
				err = cleanupReloadAbortMarker(AbortFile, abortMarkerCreated, err)
				fmt.Println(err)
				os.Exit(1)
			}
			fmt.Println("OK")
		},
	}
)

func init() {
	rootCmd.AddCommand(suspendCmd)
	suspendCmd.PersistentFlags().BoolVarP(&abort, "abort", "a", false, "Abort established connections.")
}
