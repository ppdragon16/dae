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

var dieCmd = &cobra.Command{
	Use:   "die [pid]",
	Short: "Immediately terminate dae with SIGKILL without cleanup, exercising unexpected_exit_behavior.",
	Run: func(cmd *cobra.Command, args []string) {
		internal.AutoSu()
		pid := resolveDaemonPID(cmd, args)
		if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
		fmt.Println("OK")
	},
}

func init() {
	rootCmd.AddCommand(dieCmd)
}
