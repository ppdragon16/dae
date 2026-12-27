/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package cmd

import (
	"github.com/daeuniverse/dae/common/consts"
	"github.com/spf13/cobra"
)

var dieCmd = &cobra.Command{
	Use:   "die [pid]",
	Short: "Gracefully stop dae; eBPF hooks follow unexpected_exit_behavior.",
	Run: func(cmd *cobra.Command, args []string) {
		pid, code := runUpdateCommand(cmd, args,
			consts.DieSend, consts.DieDone, consts.DieError)
		if code == consts.DieDone {
			waitForProcessExit(pid, dieExitWait)
		}
	},
}

func init() {
	rootCmd.AddCommand(dieCmd)
}
