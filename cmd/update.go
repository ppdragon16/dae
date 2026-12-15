/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package cmd

import (
	"github.com/daeuniverse/dae/common/consts"
	"github.com/spf13/cobra"
)

var updateCmd = &cobra.Command{
	Use:   "update [pid]",
	Short: "Hot-update dae configuration without full reload.",
	Long:  "Hot-update dae configuration without full reload. With a subcommand it updates that section; without a subcommand it compares the config file with the running config and applies only the changed hot-updatable sections, falling back to a full reload when required.",
	Run: func(cmd *cobra.Command, args []string) {
		runUpdateCommand(cmd, args,
			consts.UpdateSmartSend, consts.UpdateSmartDone, consts.UpdateSmartError,
			consts.ReloadDone, consts.ReloadError)
	},
}

func init() {
	rootCmd.AddCommand(updateCmd)
}
