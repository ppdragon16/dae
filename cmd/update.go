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
	Long:  "Hot-update dae configuration without full reload. Without a subcommand it compares the config file and referenced geo assets (geoip.dat/geosite.dat/geoip.mmdb/ext:*.dat) with the running state and applies only the changed hot-updatable sections, falling back to a full reload when required. Subcommands: sub, geo, all.",
	Run: func(cmd *cobra.Command, args []string) {
		runUpdateCommand(cmd, args,
			consts.UpdateSmartSend, consts.UpdateSmartDone, consts.UpdateSmartError,
			consts.ReloadDone, consts.ReloadError)
	},
}

func newUpdateSubCmd(use, alias, short string, send, done, failed byte, also ...byte) *cobra.Command {
	return &cobra.Command{
		Use:     use,
		Aliases: []string{alias},
		Short:   short,
		Run: func(cmd *cobra.Command, args []string) {
			runUpdateCommand(cmd, args, send, done, failed, also...)
		},
	}
}

var (
	updateSubCmd = newUpdateSubCmd(
		"sub [pid]", "update-sub",
		"Re-fetch subscriptions and update dialers without full reload.",
		consts.UpdateSubSend, consts.UpdateSubDone, consts.UpdateSubError,
	)
	updateGeoCmd = newUpdateSubCmd(
		"geo [pid]", "update-geo",
		"Reload geo data assets and apply DNS and routing updates without full reload.",
		consts.UpdateGeoSend, consts.UpdateGeoDone, consts.UpdateGeoError,
	)
	updateAllCmd = newUpdateSubCmd(
		"all [pid]", "update-all",
		"Force-update subscriptions and geo assets along with changed config sections, falling back to a full reload when required.",
		consts.UpdateAllSend, consts.UpdateAllDone, consts.UpdateAllError,
		consts.ReloadDone, consts.ReloadError,
	)
)

func init() {
	rootCmd.AddCommand(updateCmd)
	updateCmd.AddCommand(updateSubCmd, updateGeoCmd, updateAllCmd)
}
