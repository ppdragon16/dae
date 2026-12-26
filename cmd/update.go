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

func newUpdateSubCmd(use, alias, short string, send, done, failed byte) *cobra.Command {
	return &cobra.Command{
		Use:     use,
		Aliases: []string{alias},
		Short:   short,
		Run: func(cmd *cobra.Command, args []string) {
			runUpdateCommand(cmd, args, send, done, failed)
		},
	}
}

var (
	updateSubCmd = newUpdateSubCmd(
		"sub [pid]", "update-sub",
		"Re-fetch subscriptions and update dialers without full reload.",
		consts.UpdateSubSend, consts.UpdateSubDone, consts.UpdateSubError,
	)
	updateDnsCmd = newUpdateSubCmd(
		"dns [pid]", "update-dns",
		"Apply DNS configuration changes without full reload.",
		consts.UpdateDnsSend, consts.UpdateDnsDone, consts.UpdateDnsError,
	)
	updateRoutingCmd = newUpdateSubCmd(
		"routing [pid]", "update-routing",
		"Apply routing rule changes without full reload.",
		consts.UpdateRoutingSend, consts.UpdateRoutingDone, consts.UpdateRoutingError,
	)
	updateGlobalCmd = newUpdateSubCmd(
		"global [pid]", "update-global",
		"Apply hot-updatable global configuration changes without full reload.",
		consts.UpdateGlobalSend, consts.UpdateGlobalDone, consts.UpdateGlobalError,
	)
	updateApiCmd = newUpdateSubCmd(
		"api [pid]", "update-api",
		"Apply api configuration changes by restarting the control API server.",
		consts.UpdateApiSend, consts.UpdateApiDone, consts.UpdateApiError,
	)
)

func init() {
	rootCmd.AddCommand(updateCmd)
	updateCmd.AddCommand(updateSubCmd, updateDnsCmd, updateRoutingCmd, updateGlobalCmd, updateApiCmd)
}
