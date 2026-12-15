/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package cmd

import (
	"github.com/daeuniverse/dae/common/consts"
	"github.com/spf13/cobra"
)

var (
	updateApiCmd = &cobra.Command{
		Use:     "api [pid]",
		Aliases: []string{"update-api"},
		Short:   "Apply api configuration changes by restarting the control API server.",
		Run: func(cmd *cobra.Command, args []string) {
			runUpdateCommand(cmd, args, consts.UpdateApiSend, consts.UpdateApiDone, consts.UpdateApiError)
		},
	}
)

func init() {
	updateCmd.AddCommand(updateApiCmd)
}
