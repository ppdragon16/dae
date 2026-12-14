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
	updateSubCmd = &cobra.Command{
		Use:     "sub [pid]",
		Aliases: []string{"update-sub"},
		Short:   "Re-fetch subscriptions and update dialers without full reload.",
		Run: func(cmd *cobra.Command, args []string) {
			runUpdateCommand(cmd, args, consts.UpdateSubSend, consts.UpdateSubDone, consts.UpdateSubError)
		},
	}
)

func init() {
	updateCmd.AddCommand(updateSubCmd)
}
