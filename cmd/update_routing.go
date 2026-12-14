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
	updateRoutingCmd = &cobra.Command{
		Use:     "routing [pid]",
		Aliases: []string{"update-routing"},
		Short:   "Apply routing rule changes without full reload.",
		Run: func(cmd *cobra.Command, args []string) {
			runUpdateCommand(cmd, args, consts.UpdateRoutingSend, consts.UpdateRoutingDone, consts.UpdateRoutingError)
		},
	}
)

func init() {
	updateCmd.AddCommand(updateRoutingCmd)
}
