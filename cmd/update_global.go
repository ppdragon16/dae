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
	updateGlobalCmd = &cobra.Command{
		Use:     "global [pid]",
		Aliases: []string{"update-global"},
		Short:   "Apply hot-updatable global configuration changes without full reload.",
		Run: func(cmd *cobra.Command, args []string) {
			runUpdateCommand(cmd, args, consts.UpdateGlobalSend, consts.UpdateGlobalDone, consts.UpdateGlobalError)
		},
	}
)

func init() {
	updateCmd.AddCommand(updateGlobalCmd)
}
