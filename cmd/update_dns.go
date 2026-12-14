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
	updateDnsCmd = &cobra.Command{
		Use:     "dns [pid]",
		Aliases: []string{"update-dns"},
		Short:   "Apply DNS configuration changes without full reload.",
		Run: func(cmd *cobra.Command, args []string) {
			runUpdateCommand(cmd, args, consts.UpdateDnsSend, consts.UpdateDnsDone, consts.UpdateDnsError)
		},
	}
)

func init() {
	updateCmd.AddCommand(updateDnsCmd)
}
