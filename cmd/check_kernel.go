/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package cmd

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/daeuniverse/dae/cmd/internal"
	"github.com/daeuniverse/dae/cmd/internal/kernelcheck"
	"github.com/spf13/cobra"
)

var (
	checkKernelJSON bool

	checkKernelCmd = &cobra.Command{
		Use:   "check-kernel",
		Short: "Probe the kernel features dae needs and report what is missing.",
		Long: `Probe the kernel features dae needs and report what is missing.

Every probe is read-only for dae's own state: the ones that create links,
qdiscs or tracepoints run inside a temporary network namespace and clean up
after themselves, and nothing is written to /sys/fs/bpf. The command does not
need a running daemon, so it is the first thing to run when dae does not start.
Exit status is 1 when a required feature is missing.`,
		Args: cobra.NoArgs,
		Run: func(cmd *cobra.Command, args []string) {
			internal.AutoSu()
			ctx, cancel := kernelcheck.WithTimeout(cmd.Context())
			defer cancel()
			report := kernelcheck.Run(ctx)

			if checkKernelJSON {
				enc := json.NewEncoder(os.Stdout)
				enc.SetIndent("", "  ")
				_ = enc.Encode(report)
			} else {
				printKernelReport(report)
			}
			if !report.Ready {
				os.Exit(1)
			}
		},
	}
)

func printKernelReport(report *kernelcheck.Report) {
	fmt.Printf("dae check-kernel\n")
	fmt.Printf("kernel %v (%v)\n\n", report.Kernel, report.Arch)
	for _, r := range report.Results {
		label := "PASS"
		switch r.Status {
		case kernelcheck.StatusWarn:
			label = "WARN"
		case kernelcheck.StatusFail:
			label = "FAIL"
		case kernelcheck.StatusSkip:
			label = "SKIP"
		}
		fmt.Printf("  %-4s  %-32s %s\n", label, r.Name, kernelcheck.Format(r))
	}
	fmt.Printf("\n%d passed, %d warning(s), %d failed, %d skipped\n",
		report.Passed, report.Warnings, report.Failed, report.Skipped)
	if report.Ready {
		fmt.Println("This kernel can run dae.")
	} else {
		fmt.Println("dae cannot run on this kernel until the FAIL items are resolved.")
	}
}

func init() {
	checkKernelCmd.Flags().BoolVar(&checkKernelJSON, "json", false, "Print the report as JSON")
	rootCmd.AddCommand(checkKernelCmd)
}
