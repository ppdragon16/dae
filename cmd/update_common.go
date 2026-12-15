/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package cmd

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/daeuniverse/dae/cmd/internal"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/spf13/cobra"
)

const (
	updateSignalAckWait = 500 * time.Millisecond
	updateSignalPoll    = 200 * time.Millisecond
)

func isTerminalProgressCode(code byte) bool {
	switch code {
	case consts.ReloadDone, consts.ReloadError,
		consts.UpdateSubDone, consts.UpdateSubError,
		consts.UpdateDnsDone, consts.UpdateDnsError,
		consts.UpdateRoutingDone, consts.UpdateRoutingError,
		consts.UpdateGlobalDone, consts.UpdateGlobalError,
		consts.UpdateApiDone, consts.UpdateApiError:
		return true
	}
	return false
}

// signalProgressInProgress reports whether the progress file contains a
// non-terminal code, i.e. another operation is still running or a stale
// *Send marker was left behind.
func signalProgressInProgress() bool {
	code, _, err := readSignalProgressFile()
	return err == nil && !isTerminalProgressCode(code)
}

func resolveDaemonPID(cmd *cobra.Command, args []string) int {
	if len(args) == 0 {
		b, err := os.ReadFile(PidFilePath)
		if err != nil {
			fmt.Println("Failed to read pid file:", err)
			os.Exit(1)
		}
		args = []string{strings.TrimSpace(string(b))}
	}
	pid, err := strconv.Atoi(args[0])
	if err != nil {
		if cmd != nil {
			cmd.Help()
		}
		os.Exit(1)
	}
	return pid
}

// waitForSignalResult mirrors the progress-file handshake after a signal. If
// the daemon did not consume the *Send marker (an older daemon), reset it and
// preserve the historical "OK" fallback.
func waitForSignalResult(send, done, failed byte) {
	time.Sleep(updateSignalAckWait)
	code, _, _ := readSignalProgressFile()
	if code == send {
		resetSignalProgressFile()
		fmt.Println("OK")
		return
	}
	for {
		time.Sleep(updateSignalPoll)
		code, content, err := readSignalProgressFile()
		if err != nil {
			resetSignalProgressFile()
			fmt.Println("OK")
			return
		}
		if code == done || code == failed {
			fmt.Println(content)
			return
		}
	}
}

func runUpdateCommand(cmd *cobra.Command, args []string, send, done, failed byte) {
	internal.AutoSu()
	pid := resolveDaemonPID(cmd, args)
	if signalProgressInProgress() {
		fmt.Printf("%v shows another operation is in progress.\n", SignalProgressFilePath)
		return
	}
	_ = os.WriteFile(SignalProgressFilePath, []byte{send}, 0644)
	if err := syscall.Kill(pid, syscall.SIGHUP); err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	waitForSignalResult(send, done, failed)
}
