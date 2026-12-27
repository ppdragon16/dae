/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package cmd

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/daeuniverse/dae/cmd/internal"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/spf13/cobra"
)

var (
	updateSignalAckWait  = 500 * time.Millisecond
	updateSignalFastPoll = 20 * time.Millisecond
	updateSignalPoll     = 50 * time.Millisecond
	dieExitWait          = 500 * time.Millisecond
	dieExitPoll          = 10 * time.Millisecond
)

// signalProgressInProgress reports whether the progress file contains a
// non-terminal code, i.e. another operation is still running or a stale
// *Send marker was left behind.
func signalProgressInProgress() bool {
	code, _, err := readSignalProgressFile()
	return err == nil && !consts.IsTerminalProgressCode(code)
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

func matchesSignalCode(code, done, failed byte, also []byte) bool {
	return code == done || code == failed || slices.Contains(also, code)
}

// waitForSignalResult mirrors the progress-file handshake after a signal. If
// the daemon did not consume the *Send marker (an older daemon), reset it and
// preserve the historical "OK" fallback.
func waitForSignalResult(send, done, failed byte, also ...byte) byte {
	ackDeadline := time.Now().Add(updateSignalAckWait)
	for {
		code, content, err := readSignalProgressFile()
		if err != nil {
			if errors.Is(err, errSignalProgressFormat) {
				if remain := time.Until(ackDeadline); remain > 0 {
					time.Sleep(min(updateSignalFastPoll, remain))
					continue
				}
			}
			resetSignalProgressFile()
			fmt.Println("OK")
			return 0
		}
		if matchesSignalCode(code, done, failed, also) {
			fmt.Println(content)
			return code
		}
		if code != send {
			break
		}
		remain := time.Until(ackDeadline)
		if remain <= 0 {
			resetSignalProgressFile()
			fmt.Println("OK")
			return 0
		}
		time.Sleep(min(updateSignalFastPoll, remain))
	}
	const maxTransientFormatErrors = 5
	formatErrors := 0
	for {
		time.Sleep(updateSignalPoll)
		code, content, err := readSignalProgressFile()
		if err != nil {
			if errors.Is(err, errSignalProgressFormat) && formatErrors < maxTransientFormatErrors {
				formatErrors++
				continue
			}
			resetSignalProgressFile()
			fmt.Println("OK")
			return 0
		}
		formatErrors = 0
		if matchesSignalCode(code, done, failed, also) {
			fmt.Println(content)
			return code
		}
	}
}

func waitForProcessExit(pid int, timeout time.Duration) {
	if pid <= 0 || timeout <= 0 {
		return
	}
	deadline := time.Now().Add(timeout)
	for {
		if err := syscall.Kill(pid, 0); errors.Is(err, syscall.ESRCH) || errors.Is(err, syscall.EPERM) {
			return
		}
		remain := time.Until(deadline)
		if remain <= 0 {
			return
		}
		time.Sleep(min(dieExitPoll, remain))
	}
}

func runUpdateCommand(cmd *cobra.Command, args []string, send, done, failed byte, also ...byte) (int, byte) {
	internal.AutoSu()
	pid := resolveDaemonPID(cmd, args)
	if signalProgressInProgress() {
		fmt.Printf("%v shows another operation is in progress.\n", SignalProgressFilePath)
		return pid, 0
	}
	_ = writeSignalProgressFile([]byte{send})
	if err := syscall.Kill(pid, syscall.SIGHUP); err != nil {
		_ = os.Remove(SignalProgressFilePath)
		fmt.Println(err)
		os.Exit(1)
	}
	return pid, waitForSignalResult(send, done, failed, also...)
}
