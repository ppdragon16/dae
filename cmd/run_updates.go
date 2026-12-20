/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package cmd

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"

	log "github.com/sirupsen/logrus"
)

// asyncUpdateWg tracks in-flight asynchronous SIGHUP hot-update goroutines
// (update-sub, update-dns, update-routing) so a concurrent SIGUSR1 full reload
// waits for them to finish before ejecting BPF and swapping the control plane.
var asyncUpdateWg sync.WaitGroup

// runUpdateSignal handles one SIGHUP update request: guards duplicate signals,
// writes the progress marker, runs the update (optionally asynchronously), and
// records the terminal progress code. Callers supply the operation name and
// progress codes so the command-line and daemon protocols stay aligned.
func runUpdateSignal(
	name, action string,
	processing, done, failed byte,
	guard *atomic.Bool,
	async bool,
	run func() error,
) {
	std.Warnf("[%s] Received %s signal", name, name)
	if !guard.CompareAndSwap(false, true) {
		std.Warnf("[%s] %s update already in progress; skipping duplicate signal", name, action)
		return
	}
	_ = os.WriteFile(SignalProgressFilePath, []byte{processing}, 0644)
	finish := func(err error) {
		if err != nil {
			std.WithFields(log.Fields{
				"err": err,
			}).Errorf("[%s] Failed to update %s", name, action)
			_ = os.WriteFile(SignalProgressFilePath, append([]byte{failed}, []byte("\n"+err.Error())...), 0644)
		} else {
			_ = os.WriteFile(SignalProgressFilePath, append([]byte{done}, []byte("\nOK")...), 0644)
		}
		guard.Store(false)
		go runtime.GC()
	}
	runOnce := func() {
		err := run()
		if errors.Is(err, errSmartFallback) {
			guard.Store(false)
			if killErr := syscall.Kill(os.Getpid(), syscall.SIGUSR1); killErr != nil {
				finish(fmt.Errorf("failed to trigger full-reload fallback: %w", killErr))
			}
			return
		}
		finish(err)
	}
	if async {
		asyncUpdateWg.Add(1)
		go func() {
			defer asyncUpdateWg.Done()
			runOnce()
		}()
		return
	}
	runOnce()
}
