/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package cmd

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/daeuniverse/dae/common/consts"
)

func TestRunUpdateSignalProgress(t *testing.T) {
	orig := SignalProgressFilePath
	SignalProgressFilePath = filepath.Join(t.TempDir(), "progress")
	defer func() { SignalProgressFilePath = orig }()

	var guard atomic.Bool
	called := false
	runUpdateSignal("update-test", "test",
		consts.UpdateGlobalProcessing, consts.UpdateGlobalDone, consts.UpdateGlobalError,
		&guard, false, func() error {
			called = true
			return nil
		})
	if !called || guard.Load() {
		t.Fatalf("sync update called=%v guard=%v", called, guard.Load())
	}
	code, content, err := readSignalProgressFile()
	if err != nil || code != consts.UpdateGlobalDone || !strings.Contains(content, "OK") {
		t.Fatalf("done progress = %q/%q/%v", code, content, err)
	}

	runUpdateSignal("update-test", "test",
		consts.UpdateGlobalProcessing, consts.UpdateGlobalDone, consts.UpdateGlobalError,
		&guard, false, func() error { return errors.New("boom") })
	if guard.Load() {
		t.Fatal("guard remained set after sync failure")
	}
	code, content, err = readSignalProgressFile()
	if err != nil || code != consts.UpdateGlobalError || !strings.Contains(content, "boom") {
		t.Fatalf("error progress = %q/%q/%v", code, content, err)
	}

	guard.Store(true)
	called = false
	runUpdateSignal("update-test", "test",
		consts.UpdateGlobalProcessing, consts.UpdateGlobalDone, consts.UpdateGlobalError,
		&guard, false, func() error {
			called = true
			return nil
		})
	if called {
		t.Fatal("duplicate signal ran the update")
	}
	code, _, _ = readSignalProgressFile()
	if code != consts.UpdateGlobalError {
		t.Fatalf("duplicate signal changed progress to %q", code)
	}
	guard.Store(false)
	_ = os.Remove(SignalProgressFilePath)
}
