/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package cmd

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/daeuniverse/dae/common/consts"
)

func redirectSignalProgress(t *testing.T) string {
	t.Helper()
	progress := filepath.Join(t.TempDir(), "dae.progress")
	orig := SignalProgressFilePath
	SignalProgressFilePath = progress
	t.Cleanup(func() { SignalProgressFilePath = orig })
	return progress
}

func TestWaitForSignalResultFastCompletion(t *testing.T) {
	progress := redirectSignalProgress(t)
	if err := os.WriteFile(progress, []byte{consts.DieSend}, 0644); err != nil {
		t.Fatalf("write DieSend: %v", err)
	}

	go func() {
		time.Sleep(10 * time.Millisecond)
		_ = os.WriteFile(progress, []byte{consts.DieProcessing}, 0644)
		time.Sleep(20 * time.Millisecond)
		_ = os.WriteFile(progress, append([]byte{consts.DieDone}, []byte("\nOK")...), 0644)
	}()

	start := time.Now()
	code := waitForSignalResult(consts.DieSend, consts.DieDone, consts.DieError)
	elapsed := time.Since(start)
	if code != consts.DieDone {
		t.Fatalf("code = %q, want DieDone (%q)", code, consts.DieDone)
	}
	if elapsed >= 250*time.Millisecond {
		t.Fatalf("waitForSignalResult took %v, want < 250ms", elapsed)
	}
}

func TestWaitForSignalResultImmediateCompletion(t *testing.T) {
	progress := redirectSignalProgress(t)
	if err := os.WriteFile(progress, append([]byte{consts.DieDone}, []byte("\nOK")...), 0644); err != nil {
		t.Fatalf("write DieDone: %v", err)
	}

	start := time.Now()
	code := waitForSignalResult(consts.DieSend, consts.DieDone, consts.DieError)
	elapsed := time.Since(start)
	if code != consts.DieDone {
		t.Fatalf("code = %q, want DieDone (%q)", code, consts.DieDone)
	}
	if elapsed >= 100*time.Millisecond {
		t.Fatalf("waitForSignalResult took %v, want < 100ms", elapsed)
	}
}

func TestWaitForSignalResultFallbackResetsUnackedSend(t *testing.T) {
	progress := redirectSignalProgress(t)
	origAck := updateSignalAckWait
	updateSignalAckWait = 120 * time.Millisecond
	t.Cleanup(func() { updateSignalAckWait = origAck })

	if err := os.WriteFile(progress, []byte{consts.ReloadSend}, 0644); err != nil {
		t.Fatalf("write ReloadSend: %v", err)
	}

	code := waitForSignalResult(consts.ReloadSend, consts.ReloadDone, consts.ReloadError)
	if code != 0 {
		t.Fatalf("code = %q, want 0 on unacked fallback", code)
	}
	got, _, err := readSignalProgressFile()
	if err != nil {
		t.Fatalf("readSignalProgressFile: %v", err)
	}
	if got != consts.ReloadDone {
		t.Fatalf("progress reset to %q, want ReloadDone (%q)", got, consts.ReloadDone)
	}
}

func TestWaitForProcessExit(t *testing.T) {
	proc := exec.Command("sh", "-c", "sleep 0.05")
	if err := proc.Start(); err != nil {
		t.Fatalf("start subprocess: %v", err)
	}
	reaped := make(chan struct{})
	var reapErr error
	go func() {
		reapErr = proc.Wait()
		close(reaped)
	}()
	t.Cleanup(func() {
		select {
		case <-reaped:
		default:
			_ = proc.Process.Kill()
			<-reaped
		}
	})

	start := time.Now()
	waitForProcessExit(proc.Process.Pid, time.Second)
	elapsed := time.Since(start)
	if elapsed >= 500*time.Millisecond {
		t.Fatalf("waitForProcessExit took %v, want < 500ms", elapsed)
	}
	select {
	case <-reaped:
		if reapErr != nil {
			t.Fatalf("subprocess exit error: %v", reapErr)
		}
	case <-time.After(200 * time.Millisecond):
		t.Fatal("subprocess was not exited when waitForProcessExit returned")
	}
}
