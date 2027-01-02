/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package cmd

import (
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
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

func TestWriteSignalProgressFileAtomic(t *testing.T) {
	progress := redirectSignalProgress(t)
	if err := writeSignalProgressFile([]byte{consts.DieProcessing}); err != nil {
		t.Fatalf("initial writeSignalProgressFile: %v", err)
	}
	fi, err := os.Stat(progress)
	if err != nil {
		t.Fatalf("stat progress file: %v", err)
	}
	if perm := fi.Mode().Perm(); perm != 0644 {
		t.Fatalf("progress file perm = %04o, want 0644", perm)
	}

	var stop atomic.Bool
	readErrCh := make(chan error, 1)
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		for !stop.Load() {
			code, content, err := readSignalProgressFile()
			if err != nil {
				readErrCh <- err
				return
			}
			if code != consts.DieProcessing && (code != consts.DieDone || content != "OK") {
				readErrCh <- os.ErrInvalid
				return
			}
		}
	}()

	payloads := [][]byte{
		{consts.DieProcessing},
		append([]byte{consts.DieDone}, []byte("\nOK")...),
	}
	for i := range 200 {
		if err := writeSignalProgressFile(payloads[i%len(payloads)]); err != nil {
			stop.Store(true)
			<-readerDone
			t.Fatalf("writeSignalProgressFile(%d): %v", i, err)
		}
	}
	stop.Store(true)
	<-readerDone

	select {
	case err := <-readErrCh:
		t.Fatalf("concurrent readSignalProgressFile saw torn/invalid state: %v", err)
	default:
	}
}

func TestWaitForSignalResultRetriesTransientTruncatedFile(t *testing.T) {
	t.Run("ack_phase_recovers_from_empty_file", func(t *testing.T) {
		progress := redirectSignalProgress(t)
		if err := os.WriteFile(progress, nil, 0644); err != nil {
			t.Fatalf("write empty file: %v", err)
		}
		go func() {
			time.Sleep(30 * time.Millisecond)
			_ = writeSignalProgressFile(append([]byte{consts.DieDone}, []byte("\nOK")...))
		}()

		code := waitForSignalResult(consts.DieSend, consts.DieDone, consts.DieError)
		if code != consts.DieDone {
			t.Fatalf("code = %q, want DieDone (%q)", code, consts.DieDone)
		}
	})

	t.Run("processing_phase_recovers_from_truncated_transition", func(t *testing.T) {
		progress := redirectSignalProgress(t)
		if err := writeSignalProgressFile([]byte{consts.UpdateGeoProcessing}); err != nil {
			t.Fatalf("write UpdateGeoProcessing: %v", err)
		}
		go func() {
			time.Sleep(20 * time.Millisecond)
			_ = os.WriteFile(progress, nil, 0644)
			time.Sleep(40 * time.Millisecond)
			_ = writeSignalProgressFile(append([]byte{consts.UpdateGeoError}, []byte("\nboom")...))
		}()

		code := waitForSignalResult(consts.UpdateGeoSend, consts.UpdateGeoDone, consts.UpdateGeoError)
		if code != consts.UpdateGeoError {
			t.Fatalf("code = %q, want UpdateGeoError (%q)", code, consts.UpdateGeoError)
		}
	})

	t.Run("permanently_empty_file_falls_back", func(t *testing.T) {
		progress := redirectSignalProgress(t)
		origAck := updateSignalAckWait
		updateSignalAckWait = 120 * time.Millisecond
		t.Cleanup(func() { updateSignalAckWait = origAck })

		if err := os.WriteFile(progress, nil, 0644); err != nil {
			t.Fatalf("write empty file: %v", err)
		}

		code := waitForSignalResult(consts.ReloadSend, consts.ReloadDone, consts.ReloadError)
		if code != 0 {
			t.Fatalf("code = %q, want 0 on permanently empty fallback", code)
		}
		got, _, err := readSignalProgressFile()
		if err != nil {
			t.Fatalf("readSignalProgressFile: %v", err)
		}
		if got != consts.ReloadDone {
			t.Fatalf("progress reset to %q, want ReloadDone (%q)", got, consts.ReloadDone)
		}
	})
}
