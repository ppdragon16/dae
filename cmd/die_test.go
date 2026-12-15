/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package cmd

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"
)

func TestDieCommandKillsDaemonWithSIGKILL(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root so internal.AutoSu is a no-op")
	}
	dir := t.TempDir()
	origPid := PidFilePath
	PidFilePath = filepath.Join(dir, "dae.pid")
	defer func() { PidFilePath = origPid }()

	daemon := exec.Command("sleep", "60")
	if err := daemon.Start(); err != nil {
		t.Fatalf("start fake daemon: %v", err)
	}
	defer func() {
		_ = daemon.Process.Kill()
		_ = daemon.Wait()
	}()
	if err := os.WriteFile(PidFilePath, []byte(strconv.Itoa(daemon.Process.Pid)), 0o644); err != nil {
		t.Fatalf("write pid file: %v", err)
	}

	dieCmd.Run(nil, nil)

	done := make(chan error, 1)
	go func() { done <- daemon.Wait() }()
	select {
	case err := <-done:
		exitErr, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatalf("fake daemon exit error = %v, want signal termination", err)
		}
		status, ok := exitErr.Sys().(syscall.WaitStatus)
		if !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL {
			t.Fatalf("fake daemon wait status = %v, want SIGKILL", exitErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("die command did not kill the fake daemon")
	}
}
