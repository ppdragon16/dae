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
	"testing"
	"time"

	"github.com/daeuniverse/dae/common/consts"
)

func TestDieCommandRequestsGracefulShutdown(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root so internal.AutoSu is a no-op")
	}
	dir := t.TempDir()
	progress := filepath.Join(dir, "dae.progress")
	ready := filepath.Join(dir, "ready")
	origPid, origProgress := PidFilePath, SignalProgressFilePath
	PidFilePath, SignalProgressFilePath = filepath.Join(dir, "dae.pid"), progress
	defer func() { PidFilePath, SignalProgressFilePath = origPid, origProgress }()

	script := `trap 'printf "%s\nOK" "$DIE_DONE" > "$PROGRESS"; exit 0' HUP; touch "$READY"; while :; do sleep 1; done`
	daemon := exec.Command("sh", "-c", script)
	daemon.Env = append(os.Environ(),
		"PROGRESS="+progress,
		"READY="+ready,
		"DIE_DONE="+string(consts.DieDone),
	)
	if err := daemon.Start(); err != nil {
		t.Fatalf("start fake daemon: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- daemon.Wait() }()
	waited := false
	defer func() {
		if !waited {
			_ = daemon.Process.Kill()
			<-done
		}
	}()
	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, err := os.Stat(ready); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("fake daemon did not become ready")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := os.WriteFile(PidFilePath, []byte(strconv.Itoa(daemon.Process.Pid)), 0o644); err != nil {
		t.Fatalf("write pid file: %v", err)
	}

	dieCmd.Run(nil, nil)

	select {
	case err := <-done:
		waited = true
		if err != nil {
			t.Fatalf("fake daemon did not exit cleanly after HUP: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("fake daemon was not stopped by die")
	}
	code, content, err := readSignalProgressFile()
	if err != nil {
		t.Fatalf("read progress file: %v", err)
	}
	if code != consts.DieDone || content != "OK" {
		t.Fatalf("progress = %q/%q, want DieDone/OK", code, content)
	}
}
