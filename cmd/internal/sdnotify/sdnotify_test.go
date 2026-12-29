//go:build linux

/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package sdnotify

import (
	"errors"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestReadyWithoutSocket(t *testing.T) {
	t.Setenv("NOTIFY_SOCKET", "")
	if err := Ready(); !errors.Is(err, ErrNoSocket) {
		t.Fatalf("Ready() err = %v, want ErrNoSocket", err)
	}
}

func TestReadyAndReloadingSendDatagrams(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "notify.sock")
	pc, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: sock, Net: "unixgram"})
	if err != nil {
		t.Fatalf("ListenUnixgram: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	t.Setenv("NOTIFY_SOCKET", sock)

	readMsg := func() string {
		t.Helper()
		_ = pc.SetReadDeadline(time.Now().Add(time.Second))
		var buf [128]byte
		n, _, err := pc.ReadFromUnix(buf[:])
		if err != nil {
			t.Fatalf("ReadFromUnix: %v", err)
		}
		return string(buf[:n])
	}

	if err := Ready(); err != nil {
		t.Fatalf("Ready: %v", err)
	}
	if got := readMsg(); got != "READY=1" {
		t.Fatalf("Ready payload = %q, want READY=1", got)
	}

	if err := Reloading(); err != nil {
		t.Fatalf("Reloading: %v", err)
	}
	got := readMsg()
	const prefix = "RELOADING=1\nMONOTONIC_USEC="
	if !strings.HasPrefix(got, prefix) {
		t.Fatalf("Reloading payload = %q, want prefix %q", got, prefix)
	}
	usec, err := strconv.ParseInt(strings.TrimPrefix(got, prefix), 10, 64)
	if err != nil || usec <= 0 {
		t.Fatalf("invalid MONOTONIC_USEC in %q (err=%v)", got, err)
	}
}
