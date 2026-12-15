/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package cmd

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/daeuniverse/dae/config"
)

func TestSignalUpdateApiRejectsInvalidConfig(t *testing.T) {
	dir := t.TempDir()
	cfgFile := filepath.Join(dir, "config.dae")
	if err := os.WriteFile(cfgFile, []byte(`global {}
routing {}
api {
  listen: '127.0.0.1:1112'
}
`), 0o640); err != nil {
		t.Fatal(err)
	}
	origProgress := SignalProgressFilePath
	SignalProgressFilePath = filepath.Join(dir, "progress")
	defer func() { SignalProgressFilePath = origProgress }()

	err := signalUpdateApi(cfgFile)(context.Background())
	if err == nil || !strings.Contains(err.Error(), "requires api.token") {
		t.Fatalf("err = %v, want api.token validation error", err)
	}
	if _, statErr := os.Stat(SignalProgressFilePath); !os.IsNotExist(statErr) {
		t.Fatalf("invalid api update wrote the progress marker: %v", statErr)
	}
}

func TestUpdateControlAPIServerRestoresPreviousOnStartFailure(t *testing.T) {
	dir := t.TempDir()
	cfgFile := filepath.Join(dir, "config.dae")
	if err := os.WriteFile(cfgFile, []byte(`global {}
routing {}
`), 0o640); err != nil {
		t.Fatal(err)
	}
	oldApi := config.Api{Listen: "127.0.0.1:0", Token: "old-token"}
	if err := startControlAPIServer(cfgFile, dir, nil, oldApi, "info", ""); err != nil {
		t.Fatalf("start old API: %v", err)
	}
	defer stopControlAPIServer()
	if controlAPIServer == nil {
		t.Fatal("old API server was not created")
	}

	newApi := oldApi
	newApi.Listen = "127.0.0.1:99999" // invalid port: Start fails after closing old
	if err := updateControlAPIServer(cfgFile, dir, nil, oldApi, newApi, "info", ""); err == nil {
		t.Fatal("invalid listen address unexpectedly succeeded")
	}
	if controlAPIServer == nil {
		t.Fatal("previous API server was not restored after failed update")
	}
}
