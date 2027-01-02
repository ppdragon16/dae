/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package cmd

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/daeuniverse/dae/config"
	"github.com/daeuniverse/dae/control"
)

func TestSmartAndAllUpdateRejectInvalidApiConfig(t *testing.T) {
	dir := t.TempDir()
	cfgFile := filepath.Join(dir, "config.dae")
	if err := os.WriteFile(cfgFile, []byte(`global {}
routing {}
`), 0o640); err != nil {
		t.Fatal(err)
	}
	oldConf, _, err := readConfig(cfgFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgFile, []byte(`global {}
routing {}
api {
  listen: '127.0.0.1:1112'
}
`), 0o640); err != nil {
		t.Fatal(err)
	}
	var confMu sync.RWMutex
	for _, tc := range []struct {
		name     string
		forceAll bool
	}{
		{"smart", false},
		{"all", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			confCopy := *oldConf
			err := runConfigUpdate(context.Background(), &control.ControlPlane{}, &confCopy, nil, &confMu, cfgFile, nil, tc.forceAll, nil)
			if err == nil || !strings.Contains(err.Error(), "requires api.token") {
				t.Fatalf("err = %v, want api.token validation error", err)
			}
		})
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
	if err := startControlAPIServer(cfgFile, nil, oldApi, "info", ""); err != nil {
		t.Fatalf("start old API: %v", err)
	}
	defer stopControlAPIServer()
	if controlAPIServer == nil {
		t.Fatal("old API server was not created")
	}

	newApi := oldApi
	newApi.Listen = "127.0.0.1:99999" // invalid port: Start fails after closing old
	if err := updateControlAPIServer(cfgFile, nil, oldApi, newApi, "info", ""); err == nil {
		t.Fatal("invalid listen address unexpectedly succeeded")
	}
	if controlAPIServer == nil {
		t.Fatal("previous API server was not restored after failed update")
	}
}

func TestRunDeferredReloadAPIRestartSyncsConfAndLogLevel(t *testing.T) {
	oldApi := config.Api{Listen: "127.0.0.1:1111", Token: "old"}
	newApi := config.Api{Listen: "127.0.0.1:2222", Token: "new"}

	t.Run("canceled restart leaves conf.Api at oldApi", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		var confMu sync.RWMutex
		conf := &config.Config{Api: oldApi}
		plane := &control.ControlPlane{}
		called := false
		runDeferredAPIRestart(ctx, 50*time.Millisecond, "[Reload]", "cfg", plane, conf, &confMu, newApi, "", func(_ string, _ *control.ControlPlane, _, _ config.Api, _, _ string) error {
			called = true
			return nil
		})
		if called {
			t.Fatal("apply should not run after cancellation")
		}
		if conf.Api != oldApi {
			t.Fatalf("conf.Api = %+v, want %+v", conf.Api, oldApi)
		}
	})

	t.Run("failed restart keeps conf.Api at oldApi", func(t *testing.T) {
		var confMu sync.RWMutex
		conf := &config.Config{Api: oldApi, Global: config.Global{LogLevel: "info"}}
		plane := &control.ControlPlane{}
		runDeferredAPIRestart(context.Background(), time.Millisecond, "[Reload]", "cfg", plane, conf, &confMu, newApi, "", func(_ string, _ *control.ControlPlane, gotOld, gotNew config.Api, gotLog, _ string) error {
			if gotOld != oldApi || gotNew != newApi || gotLog != "info" {
				t.Errorf("unexpected args: old=%+v new=%+v log=%q", gotOld, gotNew, gotLog)
			}
			return errors.New("port busy")
		})
		if conf.Api != oldApi {
			t.Fatalf("conf.Api = %+v after failed restart, want %+v", conf.Api, oldApi)
		}
	})

	t.Run("successful restart reads latest logLevel and commits conf.Api", func(t *testing.T) {
		var confMu sync.RWMutex
		conf := &config.Config{Api: oldApi, Global: config.Global{LogLevel: "info"}}
		plane := &control.ControlPlane{}
		done := make(chan struct{})
		var gotOld, gotNew config.Api
		var gotLog string
		go func() {
			defer close(done)
			runDeferredAPIRestart(context.Background(), 20*time.Millisecond, "[Reload]", "cfg", plane, conf, &confMu, newApi, "", func(_ string, _ *control.ControlPlane, o, n config.Api, l, _ string) error {
				gotOld, gotNew, gotLog = o, n, l
				return nil
			})
		}()
		// Simulate a concurrent global update changing log_level during the deferred window.
		confMu.Lock()
		conf.Global.LogLevel = "debug"
		confMu.Unlock()
		<-done

		if gotOld != oldApi || gotNew != newApi || gotLog != "debug" {
			t.Fatalf("apply got old=%+v new=%+v log=%q, want old=%+v new=%+v log=debug", gotOld, gotNew, gotLog, oldApi, newApi)
		}
		confMu.RLock()
		finalApi := conf.Api
		confMu.RUnlock()
		if finalApi != newApi {
			t.Fatalf("conf.Api = %+v after successful restart, want %+v", finalApi, newApi)
		}
	})
}
