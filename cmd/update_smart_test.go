/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package cmd

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/config"
	"github.com/daeuniverse/dae/control"
	log "github.com/daeuniverse/dae/pkg/logger"
)

func TestDiffConfigSections(t *testing.T) {
	dir := t.TempDir()
	cfgFile := filepath.Join(dir, "config.dae")
	if err := os.WriteFile(cfgFile, []byte(`global {}
routing {}
`), 0o640); err != nil {
		t.Fatal(err)
	}
	old, _, err := readConfig(cfgFile)
	if err != nil {
		t.Fatal(err)
	}
	fresh, _, err := readConfig(cfgFile)
	if err != nil {
		t.Fatal(err)
	}
	if diff := diffConfig(old, fresh); diff.any() {
		t.Fatalf("identical config reported diff: %+v", diff)
	}

	next := *old
	next.Api.Token = "new-token"
	if diff := diffConfig(old, &next); !diff.Api || diff.any() != true {
		t.Fatalf("api change diff = %+v", diff)
	}
	next = *old
	next.Dns.EnableCache = !old.Dns.EnableCache
	if diff := diffConfig(old, &next); !diff.Dns || diff.Api || diff.Global || diff.Dynamic || diff.Routing {
		t.Fatalf("dns change diff = %+v", diff)
	}
	next = *old
	next.Global.LogLevel = "debug"
	if diff := diffConfig(old, &next); !diff.Global || diff.Dns || diff.Api || diff.Dynamic || diff.Routing {
		t.Fatalf("global change diff = %+v", diff)
	}
	next = *old
	next.Group = append([]config.Group(nil), old.Group...)
	next.Group = append(next.Group, config.Group{Name: "new-group"})
	if !diffConfig(old, &next).Dynamic {
		t.Fatal("group change was not detected")
	}
}

func TestSmartUpdateNoChangesLogs(t *testing.T) {
	dir := t.TempDir()
	cfgFile := filepath.Join(dir, "config.dae")
	if err := os.WriteFile(cfgFile, []byte(`global {}
routing {}
`), 0o640); err != nil {
		t.Fatal(err)
	}
	conf, _, err := readConfig(cfgFile)
	if err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	oldOut := log.GetOutput()
	oldLevel := log.GetLevel()
	log.SetOutput(&buf)
	log.SetLevel(log.WarnLevel)
	defer func() {
		log.SetOutput(oldOut)
		log.SetLevel(oldLevel)
	}()

	var confMu sync.RWMutex
	if err := smartUpdate(&control.ControlPlane{}, conf, &confMu, cfgFile); err != nil {
		t.Fatal(err)
	}
	if got := buf.String(); !strings.Contains(got, "No configuration or geo asset changes") {
		t.Fatalf("no-change smart update did not log a result: %q", got)
	}
}

func TestSnapshotGeoAssetsDetectsChanges(t *testing.T) {
	dir := t.TempDir()
	assetDir := filepath.Join(dir, "assets")
	if err := os.MkdirAll(assetDir, 0o750); err != nil {
		t.Fatal(err)
	}
	baseTime := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	writeAsset := func(name, content string, mtime time.Time) string {
		t.Helper()
		p := filepath.Join(assetDir, name)
		if err := os.WriteFile(p, []byte(content), 0o640); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, mtime, mtime); err != nil {
			t.Fatal(err)
		}
		return p
	}
	writeAsset("geosite.dat", "gs1", baseTime)
	writeAsset("geoip.dat", "gi1", baseTime)
	writeAsset("geoip.mmdb", "mm1", baseTime)
	writeAsset("custom.dat", "cu1", baseTime)

	cfgFile := filepath.Join(dir, "config.dae")
	if err := os.WriteFile(cfgFile, []byte(`global {}
dns {
  no_optimistic_cache: 'geosite:cn'
  upstream {
    local: 'udp://127.0.0.1:53'
  }
  routing {
    request {
      qname(ext:'custom.dat:nocache') -> local
      fallback: asis
    }
    response {
      fallback: accept
    }
  }
}
routing {
  dip(geoip:cn) -> direct
  dip(mmdb:country/iso_code=cn) -> direct
  fallback: direct
}
`), 0o640); err != nil {
		t.Fatal(err)
	}
	conf, _, err := readConfig(cfgFile)
	if err != nil {
		t.Fatal(err)
	}
	extern := []string{assetDir}
	snap1 := snapshotGeoAssets(conf, extern)
	if _, ok := snap1.dns["geosite.dat"]; !ok {
		t.Fatalf("expected geosite.dat from no_optimistic_cache in dns snapshot: %+v", snap1.dns)
	}
	if _, ok := snap1.dns["custom.dat"]; !ok {
		t.Fatalf("expected custom.dat from ext: rule in dns snapshot: %+v", snap1.dns)
	}
	if _, ok := snap1.routing["geoip.dat"]; !ok {
		t.Fatalf("expected geoip.dat in routing snapshot: %+v", snap1.routing)
	}
	if _, ok := snap1.routing["geoip.mmdb"]; !ok {
		t.Fatalf("expected geoip.mmdb in routing snapshot: %+v", snap1.routing)
	}

	// Updating only geoip.mmdb must mark routing changed and leave dns unchanged.
	writeAsset("geoip.mmdb", "mm2-larger", baseTime.Add(time.Minute))
	snap2 := snapshotGeoAssets(conf, extern)
	if !maps.Equal(snap1.dns, snap2.dns) {
		t.Fatalf("dns snapshot unexpectedly changed: %+v vs %+v", snap1.dns, snap2.dns)
	}
	if maps.Equal(snap1.routing, snap2.routing) {
		t.Fatalf("routing snapshot did not detect geoip.mmdb change")
	}

	// Updating custom.dat mtime only must mark dns changed and leave routing unchanged.
	writeAsset("custom.dat", "cu1", baseTime.Add(2*time.Minute))
	snap3 := snapshotGeoAssets(conf, extern)
	if maps.Equal(snap2.dns, snap3.dns) {
		t.Fatalf("dns snapshot did not detect custom.dat mtime change")
	}
	if !maps.Equal(snap2.routing, snap3.routing) {
		t.Fatalf("routing snapshot unexpectedly changed on custom.dat update")
	}

	// Same-size, same-mtime atomic replacement of geoip.dat (new inode/ctime)
	// must mark routing changed and leave dns unchanged.
	tmpGeoIP := filepath.Join(assetDir, "geoip.dat.new")
	if err := os.WriteFile(tmpGeoIP, []byte("gi2"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(tmpGeoIP, baseTime, baseTime); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmpGeoIP, filepath.Join(assetDir, "geoip.dat")); err != nil {
		t.Fatal(err)
	}
	snap4 := snapshotGeoAssets(conf, extern)
	if maps.Equal(snap3.routing, snap4.routing) {
		t.Fatalf("routing snapshot did not detect same-size same-mtime atomic replacement of geoip.dat")
	}
	if !maps.Equal(snap3.dns, snap4.dns) {
		t.Fatalf("dns snapshot unexpectedly changed on geoip.dat replacement")
	}
}

func TestSmartAndAllUpdateUnsupportedGlobalFallsBack(t *testing.T) {
	dir := t.TempDir()
	cfgFile := filepath.Join(dir, "config.dae")
	if err := os.WriteFile(cfgFile, []byte(`global {
  tproxy_port: 12345
}
routing {}
`), 0o640); err != nil {
		t.Fatal(err)
	}
	oldConf, _, err := readConfig(cfgFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgFile, []byte(`global {
  tproxy_port: 12346
}
routing {}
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
			if !errors.Is(err, errSmartFallback) {
				t.Fatalf("err = %v, want errSmartFallback", err)
			}
		})
	}
}

func TestUpdateConcurrentGuards(t *testing.T) {
	dir := t.TempDir()
	cfgFile := filepath.Join(dir, "config.dae")
	if err := os.WriteFile(cfgFile, []byte("global {}\nrouting {}\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	conf, _, err := readConfig(cfgFile)
	if err != nil {
		t.Fatal(err)
	}
	var confMu sync.RWMutex

	t.Run("smart blocked by api", func(t *testing.T) {
		p := &control.ControlPlane{}
		p.UpdatingApi.Store(true)
		if err := smartUpdate(p, conf, &confMu, cfgFile); err == nil || !strings.Contains(err.Error(), "another update is in progress") {
			t.Fatalf("err = %v, want busy error", err)
		}
	})
	t.Run("all blocked by api", func(t *testing.T) {
		p := &control.ControlPlane{}
		p.UpdatingApi.Store(true)
		if err := allUpdateWithPostAction(context.Background(), p, conf, nil, &confMu, cfgFile, nil, nil); err == nil || !strings.Contains(err.Error(), "another update is in progress") {
			t.Fatalf("err = %v, want busy error", err)
		}
	})
	t.Run("geo blocked by api", func(t *testing.T) {
		p := &control.ControlPlane{}
		p.UpdatingApi.Store(true)
		if err := updateGeo(p, conf, nil, &confMu, cfgFile, nil); err == nil || !strings.Contains(err.Error(), "another update is in progress") {
			t.Fatalf("err = %v, want busy error", err)
		}
	})
	t.Run("shared UpdatingHot skips overlapping signal without clobbering progress", func(t *testing.T) {
		orig := SignalProgressFilePath
		SignalProgressFilePath = filepath.Join(t.TempDir(), "progress")
		defer func() { SignalProgressFilePath = orig }()

		p := &control.ControlPlane{}
		started := make(chan struct{})
		release := make(chan struct{})
		done := make(chan struct{})
		go func() {
			defer close(done)
			runUpdateSignal("update-geo", "geo",
				consts.UpdateGeoProcessing, consts.UpdateGeoDone, consts.UpdateGeoError,
				&p.UpdatingHot, false, func() error {
					close(started)
					<-release
					return nil
				})
		}()
		<-started
		subRan := false
		runUpdateSignal("update-sub", "subscriptions",
			consts.UpdateSubProcessing, consts.UpdateSubDone, consts.UpdateSubError,
			&p.UpdatingHot, false, func() error {
				subRan = true
				return nil
			})
		if subRan {
			t.Fatal("overlapping update-sub ran while update-geo held UpdatingHot")
		}
		code, _, err := readSignalProgressFile()
		if err != nil || code != consts.UpdateGeoProcessing {
			t.Fatalf("overlapping signal clobbered progress: code=%q err=%v, want %q", code, err, consts.UpdateGeoProcessing)
		}
		close(release)
		<-done
		code, _, err = readSignalProgressFile()
		if err != nil || code != consts.UpdateGeoDone {
			t.Fatalf("final progress: code=%q err=%v, want %q", code, err, consts.UpdateGeoDone)
		}
	})
}
