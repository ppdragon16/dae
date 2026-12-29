/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package assets

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestGetLocationAssetNamesTheEnvironmentVariable pins the not-found error: it
// must say whether this process saw DAE_LOCATION_ASSET, because a value exported
// in an interactive shell never reaches a daemon started by systemd, and the
// directory must be listed exactly once (it used to be appended twice in this
// branch).
func TestGetLocationAssetNamesTheEnvironmentVariable(t *testing.T) {
	externDir := t.TempDir()
	envDir := t.TempDir()
	t.Setenv("DAE_LOCATION_ASSET", envDir)

	f := NewLocationFinder([]string{externDir})
	_, err := f.GetLocationAsset("missing.dat")
	if err == nil {
		t.Fatal("expected a not-found error")
	}
	msg := err.Error()
	if !strings.Contains(msg, fmt.Sprintf("DAE_LOCATION_ASSET=%q", envDir)) {
		t.Fatalf("error does not name DAE_LOCATION_ASSET: %v", err)
	}
	// The searched list is the bracketed part; every directory must appear in it
	// exactly once (the DAE_LOCATION_ASSET branch used to append externDirs
	// twice). The env dir legitimately appears a second time in the trailing
	// note that names the variable.
	open := strings.Index(msg, "[")
	closeIdx := strings.Index(msg, "]")
	if open < 0 || closeIdx < open {
		t.Fatalf("error does not list the searched directories: %v", err)
	}
	list := msg[open+1 : closeIdx]
	if got := strings.Count(list, envDir); got != 1 {
		t.Fatalf("DAE_LOCATION_ASSET directory appears %d times in the search list, want once: %v", got, err)
	}
	if got := strings.Count(list, externDir); got != 1 {
		t.Fatalf("external dir appears %d times in the search list, want once: %v", got, err)
	}
}

// TestGetLocationAssetSaysWhenTheVariableIsUnset covers the other half: the
// daemon's own environment is the only place the value is read from.
func TestGetLocationAssetSaysWhenTheVariableIsUnset(t *testing.T) {
	t.Setenv("DAE_LOCATION_ASSET", "")

	f := NewLocationFinder([]string{t.TempDir()})
	_, err := f.GetLocationAsset("missing.dat")
	if err == nil {
		t.Fatal("expected a not-found error")
	}
	if !strings.Contains(err.Error(), "DAE_LOCATION_ASSET is not set") {
		t.Fatalf("error does not report the unset variable: %v", err)
	}
}

func TestXdgDataDirs(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_DATA_HOME", "")
	t.Setenv("XDG_DATA_DIRS", "")

	got := xdgDataDirs()
	want := []string{filepath.Join(home, ".local", "share"), "/usr/local/share", "/usr/share"}
	if !slices.Equal(got, want) {
		t.Fatalf("default xdgDataDirs = %v, want %v", got, want)
	}

	customHome := t.TempDir()
	customA := t.TempDir()
	customB := t.TempDir()
	t.Setenv("XDG_DATA_HOME", customHome+"/")
	t.Setenv("XDG_DATA_DIRS", "relative/path:"+customA+"/:"+customHome+":"+customB+":"+customA)

	got = xdgDataDirs()
	want = []string{customHome, customA, customB}
	if !slices.Equal(got, want) {
		t.Fatalf("custom xdgDataDirs = %v, want %v", got, want)
	}

	// Verify tilde expansion works for XDG_DATA_HOME.
	t.Setenv("XDG_DATA_HOME", "~/custom-data")
	t.Setenv("XDG_DATA_DIRS", "relative-only")
	got = xdgDataDirs()
	want = []string{filepath.Join(home, "custom-data"), "/usr/local/share", "/usr/share"}
	if !slices.Equal(got, want) {
		t.Fatalf("tilde xdgDataDirs = %v, want %v", got, want)
	}
}

func TestGetLocationAssetFindsInXdgDataHome(t *testing.T) {
	t.Setenv("DAE_LOCATION_ASSET", "")
	dataHome := t.TempDir()
	t.Setenv("XDG_DATA_HOME", dataHome)
	assetDir := filepath.Join(dataHome, "dae")
	if err := os.MkdirAll(assetDir, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	assetPath := filepath.Join(assetDir, "geoip.dat")
	if err := os.WriteFile(assetPath, []byte("ok"), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	f := NewLocationFinder([]string{t.TempDir()})
	found, err := f.GetLocationAsset("geoip.dat")
	if err != nil {
		t.Fatalf("GetLocationAsset: %v", err)
	}
	if found != assetPath {
		t.Fatalf("found = %q, want %q", found, assetPath)
	}
}
