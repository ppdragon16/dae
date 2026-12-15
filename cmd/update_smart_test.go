/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package cmd

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/daeuniverse/dae/config"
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
