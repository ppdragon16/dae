/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestReparseDnsSectionForUpdate pins what DNS hot updates (`dae update` / `dae update geo`) see when they
// re-reads the config file: defaults are applied to omitted fields (so a hot
// update must not silently flip optimistic_cache to false), the new options are
// carried over, and the same value checks run as on a full load.
func TestReparseDnsSectionForUpdate(t *testing.T) {
	write := func(t *testing.T, body string) *ControlPlane {
		t.Helper()
		path := filepath.Join(t.TempDir(), "config.dae")
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
		return &ControlPlane{cfgFile: path}
	}

	t.Run("defaults apply to omitted fields", func(t *testing.T) {
		c := write(t, "dns {\n  upstream {\n    u: 'udp://1.1.1.1:53'\n  }\n}\n")
		dnsCfg, err := c.reparseDnsSection()
		if err != nil {
			t.Fatalf("reparseDnsSection: %v", err)
		}
		if !dnsCfg.OptimisticCache {
			t.Fatal("optimistic_cache defaulted to false on the update path")
		}
		if dnsCfg.CacheStaleWindow != time.Hour {
			t.Fatalf("cache_stale_window = %v, want 1h", dnsCfg.CacheStaleWindow)
		}
		if dnsCfg.MinSaveTtl != 15*time.Second {
			t.Fatalf("min_save_ttl = %v, want 15s", dnsCfg.MinSaveTtl)
		}
		if !dnsCfg.EnableCache {
			t.Fatal("enable_cache defaulted to false on the update path")
		}
	})

	t.Run("explicit values are carried over", func(t *testing.T) {
		c := write(t, `dns {
  optimistic_cache: false
  cache_stale_window: 10m
  min_save_ttl: 5s
  no_optimistic_cache {
    'suffix:lan'
    'full:dyn.example.com'
  }
}
`)
		dnsCfg, err := c.reparseDnsSection()
		if err != nil {
			t.Fatalf("reparseDnsSection: %v", err)
		}
		if dnsCfg.OptimisticCache {
			t.Fatal("optimistic_cache should be false")
		}
		if dnsCfg.CacheStaleWindow != 10*time.Minute {
			t.Fatalf("cache_stale_window = %v, want 10m", dnsCfg.CacheStaleWindow)
		}
		if dnsCfg.MinSaveTtl != 5*time.Second {
			t.Fatalf("min_save_ttl = %v, want 5s", dnsCfg.MinSaveTtl)
		}
		if got := dnsCfg.NoOptimisticCache; len(got) != 2 || got[0] != "suffix:lan" || got[1] != "full:dyn.example.com" {
			t.Fatalf("no_optimistic_cache = %v", got)
		}
	})

	t.Run("omitted dns section synthesizes defaults", func(t *testing.T) {
		c := write(t, "global {}\nrouting {}\n")
		dnsCfg, err := c.reparseDnsSection()
		if err != nil {
			t.Fatalf("reparseDnsSection(omitted dns): %v", err)
		}
		if !dnsCfg.EnableCache || !dnsCfg.OptimisticCache {
			t.Fatalf("expected defaults applied for omitted dns section, got enable_cache=%v optimistic_cache=%v",
				dnsCfg.EnableCache, dnsCfg.OptimisticCache)
		}
	})

	t.Run("invalid policy values are rejected", func(t *testing.T) {
		cases := []struct {
			body  string
			field string
		}{
			{"dns {\n  cache_stale_window: -1s\n}\n", "cache_stale_window"},
			{"dns {\n  min_save_ttl: 500ms\n}\n", "min_save_ttl"},
		}
		for _, tc := range cases {
			c := write(t, tc.body)
			_, err := c.reparseDnsSection()
			if err == nil || !strings.Contains(err.Error(), tc.field) {
				t.Fatalf("error = %v, want one naming %q", err, tc.field)
			}
		}
	})
}
