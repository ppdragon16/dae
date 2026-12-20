// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/daeuniverse/dae/pkg/config_parser"
)

func TestMarshalDnsStaticAndRedirectOnlyGroup(t *testing.T) {
	cfg := &Config{
		Global: Global{
			TproxyPort: 12345,
		},
		Group: []Group{
			{
				Name:     "fb",
				Redirect: "proxy",
				// Redirect-only group has nil Policy.
			},
		},
		Dns: Dns{
			Static: map[string]DnsStaticEntry{
				"nas": {
					A:    []string{"192.168.1.10"},
					AAAA: []string{"fd00::10"},
					TTL:  60,
				},
			},
			Routing: DnsRouting{
				Request:  DnsRequestRouting{Fallback: "asis"},
				Response: DnsResponseRouting{Fallback: "accept"},
			},
		},
		Routing: Routing{
			Fallback: "direct",
		},
	}

	rawOut, err := cfg.Marshal(2)
	if err != nil {
		t.Fatalf("Marshal failed on dns.static / redirect-only group: %v", err)
	}
	out := string(rawOut)
	if !strings.Contains(out, "static {") {
		t.Fatalf("Marshal output missing enclosing 'static {' block:\n%s", out)
	}
	if !strings.Contains(out, "nas {") {
		t.Fatalf("Marshal output missing 'nas {' entry:\n%s", out)
	}
	if !strings.Contains(out, "fb {") || !strings.Contains(out, `redirect:"proxy"`) {
		t.Fatalf("Marshal output missing redirect-only group:\n%s", out)
	}

	// Ensure the marshaled output parses cleanly with config_parser.
	if _, err := config_parser.Parse(out); err != nil {
		t.Fatalf("config_parser.Parse failed on marshaled output: %v\n%s", err, out)
	}
}

func TestFingerprintTracksInitiallyEmptyIncludeDir(t *testing.T) {
	dir := t.TempDir()
	incDir := filepath.Join(dir, "config.d")
	if err := os.MkdirAll(incDir, 0700); err != nil {
		t.Fatal(err)
	}
	entry := filepath.Join(dir, "config.dae")
	cfgText := "include {\n  config.d/*.dae\n}\nglobal {}\nrouting { fallback: direct }\n"
	if err := os.WriteFile(entry, []byte(cfgText), 0600); err != nil {
		t.Fatal(err)
	}

	fp1, ok := Fingerprint([]string{entry})
	if !ok {
		t.Fatal("Fingerprint returned ok=false")
	}

	// Adding a file to the previously empty include directory must change the fingerprint.
	if err := os.WriteFile(filepath.Join(incDir, "extra.dae"), []byte("group { g { policy: min } }\n"), 0600); err != nil {
		t.Fatal(err)
	}
	fp2, ok := Fingerprint([]string{entry})
	if !ok {
		t.Fatal("Fingerprint after adding include file returned ok=false")
	}
	if fp1 == fp2 {
		t.Fatal("Fingerprint did not change when a file was added to an initially empty include directory")
	}
}
