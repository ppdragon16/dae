// SPDX-License-Identifier: AGPL-3.0-only

package controlapi

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/daeuniverse/dae/pkg/config_parser"
)

func TestPatchRedirectClearAndFindTopBlockAccuracy(t *testing.T) {
	cfg := `my_group {
    dummy: 1
}

dns {
    routing {
        fallback: asis
    }
}

group {
    fb {
        redirect: us
        policy: min
    }
    plain {
        policy: min
    }
}

routing {
    fallback: direct
}
`
	// findNamedBlockRange must skip substring "my_group" and nested "dns { routing {} }".
	s, e, found, err := findNamedBlockRange(cfg, 0, "group")
	if err != nil || !found {
		t.Fatalf("findNamedBlockRange(group): found=%v err=%v", found, err)
	}
	if !strings.Contains(cfg[s:e], "fb {") {
		t.Fatalf("findNamedBlockRange(group) matched wrong block: %q", cfg[s:e])
	}
	rs, re, found, err := findNamedBlockRange(cfg, 0, "routing")
	if err != nil || !found {
		t.Fatalf("findNamedBlockRange(routing): found=%v err=%v", found, err)
	}
	if !strings.Contains(cfg[rs:re], "fallback: direct") {
		t.Fatalf("findNamedBlockRange(routing) matched nested dns.routing instead of top-level routing: %q", cfg[rs:re])
	}

	// Clearing an existing redirect must remove the line and keep config valid.
	cleared, err := PatchRedirect(cfg, "fb", "", nil)
	if err != nil {
		t.Fatalf("PatchRedirect clear: %v", err)
	}
	if strings.Contains(cleared, "redirect:") {
		t.Fatalf("cleared config still contains redirect line:\n%s", cleared)
	}
	if _, err := config_parser.Parse(cleared); err != nil {
		t.Fatalf("cleared config failed to parse: %v\n%s", err, cleared)
	}

	// Clearing a group without redirect must be a no-op (not insert "redirect: \n").
	unchanged, err := PatchRedirect(cfg, "plain", "", nil)
	if err != nil {
		t.Fatalf("PatchRedirect clear absent: %v", err)
	}
	if unchanged != cfg {
		t.Fatalf("PatchRedirect clear absent modified text:\n%s", unchanged)
	}
}

func TestFindSectionAndGroupFileIgnoreUnincludedBackups(t *testing.T) {
	dir := t.TempDir()
	incDir := filepath.Join(dir, "config.d")
	if err := os.MkdirAll(incDir, 0700); err != nil {
		t.Fatal(err)
	}
	entry := filepath.Join(dir, "config.dae")
	if err := os.WriteFile(entry, []byte("include {\n  config.d/active.dae\n}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	active := filepath.Join(incDir, "active.dae")
	backup := filepath.Join(incDir, "backup.dae")
	body := []byte("group {\n  proxy {\n    policy: min\n  }\n}\n")
	if err := os.WriteFile(active, body, 0600); err != nil {
		t.Fatal(err)
	}
	// Unincluded backup defines the exact same group and section.
	if err := os.WriteFile(backup, body, 0600); err != nil {
		t.Fatal(err)
	}

	files := NewFilesImpl(entry, filepath.Join(dir, "dae.log"), nil)
	name, err := files.FindGroupFile("proxy")
	if err != nil {
		t.Fatalf("FindGroupFile failed with unincluded backup present: %v", err)
	}
	if name != "config.d/active.dae" {
		t.Fatalf("FindGroupFile = %q, want config.d/active.dae", name)
	}
	secName, err := files.FindSectionFilePreferChild("group", "proxy")
	if err != nil {
		t.Fatalf("FindSectionFilePreferChild failed with unincluded backup present: %v", err)
	}
	if secName != "config.d/active.dae" {
		t.Fatalf("FindSectionFilePreferChild = %q, want config.d/active.dae", secName)
	}
}

func TestUIRejectsSymlinkIndexHTML(t *testing.T) {
	dir := t.TempDir()
	uiDir := filepath.Join(dir, "ui")
	if err := os.MkdirAll(uiDir, 0755); err != nil {
		t.Fatal(err)
	}
	secret := filepath.Join(dir, "secret.txt")
	if err := os.WriteFile(secret, []byte("TOP-SECRET"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(uiDir, "index.html")); err != nil {
		t.Fatal(err)
	}

	s := New(Config{Token: "k", UIDir: uiDir}, nil, nil, nil)
	req := httptest.NewRequest("GET", "/ui/", nil)
	rec := httptest.NewRecorder()
	s.routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("GET /ui/ with escaping index.html symlink = %d (body=%q), want 400", rec.Code, rec.Body.String())
	}
}

func TestConnectionCloseRejectsTrailingGarbage(t *testing.T) {
	s, _, _ := newTestServer(t, "k")
	req := httptest.NewRequest("DELETE", "/api/connections/12abc", nil)
	req.Header.Set("Authorization", "Bearer k")
	rec := httptest.NewRecorder()
	s.routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("DELETE /api/connections/12abc = %d (body=%q), want 400", rec.Code, rec.Body.String())
	}
}
