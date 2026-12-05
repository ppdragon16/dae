// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFingerprintTracksContentAndDirectory(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "a.dae")
	b := filepath.Join(dir, "b.dae")
	if err := os.WriteFile(a, []byte("global {\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(b, []byte("node {\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	fp1, ok := Fingerprint([]string{a, b})
	if !ok {
		t.Fatal("fingerprint failed")
	}
	// Entry order must not matter.
	fp1rev, ok := Fingerprint([]string{b, a})
	if !ok {
		t.Fatal("fingerprint failed")
	}
	if fp1 != fp1rev {
		t.Fatalf("fingerprint depends on entry order")
	}

	// Rewriting identical content (new mtime) keeps the fingerprint: a
	// subscription re-download that produced the same bytes must not trigger a
	// reparse.
	if err := os.WriteFile(b, []byte("node {\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if fp2, _ := Fingerprint([]string{a, b}); fp2 != fp1 {
		t.Fatalf("identical content changed the fingerprint")
	}

	// Editing an entry changes it.
	if err := os.WriteFile(b, []byte("node {\n    x: 'y'\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fp3, ok := Fingerprint([]string{a, b})
	if !ok {
		t.Fatal("fingerprint failed")
	}
	if fp3 == fp1 {
		t.Fatalf("edited entry kept the fingerprint")
	}

	// A new file next to the entries changes it too: it may match an include
	// glob the merge was not told about.
	if err := os.WriteFile(filepath.Join(dir, "c.dae"), []byte("#\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if fp4, _ := Fingerprint([]string{a, b}); fp4 == fp3 {
		t.Fatalf("new file in the include directory kept the fingerprint")
	}

	// A missing entry reports "no fingerprint", never a silent cache hit.
	if _, ok := Fingerprint([]string{filepath.Join(dir, "missing.dae")}); ok {
		t.Fatalf("missing entry produced a fingerprint")
	}
}
