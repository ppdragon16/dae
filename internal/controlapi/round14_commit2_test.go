package controlapi

import (
	"errors"
	"testing"
)

func TestPatchStaticEntryEnforcesCASWhenStaticBlockAbsent(t *testing.T) {
	cfg := "dns {\n  upstream {\n    googledns: 'udp://8.8.8.8:53'\n  }\n}\n"
	wantEntry := StaticEntry{A: []string{"1.1.1.1"}}
	nonEmptyExpect := &StaticEntry{A: []string{"9.9.9.9"}}

	_, err := PatchStaticEntry(cfg, "example.com", wantEntry, nonEmptyExpect)
	var conflict *ConflictError
	if !errors.As(err, &conflict) {
		t.Fatalf("PatchStaticEntry with absent static block and non-empty expect err = %v, want *ConflictError", err)
	}

	// Empty expect succeeds and inserts static { } block.
	patched, err := PatchStaticEntry(cfg, "example.com", wantEntry, &StaticEntry{})
	if err != nil {
		t.Fatalf("PatchStaticEntry with empty expect failed: %v", err)
	}
	if patched == cfg {
		t.Fatal("expected patched config to include new static block")
	}
}
