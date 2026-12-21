package config

import (
	"testing"
	"time"
)

func TestPatchGroupCheckIntervals(t *testing.T) {
	t.Run("clamps below 2s floor", func(t *testing.T) {
		groups := []Group{{Name: "g1", CheckInterval: 500 * time.Millisecond}}
		if err := PatchGroupCheckIntervals(groups); err != nil {
			t.Fatalf("PatchGroupCheckIntervals: %v", err)
		}
		if groups[0].CheckInterval != 2*time.Second {
			t.Fatalf("CheckInterval = %v, want 2s", groups[0].CheckInterval)
		}
	})

	t.Run("rejects negative interval", func(t *testing.T) {
		groups := []Group{{Name: "g1", CheckInterval: -1 * time.Second}}
		if err := PatchGroupCheckIntervals(groups); err == nil {
			t.Fatalf("expected error for negative group check_interval")
		}
	})
}
