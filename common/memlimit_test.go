// SPDX-License-Identifier: AGPL-3.0-only

package common

import (
	"os"
	"path/filepath"
	"testing"
)

func TestComputeBufferBudgetsForLimit(t *testing.T) {
	cases := []struct {
		name      string
		limit     int64
		wantUser  int64
		wantQuic  int
	}{
		{"unknown", 0, maxPoolBudget, maxQuicRingBudget},
		{"32MiB", 32 << 20, 8 << 20, 1 << 20},
		{"64MiB", 64 << 20, 16 << 20, 2 << 20},
		{"128MiB", 128 << 20, 32 << 20, 4 << 20},
		{"256MiB", 256 << 20, 64 << 20, 8 << 20},
		{"4GiB", 4 << 30, 64 << 20, 8 << 20},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			u, q := computeBufferBudgetsForLimit(tc.limit)
			if u != tc.wantUser || q != tc.wantQuic {
				t.Fatalf("limit=%d: got (%d, %d), want (%d, %d)", tc.limit, u, q, tc.wantUser, tc.wantQuic)
			}
		})
	}
}

func TestComputeBufferBudgetsEnvOverride(t *testing.T) {
	t.Setenv("DAE_BUFFER_BUDGET_MB", "16")
	u, q := ComputeBufferBudgets()
	if u != 16<<20 || q != 2<<20 {
		t.Fatalf("DAE_BUFFER_BUDGET_MB=16: got (%d, %d), want (%d, %d)", u, q, 16<<20, 2<<20)
	}
}

func TestReadCgroupMemoryLimitSystemdV2Hierarchy(t *testing.T) {
	writeFile := func(path, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("service tighter than slice", func(t *testing.T) {
		root := t.TempDir()
		procCgroup := filepath.Join(t.TempDir(), "cgroup")
		writeFile(procCgroup, "0::/user.slice/dae.service\n")
		writeFile(filepath.Join(root, "memory.max"), "max\n")
		writeFile(filepath.Join(root, "user.slice", "memory.max"), "134217728\n")              // 128 MiB
		writeFile(filepath.Join(root, "user.slice", "dae.service", "memory.max"), "67108864\n") // 64 MiB

		if got := readCgroupMemoryLimit(procCgroup, root); got != 64<<20 {
			t.Fatalf("got %d, want %d", got, int64(64<<20))
		}
	})

	t.Run("parent slice tighter than service", func(t *testing.T) {
		root := t.TempDir()
		procCgroup := filepath.Join(t.TempDir(), "cgroup")
		writeFile(procCgroup, "0::/user.slice/dae.service\n")
		writeFile(filepath.Join(root, "memory.max"), "max\n")
		writeFile(filepath.Join(root, "user.slice", "memory.max"), "96000000\n")
		writeFile(filepath.Join(root, "user.slice", "dae.service", "memory.max"), "max\n")

		if got := readCgroupMemoryLimit(procCgroup, root); got != 96000000 {
			t.Fatalf("got %d, want 96000000", got)
		}
	})

	t.Run("cgroup v1 hierarchy and fallback", func(t *testing.T) {
		root := t.TempDir()
		procCgroup := filepath.Join(t.TempDir(), "cgroup")
		writeFile(procCgroup, "4:cpu,memory:/system.slice/dae.service\n")
		writeFile(filepath.Join(root, "memory", "system.slice", "memory.limit_in_bytes"), "50331648\n") // 48 MiB
		writeFile(filepath.Join(root, "memory", "system.slice", "dae.service", "memory.limit_in_bytes"), "9223372036854771712\n")

		if got := readCgroupMemoryLimit(procCgroup, root); got != 48<<20 {
			t.Fatalf("got %d, want %d", got, int64(48<<20))
		}

		// Missing /proc/self/cgroup still falls back to direct root files.
		writeFile(filepath.Join(root, "memory.max"), "33554432\n") // 32 MiB
		if got := readCgroupMemoryLimit(filepath.Join(t.TempDir(), "missing"), root); got != 32<<20 {
			t.Fatalf("fallback got %d, want %d", got, int64(32<<20))
		}
	})
}
