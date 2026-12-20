// SPDX-License-Identifier: AGPL-3.0-only

package common

import "testing"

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
