/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package trace

import "testing"

// TestNearestSymbolOnEmptyTable pins the guard: /proc/kallsyms with every
// address hidden (kptr_restrict) parses to no entry, and the lookup used to
// index kallsyms[-1] and panic. A symbol lookup must answer "unknown" instead.
// (Port of kdae 141b5678.)
func TestNearestSymbolOnEmptyTable(t *testing.T) {
	saved := kallsyms
	kallsyms = nil
	defer func() { kallsyms = saved }()

	if sym := NearestSymbol(0x1000); sym != (Symbol{}) {
		t.Fatalf("NearestSymbol on an empty table = %+v, want the zero Symbol", sym)
	}
}

// TestNearestSymbolPicksNearest keeps the real lookup honest around the guard:
// an address between two symbols resolves to the lower one, one past the last
// to the last, and one before the first to the first.
func TestNearestSymbolPicksNearest(t *testing.T) {
	saved := kallsyms
	kallsyms = []Symbol{
		{Name: "a", Addr: 0x1000},
		{Name: "b", Addr: 0x2000},
	}
	defer func() { kallsyms = saved }()

	for _, tc := range []struct {
		addr uint64
		want string
	}{
		{0x1000, "a"},
		{0x1800, "a"},
		{0x2000, "b"},
		{0x9999, "b"},
		{0x0800, "a"},
	} {
		if got := NearestSymbol(tc.addr); got.Name != tc.want {
			t.Errorf("NearestSymbol(%#x) = %q, want %q", tc.addr, got.Name, tc.want)
		}
	}
}
