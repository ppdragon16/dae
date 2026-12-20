// SPDX-License-Identifier: AGPL-3.0-only

package trace

import (
	"testing"
)

func TestNearestSymbolHighBitUint64NoOverflow(t *testing.T) {
	orig := kallsyms
	defer func() { kallsyms = orig }()

	// Include addresses whose difference exceeds math.MaxInt64 so int(x.Addr - addr)
	// overflows and breaks binary search if subtraction is used instead of cmp.Compare.
	kallsyms = []Symbol{
		{Type: "T", Name: "low_sym", Addr: 0x0000000000001000},
		{Type: "T", Name: "kern_text_start", Addr: 0xffffffff81000000},
		{Type: "T", Name: "kern_func_a", Addr: 0xffffffff81001000},
		{Type: "T", Name: "kern_mod_b", Addr: 0xffffffffc0000000},
	}

	cases := []struct {
		addr uint64
		want string
	}{
		{0x0000000000001000, "low_sym"},
		{0x0000000000002000, "low_sym"},
		{0xffffffff81000000, "kern_text_start"},
		{0xffffffff81000500, "kern_text_start"},
		{0xffffffff81001000, "kern_func_a"},
		{0xffffffff81001abc, "kern_func_a"},
		{0xffffffffc0000123, "kern_mod_b"},
	}
	for _, tc := range cases {
		if got := NearestSymbol(tc.addr); got.Name != tc.want {
			t.Fatalf("NearestSymbol(0x%x) = %q, want %q", tc.addr, got.Name, tc.want)
		}
	}
}
