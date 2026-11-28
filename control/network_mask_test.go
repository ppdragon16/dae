// SPDX-License-Identifier: AGPL-3.0-only

package control

import "testing"

// TestFormatNetworkMask pins the compact letters dae_dialer.html renders in its
// network column: bit i is network type i (tcp4, tcp6, udp4, udp6).
func TestFormatNetworkMask(t *testing.T) {
	for _, tc := range []struct {
		mask uint32
		want string
	}{
		// Order follows createCheckOptions: tcp6, tcp4, udp6, udp4.
		{0b0000, ""},
		{0b0001, "t4"},
		{0b0010, "t6"},
		{0b0100, "u4"},
		{0b1000, "u6"},
		{0b0011, "t64"},
		{0b0101, "t4u4"},
		{0b1111, "t64u64"},
	} {
		if got := formatNetworkMask(tc.mask); got != tc.want {
			t.Errorf("formatNetworkMask(%04b) = %q, want %q", tc.mask, got, tc.want)
		}
	}
}
