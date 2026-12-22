// SPDX-License-Identifier: AGPL-3.0-only

package sniffing

import "testing"

func TestIsLikelyQuicInitialPacketV2(t *testing.T) {
	tests := []struct {
		name string
		data []byte
		want bool
	}{
		// QUIC v2 (0x6b3343cf): Initial long packet type bits (4-5) == 0b01 -> 0xd0.
		{"quic v2 initial", []byte{0xd0, 0x6b, 0x33, 0x43, 0xcf, 0x00, 0x00}, true},
		// QUIC v2 Retry has type bits 0b00 -> 0xc0 (not Initial).
		{"quic v2 retry", []byte{0xc0, 0x6b, 0x33, 0x43, 0xcf, 0x00, 0x00}, false},
		// QUIC v2 0-RTT has type bits 0b10 -> 0xe0 (not Initial).
		{"quic v2 0-rtt", []byte{0xe0, 0x6b, 0x33, 0x43, 0xcf, 0x00, 0x00}, false},
		// QUIC v1 (0x00000001): Initial long packet type bits (4-5) == 0b00 -> 0xc0.
		{"quic v1 initial", []byte{0xc0, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00}, true},
		// QUIC v1 0-RTT (0b01 -> 0xd0) must still be rejected.
		{"quic v1 0-rtt", []byte{0xd0, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00}, false},
	}
	for _, tc := range tests {
		if got := IsLikelyQuicInitialPacket(tc.data); got != tc.want {
			t.Errorf("%s: IsLikelyQuicInitialPacket = %v, want %v", tc.name, got, tc.want)
		}
	}
}
