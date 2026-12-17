/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026, daeuniverse Organization <dae@v2raya.org>
 */

package sniffing

import "testing"

func TestIsLikelyQuicInitialPacket(t *testing.T) {
	tests := []struct {
		name string
		data []byte
		want bool
	}{
		// 0xc0: long header form (bit 7) and Initial long packet type (bits 4-5 == 0).
		{"minimal initial", []byte{0xc0, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00}, true},
		// The fixture starts with 0xce: same long header and Initial type.
		{"initial fixture", QuicStream2_1, true},
		// 0x40: short header (bit 7 clear).
		{"short header", []byte{0x40, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00}, false},
		// 0xd0: long header form, bits 4-5 == 1 -> Handshake, not Initial.
		{"handshake packet", []byte{0xd0, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00}, false},
		// A TLS ClientHello record: no long header form bit.
		{"tls record", []byte{0x16, 0x03, 0x01, 0x00, 0x40, 0x00, 0x00}, false},
		{"too short", []byte{0xc0, 0x00, 0x00}, false},
		{"empty", nil, false},
	}
	for _, test := range tests {
		if got := IsLikelyQuicInitialPacket(test.data); got != test.want {
			t.Errorf("%s: IsLikelyQuicInitialPacket = %v, want %v", test.name, got, test.want)
		}
	}
}
