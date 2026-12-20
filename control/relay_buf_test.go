// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"testing"
)

func TestNextRelayBufSize(t *testing.T) {
	tests := []struct {
		name string
		cur  int
		n    int
		want int
	}{
		// Grow one step only when a read filled the buffer.
		{"grow-from-initial", 64, 64, 128},
		{"grow-from-4k", 4 * 1024, 4 * 1024, 8 * 1024},
		{"grow-from-16k", 16 * 1024, 16 * 1024, 32 * 1024},
		{"stay-at-cap", relayMaxBufSize, relayMaxBufSize, relayMaxBufSize},
		// Partial reads keep the current size: the hysteresis band.
		{"no-grow-when-partial", 16 * 1024, 15 * 1024, 16 * 1024},
		{"keep-at-half", 16 * 1024, 8 * 1024, 16 * 1024},
		{"shrink-just-below-half", 16 * 1024, 8191, 8 * 1024},
		// Less than half used shrinks one step.
		{"shrink-to-the-read-size", 16 * 1024, 100, 128},
		{"shrink-from-cap", 32 * 1024, 100, 128},
		{"shrink-to-floor", 4 * 1024, 100, 128},
		{"floor-never-shrinks", 64, 100, 64},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := nextRelayBufSize(tt.cur, tt.n); got != tt.want {
				t.Fatalf("nextRelayBufSize(%d, %d) = %d, want %d", tt.cur, tt.n, got, tt.want)
			}
		})
	}
}

func TestNextRelayBufSizeStep4x(t *testing.T) {
	// Verify r2l 4x ramp-up: 64 -> 256 -> 1024 -> 4096 -> 16384 -> 32768.
	wantSeq := []int{64, 256, 1024, 4096, 16384, 32768, 32768}
	cur := wantSeq[0]
	for i := 1; i < len(wantSeq); i++ {
		cur = nextRelayBufSizeStep(cur, cur, 4)
		if cur != wantSeq[i] {
			t.Fatalf("step %d: got %d, want %d", i, cur, wantSeq[i])
		}
	}
}
