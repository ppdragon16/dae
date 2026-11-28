// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"testing"
	"time"
)

func TestRecordTrafficKeepsDirectionsApart(t *testing.T) {
	before := TrafficSnapshot()
	recordTraffic(true, 100)
	recordTraffic(false, 50)
	recordTraffic(true, -1) // never subtracts: negative lengths are a no-op
	recordTraffic(false, 0)
	after := TrafficSnapshot()

	if got, want := after.UpTotal-before.UpTotal, int64(100); got != want {
		t.Fatalf("up total delta = %d, want %d", got, want)
	}
	if got, want := after.DownTotal-before.DownTotal, int64(50); got != want {
		t.Fatalf("down total delta = %d, want %d", got, want)
	}
}

// TestTrafficSamplerPublishesRate pins the one-second swap: bytes recorded in a
// tick window become that window's up/down rate, and the totals keep them.
func TestTrafficSamplerPublishesRate(t *testing.T) {
	// Record first, then start: whatever earlier tests left in the temp
	// counters lands in the same window, so the sample is an upper bound.
	before := TrafficSnapshot()
	recordTraffic(true, 4096)
	recordTraffic(false, 8192)
	StartTrafficSampler()
	defer StopTrafficSampler()
	StartTrafficSampler() // idempotent: a second call must not spawn a second sampler

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		sample := TrafficSnapshot()
		if sample.Up >= 4096 && sample.Down >= 8192 {
			if got, want := sample.UpTotal-before.UpTotal, int64(4096); got != want {
				t.Fatalf("up total delta = %d, want %d", got, want)
			}
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("sampler never published the window: %+v", TrafficSnapshot())
}
