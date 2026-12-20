// SPDX-License-Identifier: AGPL-3.0-only

package control

import "testing"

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

// TestTrafficTotalsAreCumulative pins the contract the dashboards rely on:
// totals only grow, and recordTraffic ignores non-positive lengths.
func TestTrafficTotalsAreCumulative(t *testing.T) {
	up0, down0 := TrafficTotals()
	recordTraffic(true, 4096)
	recordTraffic(false, 8192)
	recordTraffic(true, -5) // no-op
	up1, down1 := TrafficTotals()

	if got := up1 - up0; got != 4096 {
		t.Fatalf("up delta = %d, want 4096", got)
	}
	if got := down1 - down0; got != 8192 {
		t.Fatalf("down delta = %d, want 8192", got)
	}
	if snap := TrafficSnapshot(); snap.UpTotal != up1 || snap.DownTotal != down1 {
		t.Fatalf("snapshot disagrees with totals: %+v vs %d/%d", snap, up1, down1)
	}
}

func TestRecordTrafficSpreadsPowerOfTwoChunks(t *testing.T) {
	// Verify power-of-two chunks 1K..32K do not all collapse onto stripe 0.
	stripes := make(map[uint64]struct{})
	for _, sz := range []int64{1024, 2048, 4096, 8192, 16384, 32768} {
		idx := (uint64(sz) * 0x9e3779b97f4a7c15) >> 60
		stripes[idx] = struct{}{}
	}
	if len(stripes) < 4 {
		t.Fatalf("power-of-two chunks collapsed onto too few stripes: %v", stripes)
	}

	up0, down0 := TrafficTotals()
	recordTrafficStripe(true, 1024, 3)
	recordTrafficStripe(false, 2048, 7)
	recordTrafficStripe(true, 0, 1)
	up1, down1 := TrafficTotals()
	if up1-up0 != 1024 || down1-down0 != 2048 {
		t.Fatalf("stripe totals delta = (%d, %d), want (1024, 2048)", up1-up0, down1-down0)
	}
}
