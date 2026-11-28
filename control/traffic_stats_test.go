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
