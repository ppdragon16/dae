/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package common

import (
	"testing"
	"time"
)

func TestTimeWheelCacheClear(t *testing.T) {
	c := NewTimeWheelCache[int, string](time.Hour, time.Second, nil)
	defer c.Close()

	c.Save(1, "one")
	c.Save(2, "two")
	if _, ok := c.Get(1); !ok {
		t.Fatal("entry 1 should exist before clear")
	}

	c.Clear()
	if _, ok := c.Get(1); ok {
		t.Fatal("entry 1 should be gone after clear")
	}
	if _, ok := c.Get(2); ok {
		t.Fatal("entry 2 should be gone after clear")
	}
}

func TestTimeWheelCacheCloseWaitsForWheel(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	callbackDone := make(chan struct{})
	c := NewTimeWheelCache[string, int](2*time.Millisecond, time.Millisecond,
		func(string, int, bool) {
			close(started)
			<-release
			close(callbackDone)
		})
	c.Save("k", 1)

	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("time-wheel callback did not start")
	}

	closeDone := make(chan struct{})
	go func() {
		_ = c.Close()
		close(closeDone)
	}()

	select {
	case <-closeDone:
		t.Fatal("Close returned while onRecycle callback was still running")
	case <-time.After(20 * time.Millisecond):
	}

	close(release)
	select {
	case <-closeDone:
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not return after onRecycle callback finished")
	}
	select {
	case <-callbackDone:
	default:
		t.Fatal("Close returned before onRecycle callback completed")
	}
}

func TestTimeWheelCacheExactRevolutionTTLDoesNotDouble(t *testing.T) {
	// slotSize is clamped to minSlotSize (64).
	const tick = time.Second
	c := NewTimeWheelCache[string, int](64*tick, tick, nil)
	defer c.Close()

	// Stop the real wall-clock ticker so we can inspect exact slot/round math deterministically.
	c.Close()

	cases := []struct {
		key        string
		ttl        time.Duration
		wantRounds uint32
		wantRem    time.Duration
	}{
		{"1tick", 1 * tick, 0, 1 * tick},
		{"63ticks", 63 * tick, 0, 63 * tick},
		// Exact full wheel revolution: previously roundCount=1 caused TTL to double to 128 ticks.
		{"64ticks", 64 * tick, 0, 64 * tick},
		{"65ticks", 65 * tick, 1, 65 * tick},
		{"128ticks", 128 * tick, 1, 128 * tick},
	}

	c.mu.Lock()
	c.cursor = 0
	c.mu.Unlock()

	for _, tc := range cases {
		c.SaveWithTTL(tc.key, 1, tc.ttl)
	}

	c.mu.RLock()
	for _, tc := range cases {
		e := c.data[tc.key]
		if e == nil {
			c.mu.RUnlock()
			t.Fatalf("%s missing", tc.key)
		}
		if e.roundCount != tc.wantRounds {
			c.mu.RUnlock()
			t.Fatalf("%s: roundCount = %d, want %d", tc.key, e.roundCount, tc.wantRounds)
		}
	}
	c.mu.RUnlock()

	remByKey := make(map[string]time.Duration)
	c.Range(func(k string, _ int, rem time.Duration) bool {
		remByKey[k] = rem
		return true
	})
	for _, tc := range cases {
		if got := remByKey[tc.key]; got != tc.wantRem {
			t.Fatalf("%s: Range remaining = %v, want %v", tc.key, got, tc.wantRem)
		}
	}

	// Manually step 64 ticks and verify "64ticks" evicts at tick 64 (not tick 128).
	for step := 1; step <= 64; step++ {
		c.tickOnce(&c.meta)
		if step < 64 {
			if _, ok := c.Get("64ticks"); !ok {
				t.Fatalf("64ticks evicted early at step %d", step)
			}
		}
	}
	if _, ok := c.Get("64ticks"); ok {
		t.Fatal("64ticks still alive after 64 ticks (TTL doubled!)")
	}
	if _, ok := c.Get("65ticks"); !ok {
		t.Fatal("65ticks evicted early at step 64")
	}
}

func TestTimeWheelCacheInitialMapCapBounded(t *testing.T) {
	c := NewTimeWheelCache[[96]byte, uint8](time.Hour, 5*time.Second, nil)
	defer c.Close()

	// Verify map still handles growth past maxInitialTimeWheelMapCap across New and Clear.
	const n = maxInitialTimeWheelMapCap * 3
	for i := range n {
		var k [96]byte
		k[0] = byte(i)
		k[1] = byte(i >> 8)
		c.Save(k, uint8(i))
	}
	if got := c.Len(); got != n {
		t.Fatalf("Len = %d, want %d", got, n)
	}
	for i := range n {
		var k [96]byte
		k[0] = byte(i)
		k[1] = byte(i >> 8)
		v, ok := c.Get(k)
		if !ok || v != uint8(i) {
			t.Fatalf("Get(%d) = (%d, %v), want (%d, true)", i, v, ok, uint8(i))
		}
	}

	c.Clear()
	if got := c.Len(); got != 0 {
		t.Fatalf("Len after Clear = %d, want 0", got)
	}
	for i := range n {
		var k [96]byte
		k[0] = byte(i)
		k[1] = byte(i >> 8)
		c.Save(k, uint8(i+1))
	}
	for i := range n {
		var k [96]byte
		k[0] = byte(i)
		k[1] = byte(i >> 8)
		v, ok := c.Get(k)
		if !ok || v != uint8(i+1) {
			t.Fatalf("after Clear, Get(%d) = (%d, %v), want (%d, true)", i, v, ok, uint8(i+1))
		}
	}
}
