/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package common

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestTimeWheelCacheReadSnapInvalidation(t *testing.T) {
	c := NewTimeWheelCache[uint64, string](time.Hour, time.Second, nil)
	defer c.Close()

	c.Save(1, "v1")
	// Promote to lock-free readSnap via repeated Get calls.
	for range twcPromoteReads + 2 {
		v, ok := c.Get(1)
		if !ok || v != "v1" {
			t.Fatalf("Get(1) = (%q, %v), want (\"v1\", true)", v, ok)
		}
	}
	if c.readSnap.Load() == nil {
		t.Fatal("expected readSnap to be populated after twcPromoteReads")
	}

	// RefreshOrSaveWithTTL on an existing key keeps readSnap intact.
	if inserted := c.RefreshOrSaveWithTTL(1, time.Hour, func() string { return "unexpected" }); inserted {
		t.Fatal("expected inserted=false on existing key refresh")
	}
	if c.readSnap.Load() == nil {
		t.Fatal("expected readSnap to remain valid after TTL-only refresh")
	}

	// Overwriting the value must immediately invalidate readSnap.
	c.Save(1, "v2")
	if v, ok := c.Get(1); !ok || v != "v2" {
		t.Fatalf("Get(1) after overwrite = (%q, %v), want (\"v2\", true)", v, ok)
	}

	// Re-promote, then Clear must immediately invalidate readSnap.
	for range twcPromoteReads + 2 {
		_, _ = c.Get(1)
	}
	if c.readSnap.Load() == nil {
		t.Fatal("expected readSnap to re-populate")
	}
	c.Clear()
	if _, ok := c.Get(1); ok {
		t.Fatal("Get(1) returned true after Clear")
	}
}

func TestShardedTimeWheelCacheBasicAndExpiry(t *testing.T) {
	var recycled atomic.Int64
	c := NewShardedTimeWheelCache[uint64, int](
		20*time.Millisecond,
		5*time.Millisecond,
		func(k uint64) uint64 { return k },
		func(_ uint64, _ int, replaced bool) {
			if !replaced {
				recycled.Add(1)
			}
		},
	)
	defer c.Close()

	const n = 200
	for i := uint64(1); i <= n; i++ {
		c.SaveWithTTL(i, int(i*10), time.Hour)
	}
	// Promote shards to lock-free snapshots.
	for range twcPromoteReads + 2 {
		for i := uint64(1); i <= n; i++ {
			v, ok := c.Get(i)
			if !ok || v != int(i*10) {
				t.Fatalf("Get(%d) = (%d, %v), want (%d, true)", i, v, ok, i*10)
			}
		}
	}

	// Range visits every inserted key.
	seen := 0
	c.Range(func(_ uint64, _ int, rem time.Duration) bool {
		if rem <= 0 {
			t.Errorf("expected positive remaining TTL, got %v", rem)
		}
		seen++
		return true
	})
	if seen != n {
		t.Fatalf("Range visited %d entries, want %d", seen, n)
	}

	// Short-TTL entry must expire and invalidate its shard's readSnap.
	c.SaveWithTTL(99999, 42, 10*time.Millisecond)
	for range twcPromoteReads + 2 {
		if v, ok := c.Get(99999); !ok || v != 42 {
			t.Fatalf("Get(99999) = (%d, %v), want (42, true)", v, ok)
		}
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, ok := c.Get(99999); !ok {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, ok := c.Get(99999); ok {
		t.Fatal("short-TTL key 99999 did not expire")
	}
	if recycled.Load() < 1 {
		t.Fatal("expected onRecycle to be called on expiry")
	}

	c.Clear()
	if _, ok := c.Get(1); ok {
		t.Fatal("entry 1 still present after Clear")
	}
}

func TestShardedTimeWheelCacheConcurrentRace(t *testing.T) {
	c := NewShardedTimeWheelCache[uint64, uint64](
		30*time.Millisecond,
		5*time.Millisecond,
		func(k uint64) uint64 { return k },
		nil,
	)
	defer c.Close()

	var wg sync.WaitGroup
	stop := make(chan struct{})
	for g := range 8 {
		wg.Add(1)
		go func(id uint64) {
			defer wg.Done()
			var i uint64
			for {
				select {
				case <-stop:
					return
				default:
				}
				k := (i + id*13) % 256
				switch i % 8 {
				case 0:
					c.SaveWithTTL(k, k+1, 25*time.Millisecond)
				case 1:
					c.RefreshOrSaveWithTTL(k, 25*time.Millisecond, func() uint64 { return k + 1 })
				default:
					if v, ok := c.Get(k); ok && v != k+1 {
						t.Errorf("Get(%d) = %d, want %d", k, v, k+1)
					}
				}
				if i%128 == 0 {
					c.Range(func(k, v uint64, _ time.Duration) bool {
						if v != k+1 {
							t.Errorf("Range(%d) = %d, want %d", k, v, k+1)
						}
						return false
					})
				}
				i++
			}
		}(uint64(g))
	}
	time.Sleep(150 * time.Millisecond)
	close(stop)
	wg.Wait()
}
