/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package common

import (
	"context"
	"sync/atomic"
	"time"
)

const (
	shardedWheelCount    = 64
	shardedWheelMask     = shardedWheelCount - 1
	maxShardedWheelSlots = 128
)

// ShardedTimeWheelCache distributes entries across 64 independent time-wheel
// shards driven by a single background ticker goroutine. Each shard maintains
// its own lock-free read snapshot so steady-state Get calls execute with zero
// locks and zero atomic writes, while a write or eviction on one shard never
// invalidates or blocks the other 63 shards.
type ShardedTimeWheelCache[K comparable, V any] struct {
	shards             [shardedWheelCount]timeWheelShard[K, V]
	hash               func(K) uint64
	meta               timeWheelMeta[K, V]
	snapshotDisabled   atomic.Bool
	maxEntriesPerShard atomic.Int32

	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}
}

func NewShardedTimeWheelCache[K comparable, V any](
	ttl time.Duration,
	tick time.Duration,
	hash func(K) uint64,
	onRecycle func(key K, value V, replaced bool),
) *ShardedTimeWheelCache[K, V] {
	ctx, cancel := context.WithCancel(context.Background())
	c := &ShardedTimeWheelCache[K, V]{
		hash:   hash,
		ctx:    ctx,
		cancel: cancel,
		done:   make(chan struct{}),
	}
	c.meta.init(ttl, tick, maxShardedWheelSlots, onRecycle)
	for i := range c.shards {
		c.shards[i].init(c.meta.slotSize, 16)
	}
	go c.wheelLoop()
	return c
}

func (c *ShardedTimeWheelCache[K, V]) shardFor(key K) *timeWheelShard[K, V] {
	return &c.shards[c.hash(key)&shardedWheelMask]
}

// SetSnapshotEnabled enables or disables per-shard lock-free read snapshots.
// Disable it for write-heavy / rarely-read caches (e.g. coreIpDomainCache)
// where cloning shard maps would waste CPU and double memory.
func (c *ShardedTimeWheelCache[K, V]) SetSnapshotEnabled(enabled bool) {
	c.snapshotDisabled.Store(!enabled)
	if !enabled {
		for i := range c.shards {
			c.shards[i].mu.Lock()
			c.shards[i].invalidateReadSnapLocked()
			c.shards[i].mu.Unlock()
		}
	}
}

// SetMaxEntries sets an approximate total upper bound on cached entries
// distributed evenly across shards (0 = unlimited).
func (c *ShardedTimeWheelCache[K, V]) SetMaxEntries(maxTotal int) {
	if maxTotal <= 0 {
		c.maxEntriesPerShard.Store(0)
		return
	}
	perShard := (maxTotal + shardedWheelCount - 1) / shardedWheelCount
	c.maxEntriesPerShard.Store(int32(perShard))
}

func (c *ShardedTimeWheelCache[K, V]) wheelLoop() {
	ticker := time.NewTicker(c.meta.tick)
	defer ticker.Stop()
	defer close(c.done)

	for {
		select {
		case <-c.ctx.Done():
			return
		case <-ticker.C:
			for i := range c.shards {
				c.shards[i].tickOnce(&c.meta)
			}
		}
	}
}

func (c *ShardedTimeWheelCache[K, V]) Save(key K, value V) {
	c.SaveWithTTL(key, value, c.meta.ttl)
}

func (c *ShardedTimeWheelCache[K, V]) SaveWithTTL(key K, value V, ttl time.Duration) {
	c.shardFor(key).saveWithTTL(&c.meta, key, value, ttl, int(c.maxEntriesPerShard.Load()))
}

func (c *ShardedTimeWheelCache[K, V]) RefreshOrSaveWithTTL(key K, ttl time.Duration, makeVal func() V) (inserted bool) {
	return c.shardFor(key).refreshOrSaveWithTTL(&c.meta, key, ttl, int(c.maxEntriesPerShard.Load()), makeVal)
}

func (c *ShardedTimeWheelCache[K, V]) Get(key K) (V, bool) {
	return c.shardFor(key).get(key, &c.snapshotDisabled)
}

func (c *ShardedTimeWheelCache[K, V]) Range(fn func(key K, value V, ttl time.Duration) bool) {
	for i := range c.shards {
		if !c.shards[i].rangeEntries(&c.meta, fn) {
			return
		}
	}
}

// Len returns the current number of entries across all shards.
func (c *ShardedTimeWheelCache[K, V]) Len() int {
	var total int
	for i := range c.shards {
		total += int(c.shards[i].count.Load())
	}
	return total
}

func (c *ShardedTimeWheelCache[K, V]) Clear() {
	for i := range c.shards {
		c.shards[i].clear(&c.meta, 16)
	}
}

func (c *ShardedTimeWheelCache[K, V]) Close() error {
	c.cancel()
	<-c.done
	return nil
}
