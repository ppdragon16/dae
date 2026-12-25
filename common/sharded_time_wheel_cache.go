/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package common

import (
	"context"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"
)

const (
	shardedWheelCount    = 64
	shardedWheelMask     = shardedWheelCount - 1
	maxShardedWheelSlots = 128
)

type timeWheelColdLayout struct {
	mu                 sync.RWMutex
	data               map[int]int
	slots              []byte
	readHitsSinceWrite atomic.Int32
	count              atomic.Int32
	cursor             uint32
}

const (
	timeWheelCacheLine = 64
	timeWheelHotPad    = timeWheelCacheLine - unsafe.Sizeof(atomic.Pointer[byte]{})
	timeWheelColdUsed  = unsafe.Offsetof(timeWheelColdLayout{}.cursor) + unsafe.Sizeof(timeWheelColdLayout{}.cursor)
	timeWheelColdPad   = (timeWheelCacheLine - timeWheelColdUsed%timeWheelCacheLine) % timeWheelCacheLine
)

// timeWheelShard separates the read-only hot snapshot pointer onto its own
// 64-byte cache line so background ticker locks / writes on mu never bounce
// readSnap across cores, and pads the struct to a multiple of 64 bytes on both
// 32-bit and 64-bit targets so adjacent shards never share a cache line.
type timeWheelShard[K comparable, V any] struct {
	// Cache line 0 (64B): lock-free read hot path.
	readSnap atomic.Pointer[twcReadSnapshot[K, V]]
	_        [timeWheelHotPad]byte

	// Cache line 1+ (multiple of 64B): write/ticker state.
	mu                 sync.RWMutex
	data               map[K]*twcEntry[K, V]
	slots              []*twcEntry[K, V]
	readHitsSinceWrite atomic.Int32
	count              atomic.Int32
	cursor             uint32
	_                  [timeWheelColdPad]byte
}

// ShardedTimeWheelCache distributes entries across 64 independent time-wheel
// shards driven by a single background ticker goroutine. Each shard maintains
// its own lock-free read snapshot so steady-state Get calls execute with zero
// locks and zero atomic writes, while a write or eviction on one shard never
// invalidates or blocks the other 63 shards.
type ShardedTimeWheelCache[K comparable, V any] struct {
	shards    [shardedWheelCount]timeWheelShard[K, V]
	hash      func(K) uint64
	onRecycle func(key K, value V, replaced bool)

	slotSize           uint32
	slotMask           uint32
	tick               time.Duration
	ttl                time.Duration
	maxEntriesPerShard atomic.Int32

	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}
	pool   sync.Pool
}

func NewShardedTimeWheelCache[K comparable, V any](
	ttl time.Duration,
	tick time.Duration,
	hash func(K) uint64,
	onRecycle func(key K, value V, replaced bool),
) *ShardedTimeWheelCache[K, V] {
	size := computeWheelSlotSize(ttl, tick, maxShardedWheelSlots)
	ctx, cancel := context.WithCancel(context.Background())
	c := &ShardedTimeWheelCache[K, V]{
		hash:      hash,
		onRecycle: onRecycle,
		slotSize:  size,
		slotMask:  size - 1,
		tick:      tick,
		ttl:       ttl,
		ctx:       ctx,
		cancel:    cancel,
		done:      make(chan struct{}),
		pool: sync.Pool{
			New: func() any { return &twcEntry[K, V]{} },
		},
	}
	for i := range c.shards {
		c.shards[i].data = make(map[K]*twcEntry[K, V], 16)
		c.shards[i].slots = make([]*twcEntry[K, V], size)
	}
	go c.wheelLoop()
	return c
}

func (c *ShardedTimeWheelCache[K, V]) shardFor(key K) *timeWheelShard[K, V] {
	return &c.shards[c.hash(key)&shardedWheelMask]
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
	ticker := time.NewTicker(c.tick)
	defer ticker.Stop()
	defer close(c.done)

	for {
		select {
		case <-c.ctx.Done():
			return
		case <-ticker.C:
			for i := range c.shards {
				s := &c.shards[i]
				// Skip empty shards without touching s.mu to avoid
				// cache-line invalidation on idle shards.
				if s.count.Load() == 0 {
					continue
				}
				s.mu.Lock()
				s.cursor = (s.cursor + 1) & c.slotMask
				c.evictSlotLocked(s, s.cursor)
				s.mu.Unlock()
			}
		}
	}
}

func (s *timeWheelShard[K, V]) invalidateReadSnapLocked() {
	if s.readSnap.Load() != nil {
		s.readSnap.Store(nil)
	}
	s.readHitsSinceWrite.Store(0)
}

func (c *ShardedTimeWheelCache[K, V]) promoteReadSnap(s *timeWheelShard[K, V]) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.readSnap.Load() != nil || len(s.data) > twcMaxSnapshotEntries {
		return
	}
	m := make(map[K]V, len(s.data))
	for k, e := range s.data {
		m[k] = e.value
	}
	s.readSnap.Store(&twcReadSnapshot[K, V]{m: m})
}

func (c *ShardedTimeWheelCache[K, V]) evictSlotLocked(s *timeWheelShard[K, V], index uint32) {
	curr := s.slots[index]
	evicted := false
	for curr != nil {
		next := curr.next
		if curr.roundCount <= 0 {
			c.removeEntryLocked(s, curr)
			evicted = true
			if c.onRecycle != nil {
				c.onRecycle(curr.key, curr.value, false)
			}
			c.releaseEntry(curr)
		} else {
			curr.roundCount--
		}
		curr = next
	}
	if evicted {
		s.invalidateReadSnapLocked()
	}
}

func (c *ShardedTimeWheelCache[K, V]) insertEntryLocked(s *timeWheelShard[K, V], entry *twcEntry[K, V], ttl time.Duration) {
	if ttl < c.tick {
		ttl = c.tick
	}
	totalTicks := uint32((ttl + c.tick - 1) / c.tick)
	entry.roundCount = (totalTicks - 1) / c.slotSize
	entry.slotIndex = (s.cursor + totalTicks) & c.slotMask

	entry.next = s.slots[entry.slotIndex]
	entry.prev = nil
	if entry.next != nil {
		entry.next.prev = entry
	}
	s.slots[entry.slotIndex] = entry
}

func (c *ShardedTimeWheelCache[K, V]) unlinkSlotLocked(s *timeWheelShard[K, V], entry *twcEntry[K, V]) {
	if entry.prev != nil {
		entry.prev.next = entry.next
	} else {
		s.slots[entry.slotIndex] = entry.next
	}
	if entry.next != nil {
		entry.next.prev = entry.prev
	}
	entry.prev = nil
	entry.next = nil
}

func (c *ShardedTimeWheelCache[K, V]) removeEntryLocked(s *timeWheelShard[K, V], entry *twcEntry[K, V]) {
	delete(s.data, entry.key)
	c.unlinkSlotLocked(s, entry)
	s.count.Store(int32(len(s.data)))
}

func (c *ShardedTimeWheelCache[K, V]) evictOneLocked(s *timeWheelShard[K, V]) {
	for step := uint32(1); step <= c.slotSize; step++ {
		idx := (s.cursor + step) & c.slotMask
		if e := s.slots[idx]; e != nil {
			c.removeEntryLocked(s, e)
			if c.onRecycle != nil {
				c.onRecycle(e.key, e.value, false)
			}
			c.releaseEntry(e)
			return
		}
	}
}

func (c *ShardedTimeWheelCache[K, V]) releaseEntry(entry *twcEntry[K, V]) {
	var zeroK K
	var zeroV V
	entry.key = zeroK
	entry.value = zeroV
	entry.prev = nil
	entry.next = nil
	entry.roundCount = 0
	entry.slotIndex = 0
	c.pool.Put(entry)
}

func (c *ShardedTimeWheelCache[K, V]) Save(key K, value V) {
	c.SaveWithTTL(key, value, c.ttl)
}

func (c *ShardedTimeWheelCache[K, V]) SaveWithTTL(key K, value V, ttl time.Duration) {
	s := c.shardFor(key)
	s.mu.Lock()
	defer s.mu.Unlock()

	if old, ok := s.data[key]; ok {
		oldVal := old.value
		c.unlinkSlotLocked(s, old)
		old.value = value
		c.insertEntryLocked(s, old, ttl)
		if c.onRecycle != nil {
			c.onRecycle(key, oldVal, true)
		}
		s.invalidateReadSnapLocked()
		return
	}

	if maxCap := int(c.maxEntriesPerShard.Load()); maxCap > 0 && len(s.data) >= maxCap {
		c.evictOneLocked(s)
	}

	entry := c.pool.Get().(*twcEntry[K, V])
	entry.key = key
	entry.value = value
	c.insertEntryLocked(s, entry, ttl)
	s.data[key] = entry
	s.count.Store(int32(len(s.data)))
	s.invalidateReadSnapLocked()
}

func (c *ShardedTimeWheelCache[K, V]) RefreshOrSaveWithTTL(key K, ttl time.Duration, makeVal func() V) (inserted bool) {
	s := c.shardFor(key)
	s.mu.Lock()
	defer s.mu.Unlock()

	if old, ok := s.data[key]; ok {
		c.unlinkSlotLocked(s, old)
		c.insertEntryLocked(s, old, ttl)
		return false
	}

	if maxCap := int(c.maxEntriesPerShard.Load()); maxCap > 0 && len(s.data) >= maxCap {
		c.evictOneLocked(s)
	}

	entry := c.pool.Get().(*twcEntry[K, V])
	entry.key = key
	entry.value = makeVal()
	c.insertEntryLocked(s, entry, ttl)
	s.data[key] = entry
	s.count.Store(int32(len(s.data)))
	s.invalidateReadSnapLocked()
	return true
}

func (c *ShardedTimeWheelCache[K, V]) Get(key K) (V, bool) {
	s := c.shardFor(key)
	if snap := s.readSnap.Load(); snap != nil {
		v, ok := snap.m[key]
		return v, ok
	}
	s.mu.RLock()
	entry, ok := s.data[key]
	var val V
	if ok {
		val = entry.value
	}
	shouldPromote := false
	if ok && len(s.data) <= twcMaxSnapshotEntries {
		threshold := max(int32(twcPromoteReads), int32(len(s.data)))
		shouldPromote = s.readHitsSinceWrite.Add(1) == threshold
	}
	s.mu.RUnlock()
	if shouldPromote {
		c.promoteReadSnap(s)
	}
	return val, ok
}

func (c *ShardedTimeWheelCache[K, V]) Range(fn func(key K, value V, ttl time.Duration) bool) {
	for i := range c.shards {
		s := &c.shards[i]
		s.mu.RLock()
		stop := false
		for k, e := range s.data {
			slotDelta := uint64((e.slotIndex - s.cursor) & c.slotMask)
			if slotDelta == 0 {
				slotDelta = uint64(c.slotSize)
			}
			remainingTicks := uint64(e.roundCount)*uint64(c.slotSize) + slotDelta
			remaining := time.Duration(remainingTicks) * c.tick
			if !fn(k, e.value, remaining) {
				stop = true
				break
			}
		}
		s.mu.RUnlock()
		if stop {
			return
		}
	}
}

func (c *ShardedTimeWheelCache[K, V]) Clear() {
	for i := range c.shards {
		s := &c.shards[i]
		s.mu.Lock()
		for _, e := range s.data {
			c.releaseEntry(e)
		}
		s.data = make(map[K]*twcEntry[K, V], 16)
		s.slots = make([]*twcEntry[K, V], c.slotSize)
		s.count.Store(0)
		s.invalidateReadSnapLocked()
		s.mu.Unlock()
	}
}

func (c *ShardedTimeWheelCache[K, V]) Close() error {
	c.cancel()
	<-c.done
	return nil
}
