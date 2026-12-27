package common

import (
	"context"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"
)

const (
	minSlotSize = 64
	maxSlotSize = 1024
	// maxInitialTimeWheelMapCap caps the pre-allocated map size of an unsharded
	// TimeWheelCache so large-key caches (e.g. dnsRouteCache) grow on demand
	// instead of pinning hundreds of KiB of empty buckets.
	maxInitialTimeWheelMapCap = 64

	// twcPromoteReads is how many lock-backed reads without an intervening
	// mutation trigger publishing a lock-free read snapshot. Keeping it > 1
	// avoids cloning during write-heavy bursts while warming active caches
	// immediately.
	twcPromoteReads = 4
	// twcMaxSnapshotEntries caps the size of a single snapshot map so an
	// unsharded high-cardinality cache never spends excessive time cloning.
	// ShardedTimeWheelCache distributes entries across 64 shards, so up to
	// 64 * twcMaxSnapshotEntries entries remain lock-free.
	twcMaxSnapshotEntries = 1024
)

type twcReadSnapshot[K comparable, V any] struct {
	m map[K]V
}

func computeWheelSlotSize(ttl, tick time.Duration, maxSize uint32) uint32 {
	size := uint32(ttl / tick)
	if size > maxSize {
		return maxSize
	}
	if size < minSlotSize {
		return minSlotSize
	}
	size--
	size |= size >> 1
	size |= size >> 2
	size |= size >> 4
	size |= size >> 8
	size |= size >> 16
	size++
	if size > maxSize {
		return maxSize
	}
	return size
}

type twcEntry[K comparable, V any] struct {
	key        K
	value      V
	roundCount uint32
	slotIndex  uint32
	prev, next *twcEntry[K, V]
}

type timeWheelColdLayout struct {
	_      sync.RWMutex
	_      map[int]int
	_      []byte
	_      atomic.Int32
	_      atomic.Int32
	cursor uint32
}

const (
	timeWheelCacheLine = 64
	timeWheelHotPad    = timeWheelCacheLine - unsafe.Sizeof(atomic.Pointer[byte]{})
	timeWheelColdUsed  = unsafe.Offsetof(timeWheelColdLayout{}.cursor) + unsafe.Sizeof(timeWheelColdLayout{}.cursor)
	timeWheelColdPad   = (timeWheelCacheLine - timeWheelColdUsed%timeWheelCacheLine) % timeWheelCacheLine
)

// timeWheelMeta holds the immutable wheel parameters and entry pool shared by
// one or more timeWheelShard instances.
type timeWheelMeta[K comparable, V any] struct {
	onRecycle func(key K, value V, replaced bool)
	slotSize  uint32
	slotMask  uint32
	tick      time.Duration
	ttl       time.Duration
	pool      sync.Pool
}

func (m *timeWheelMeta[K, V]) init(ttl, tick time.Duration, maxSlots uint32, onRecycle func(key K, value V, replaced bool)) {
	size := computeWheelSlotSize(ttl, tick, maxSlots)
	m.onRecycle = onRecycle
	m.slotSize = size
	m.slotMask = size - 1
	m.tick = tick
	m.ttl = ttl
	m.pool.New = func() any { return &twcEntry[K, V]{} }
}

func (m *timeWheelMeta[K, V]) releaseEntry(entry *twcEntry[K, V]) {
	var zeroK K
	var zeroV V
	entry.key = zeroK
	entry.value = zeroV
	entry.prev = nil
	entry.next = nil
	entry.roundCount = 0
	entry.slotIndex = 0
	m.pool.Put(entry)
}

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

func (s *timeWheelShard[K, V]) init(slotSize uint32, initialMapCap int) {
	s.data = make(map[K]*twcEntry[K, V], initialMapCap)
	s.slots = make([]*twcEntry[K, V], slotSize)
}

func (s *timeWheelShard[K, V]) invalidateReadSnapLocked() {
	if s.readSnap.Load() != nil {
		s.readSnap.Store(nil)
	}
	s.readHitsSinceWrite.Store(0)
}

func (s *timeWheelShard[K, V]) promoteReadSnap(disabled *atomic.Bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if (disabled != nil && disabled.Load()) || s.readSnap.Load() != nil || len(s.data) > twcMaxSnapshotEntries {
		return
	}
	m := make(map[K]V, len(s.data))
	for k, e := range s.data {
		m[k] = e.value
	}
	s.readSnap.Store(&twcReadSnapshot[K, V]{m: m})
}

func (s *timeWheelShard[K, V]) unlinkSlotLocked(entry *twcEntry[K, V]) {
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

func (s *timeWheelShard[K, V]) insertEntryLocked(m *timeWheelMeta[K, V], entry *twcEntry[K, V], ttl time.Duration) {
	if ttl < m.tick {
		ttl = m.tick
	}
	// Round the TTL up: a TTL is a minimum, and truncating here would evict an
	// entry up to one tick before it is due.
	totalTicks := uint32((ttl + m.tick - 1) / m.tick)
	entry.roundCount = (totalTicks - 1) / m.slotSize
	entry.slotIndex = (s.cursor + totalTicks) & m.slotMask

	entry.next = s.slots[entry.slotIndex]
	entry.prev = nil
	if entry.next != nil {
		entry.next.prev = entry
	}
	s.slots[entry.slotIndex] = entry
}

func (s *timeWheelShard[K, V]) removeEntryLocked(entry *twcEntry[K, V]) {
	delete(s.data, entry.key)
	s.unlinkSlotLocked(entry)
	s.count.Store(int32(len(s.data)))
}

// evictOneLocked drops the soonest-expiring entry from the wheel when at cap.
func (s *timeWheelShard[K, V]) evictOneLocked(m *timeWheelMeta[K, V]) {
	for step := uint32(1); step <= m.slotSize; step++ {
		idx := (s.cursor + step) & m.slotMask
		if e := s.slots[idx]; e != nil {
			s.removeEntryLocked(e)
			if m.onRecycle != nil {
				m.onRecycle(e.key, e.value, false)
			}
			m.releaseEntry(e)
			return
		}
	}
}

func (s *timeWheelShard[K, V]) evictSlotLocked(m *timeWheelMeta[K, V], index uint32) {
	curr := s.slots[index]
	evicted := false
	for curr != nil {
		next := curr.next
		if curr.roundCount <= 0 {
			s.removeEntryLocked(curr)
			evicted = true
			if m.onRecycle != nil {
				m.onRecycle(curr.key, curr.value, false)
			}
			m.releaseEntry(curr)
		} else {
			curr.roundCount--
		}
		curr = next
	}
	if evicted {
		s.invalidateReadSnapLocked()
	}
}

func (s *timeWheelShard[K, V]) tickOnce(m *timeWheelMeta[K, V]) {
	// Skip empty shards without touching s.mu to avoid cache-line invalidation
	// on idle shards.
	if s.count.Load() == 0 {
		return
	}
	s.mu.Lock()
	s.cursor = (s.cursor + 1) & m.slotMask
	s.evictSlotLocked(m, s.cursor)
	s.mu.Unlock()
}

func (s *timeWheelShard[K, V]) saveWithTTL(m *timeWheelMeta[K, V], key K, value V, ttl time.Duration, maxCap int) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if old, ok := s.data[key]; ok {
		oldVal := old.value
		s.unlinkSlotLocked(old)
		old.value = value
		s.insertEntryLocked(m, old, ttl)
		if m.onRecycle != nil {
			m.onRecycle(key, oldVal, true)
		}
		s.invalidateReadSnapLocked()
		return
	}

	if maxCap > 0 && len(s.data) >= maxCap {
		s.evictOneLocked(m)
	}

	entry := m.pool.Get().(*twcEntry[K, V])
	entry.key = key
	entry.value = value
	s.insertEntryLocked(m, entry, ttl)
	s.data[key] = entry
	s.count.Store(int32(len(s.data)))
	s.invalidateReadSnapLocked()
}

func (s *timeWheelShard[K, V]) refreshOrSaveWithTTL(m *timeWheelMeta[K, V], key K, ttl time.Duration, maxCap int, makeVal func() V) (inserted bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if old, ok := s.data[key]; ok {
		s.unlinkSlotLocked(old)
		s.insertEntryLocked(m, old, ttl)
		return false
	}

	if maxCap > 0 && len(s.data) >= maxCap {
		s.evictOneLocked(m)
	}

	entry := m.pool.Get().(*twcEntry[K, V])
	entry.key = key
	entry.value = makeVal()
	s.insertEntryLocked(m, entry, ttl)
	s.data[key] = entry
	s.count.Store(int32(len(s.data)))
	s.invalidateReadSnapLocked()
	return true
}

func (s *timeWheelShard[K, V]) get(key K, disabled *atomic.Bool) (V, bool) {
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
	if ok && (disabled == nil || !disabled.Load()) && len(s.data) <= twcMaxSnapshotEntries {
		threshold := max(int32(twcPromoteReads), int32(len(s.data)))
		shouldPromote = s.readHitsSinceWrite.Add(1) == threshold
	}
	s.mu.RUnlock()
	if shouldPromote {
		s.promoteReadSnap(disabled)
	}
	return val, ok
}

func (s *timeWheelShard[K, V]) rangeEntries(m *timeWheelMeta[K, V], fn func(key K, value V, ttl time.Duration) bool) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for k, e := range s.data {
		slotDelta := uint64((e.slotIndex - s.cursor) & m.slotMask)
		if slotDelta == 0 {
			slotDelta = uint64(m.slotSize)
		}
		remainingTicks := uint64(e.roundCount)*uint64(m.slotSize) + slotDelta
		remaining := time.Duration(remainingTicks) * m.tick
		if !fn(k, e.value, remaining) {
			return false
		}
	}
	return true
}

func (s *timeWheelShard[K, V]) clear(m *timeWheelMeta[K, V], initialMapCap int) {
	s.mu.Lock()
	for _, e := range s.data {
		m.releaseEntry(e)
	}
	s.data = make(map[K]*twcEntry[K, V], initialMapCap)
	clear(s.slots)
	s.count.Store(0)
	s.invalidateReadSnapLocked()
	s.mu.Unlock()
}

type TimeWheelCache[K comparable, V any] struct {
	timeWheelShard[K, V]
	meta             timeWheelMeta[K, V]
	snapshotDisabled atomic.Bool
	maxEntries       atomic.Int64

	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}
}

func NewTimeWheelCache[K comparable, V any](
	ttl time.Duration, tick time.Duration, onRecycle func(key K, value V, replaced bool)) *TimeWheelCache[K, V] {
	ctx, cancel := context.WithCancel(context.Background())
	c := &TimeWheelCache[K, V]{
		ctx:    ctx,
		cancel: cancel,
		done:   make(chan struct{}),
	}
	c.meta.init(ttl, tick, maxSlotSize, onRecycle)
	c.timeWheelShard.init(c.meta.slotSize, min(int(c.meta.slotSize*2), maxInitialTimeWheelMapCap))
	go c.wheelLoop()
	return c
}

func (c *TimeWheelCache[K, V]) wheelLoop() {
	ticker := time.NewTicker(c.meta.tick)
	defer ticker.Stop()
	defer close(c.done)

	for {
		select {
		case <-c.ctx.Done():
			return
		case <-ticker.C:
			c.timeWheelShard.tickOnce(&c.meta)
		}
	}
}

// SetSnapshotEnabled enables or disables the lock-free read snapshot.
// Disable it for write-heavy / rarely-read caches (e.g. coreIpDomainCache)
// where cloning the map would waste CPU and double memory.
func (c *TimeWheelCache[K, V]) SetSnapshotEnabled(enabled bool) {
	c.mu.Lock()
	c.snapshotDisabled.Store(!enabled)
	if !enabled {
		c.invalidateReadSnapLocked()
	}
	c.mu.Unlock()
}

// SetMaxEntries sets an upper bound on cached entries (0 = unlimited).
func (c *TimeWheelCache[K, V]) SetMaxEntries(maxEntries int) {
	c.maxEntries.Store(int64(maxEntries))
}

func (c *TimeWheelCache[K, V]) Save(key K, value V) {
	c.SaveWithTTL(key, value, c.meta.ttl)
}

func (c *TimeWheelCache[K, V]) SaveWithTTL(key K, value V, ttl time.Duration) {
	c.timeWheelShard.saveWithTTL(&c.meta, key, value, ttl, int(c.maxEntries.Load()))
}

// RefreshOrSaveWithTTL atomically refreshes the TTL of an existing entry
// (without invoking onRecycle) or inserts a new entry constructed by makeVal.
// makeVal runs under the cache lock only when key is absent, allowing callers
// to enqueue ordered side-effects strictly before any subsequent eviction.
func (c *TimeWheelCache[K, V]) RefreshOrSaveWithTTL(key K, ttl time.Duration, makeVal func() V) (inserted bool) {
	return c.timeWheelShard.refreshOrSaveWithTTL(&c.meta, key, ttl, int(c.maxEntries.Load()), makeVal)
}

func (c *TimeWheelCache[K, V]) Get(key K) (V, bool) {
	return c.timeWheelShard.get(key, &c.snapshotDisabled)
}

// Range calls fn for each (key, value, ttl) currently in the cache.
// ttl is the remaining time until the entry expires from the time wheel.
// Iteration order is unspecified. The cache's read lock is held for the
// duration of iteration; fn must not call Save/SaveWithTTL on the same
// cache (would deadlock). Returning false stops iteration early.
// Safe for concurrent Get callers.
func (c *TimeWheelCache[K, V]) Range(fn func(key K, value V, ttl time.Duration) bool) {
	c.timeWheelShard.rangeEntries(&c.meta, fn)
}

// Len returns the current number of entries stored in the cache.
func (c *TimeWheelCache[K, V]) Len() int {
	return int(c.count.Load())
}

// Clear removes all entries, releasing them back to the pool. onRecycle is
// NOT invoked; callers that need per-entry side effects must handle them
// separately.
func (c *TimeWheelCache[K, V]) Clear() {
	c.timeWheelShard.clear(&c.meta, min(int(c.meta.slotSize*2), maxInitialTimeWheelMapCap))
}

// Close stops the time-wheel goroutine and waits for it to exit. The
// onRecycle callback must not call Close on the same cache (it would deadlock
// waiting for the goroutine that is executing the callback).
func (c *TimeWheelCache[K, V]) Close() error {
	c.cancel()
	<-c.done
	return nil
}
