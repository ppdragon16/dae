package common

import (
	"context"
	"sync"
	"sync/atomic"
	"time"
)

const (
	minSlotSize = 64
	maxSlotSize = 1024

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

type TimeWheelCache[K comparable, V any] struct {
	mu        sync.RWMutex
	data      map[K]*twcEntry[K, V]
	onRecycle func(key K, value V, replaced bool)

	// readSnap is an immutable K->V copy published after enough consecutive
	// lock-backed hit reads without a mutation. Get reads it lock-free with zero
	// atomic writes (eliminating RWMutex readerCount cache-line contention).
	// Set snapshotDisabled=true for write-heavy / read-rare caches.
	readSnap           atomic.Pointer[twcReadSnapshot[K, V]]
	readHitsSinceWrite atomic.Int32
	snapshotDisabled   bool
	maxEntries         int

	// 时间轮配置
	slots    []*twcEntry[K, V]
	slotMask uint32 // 用于位运算代替取模: index & slotMask
	slotSize uint32
	cursor   uint32
	tick     time.Duration
	ttl      time.Duration

	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}
	pool   *sync.Pool
}

func NewTimeWheelCache[K comparable, V any](
	ttl time.Duration, tick time.Duration, onRecycle func(key K, value V, replaced bool)) *TimeWheelCache[K, V] {
	size := computeWheelSlotSize(ttl, tick, maxSlotSize)

	ctx, cancel := context.WithCancel(context.Background())
	c := &TimeWheelCache[K, V]{
		data:      make(map[K]*twcEntry[K, V], size*2), // pre-alloc
		slots:     make([]*twcEntry[K, V], size),
		slotSize:  size,
		slotMask:  size - 1, // 预计算掩码
		tick:      tick,
		ttl:       ttl,
		onRecycle: onRecycle,
		ctx:       ctx,
		cancel:    cancel,
		done:      make(chan struct{}),
		pool: &sync.Pool{
			New: func() any { return &twcEntry[K, V]{} },
		},
	}
	go c.wheelLoop()
	return c
}

func (c *TimeWheelCache[K, V]) wheelLoop() {
	ticker := time.NewTicker(c.tick)
	defer ticker.Stop()
	defer close(c.done)

	for {
		select {
		case <-c.ctx.Done():
			return
		case <-ticker.C:
			c.mu.Lock()
			// 使用位运算推进指针
			c.cursor = (c.cursor + 1) & c.slotMask
			c.evictSlot(c.cursor)
			c.mu.Unlock()
		}
	}
}

func (c *TimeWheelCache[K, V]) invalidateReadSnapLocked() {
	if c.readSnap.Load() != nil {
		c.readSnap.Store(nil)
	}
	c.readHitsSinceWrite.Store(0)
}

// SetSnapshotEnabled enables or disables the lock-free read snapshot.
// Disable it for write-heavy / rarely-read caches (e.g. coreIpDomainCache)
// where cloning the map would waste CPU and double memory.
func (c *TimeWheelCache[K, V]) SetSnapshotEnabled(enabled bool) {
	c.mu.Lock()
	c.snapshotDisabled = !enabled
	if !enabled {
		c.invalidateReadSnapLocked()
	}
	c.mu.Unlock()
}

// SetMaxEntries sets an upper bound on cached entries (0 = unlimited).
func (c *TimeWheelCache[K, V]) SetMaxEntries(maxEntries int) {
	c.mu.Lock()
	c.maxEntries = maxEntries
	c.mu.Unlock()
}

func (c *TimeWheelCache[K, V]) promoteReadSnap() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.snapshotDisabled || c.readSnap.Load() != nil || len(c.data) > twcMaxSnapshotEntries {
		return
	}
	m := make(map[K]V, len(c.data))
	for k, e := range c.data {
		m[k] = e.value
	}
	c.readSnap.Store(&twcReadSnapshot[K, V]{m: m})
}

func (c *TimeWheelCache[K, V]) unlinkSlotLocked(entry *twcEntry[K, V]) {
	if entry.prev != nil {
		entry.prev.next = entry.next
	} else {
		c.slots[entry.slotIndex] = entry.next
	}
	if entry.next != nil {
		entry.next.prev = entry.prev
	}
	entry.prev = nil
	entry.next = nil
}

// evictOneLocked drops the soonest-expiring entry from the wheel when at cap.
func (c *TimeWheelCache[K, V]) evictOneLocked() {
	for step := uint32(1); step <= c.slotSize; step++ {
		idx := (c.cursor + step) & c.slotMask
		if e := c.slots[idx]; e != nil {
			c.removeEntry(e)
			if c.onRecycle != nil {
				c.onRecycle(e.key, e.value, false)
			}
			c.releaseEntry(e)
			return
		}
	}
}

func (c *TimeWheelCache[K, V]) evictSlot(index uint32) {
	curr := c.slots[index]
	evicted := false
	for curr != nil {
		next := curr.next
		if curr.roundCount <= 0 {
			c.removeEntry(curr)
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
		c.invalidateReadSnapLocked()
	}
}

func (c *TimeWheelCache[K, V]) Save(key K, value V) {
	c.SaveWithTTL(key, value, c.ttl)
}

func (c *TimeWheelCache[K, V]) insertEntryLocked(entry *twcEntry[K, V], ttl time.Duration) {
	if ttl < c.tick {
		ttl = c.tick
	}
	// Round the TTL up: a TTL is a minimum, and truncating here would evict an
	// entry up to one tick before it is due.
	totalTicks := uint32((ttl + c.tick - 1) / c.tick)
	entry.roundCount = (totalTicks - 1) / c.slotSize
	// 使用位运算定位槽位
	entry.slotIndex = (c.cursor + totalTicks) & c.slotMask

	// 插入链表头部
	entry.next = c.slots[entry.slotIndex]
	entry.prev = nil
	if entry.next != nil {
		entry.next.prev = entry
	}
	c.slots[entry.slotIndex] = entry
}

func (c *TimeWheelCache[K, V]) SaveWithTTL(key K, value V, ttl time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if old, ok := c.data[key]; ok {
		oldVal := old.value
		c.unlinkSlotLocked(old)
		old.value = value
		c.insertEntryLocked(old, ttl)
		if c.onRecycle != nil {
			c.onRecycle(key, oldVal, true)
		}
		c.invalidateReadSnapLocked()
		return
	}

	if c.maxEntries > 0 && len(c.data) >= c.maxEntries {
		c.evictOneLocked()
	}

	entry := c.pool.Get().(*twcEntry[K, V])
	entry.key = key
	entry.value = value
	c.insertEntryLocked(entry, ttl)
	c.data[key] = entry
	c.invalidateReadSnapLocked()
}

// RefreshOrSaveWithTTL atomically refreshes the TTL of an existing entry
// (without invoking onRecycle) or inserts a new entry constructed by makeVal.
// makeVal runs under the cache lock only when key is absent, allowing callers
// to enqueue ordered side-effects strictly before any subsequent eviction.
func (c *TimeWheelCache[K, V]) RefreshOrSaveWithTTL(key K, ttl time.Duration, makeVal func() V) (inserted bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if old, ok := c.data[key]; ok {
		c.unlinkSlotLocked(old)
		c.insertEntryLocked(old, ttl)
		return false
	}

	if c.maxEntries > 0 && len(c.data) >= c.maxEntries {
		c.evictOneLocked()
	}

	entry := c.pool.Get().(*twcEntry[K, V])
	entry.key = key
	entry.value = makeVal()
	c.insertEntryLocked(entry, ttl)
	c.data[key] = entry
	c.invalidateReadSnapLocked()
	return true
}

func (c *TimeWheelCache[K, V]) Get(key K) (V, bool) {
	if snap := c.readSnap.Load(); snap != nil {
		v, ok := snap.m[key]
		return v, ok
	}
	c.mu.RLock()
	entry, ok := c.data[key]
	var val V
	if ok {
		val = entry.value
	}
	shouldPromote := false
	if ok && !c.snapshotDisabled && len(c.data) <= twcMaxSnapshotEntries {
		threshold := max(int32(twcPromoteReads), int32(len(c.data)))
		shouldPromote = c.readHitsSinceWrite.Add(1) == threshold
	}
	c.mu.RUnlock()
	if shouldPromote {
		c.promoteReadSnap()
	}
	return val, ok
}

func (c *TimeWheelCache[K, V]) GetWithKey(key K) (V, K, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if entry, ok := c.data[key]; ok {
		return entry.value, entry.key, true
	}
	var zeroV V
	return zeroV, key, false
}

// Range calls fn for each (key, value, ttl) currently in the cache.
// ttl is the remaining time until the entry expires from the time wheel.
// Iteration order is unspecified. The cache's read lock is held for the
// duration of iteration; fn must not call Save/SaveWithTTL on the same
// cache (would deadlock). Returning false stops iteration early.
// Safe for concurrent Get callers.
func (c *TimeWheelCache[K, V]) Range(fn func(key K, value V, ttl time.Duration) bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	for k, e := range c.data {
		slotDelta := uint64((e.slotIndex - c.cursor) & c.slotMask)
		if slotDelta == 0 {
			slotDelta = uint64(c.slotSize)
		}
		remainingTicks := uint64(e.roundCount)*uint64(c.slotSize) + slotDelta
		remaining := time.Duration(remainingTicks) * c.tick
		if !fn(k, e.value, remaining) {
			return
		}
	}
}

func (c *TimeWheelCache[K, V]) removeEntry(entry *twcEntry[K, V]) {
	delete(c.data, entry.key)
	if entry.prev != nil {
		entry.prev.next = entry.next
	} else {
		c.slots[entry.slotIndex] = entry.next
	}
	if entry.next != nil {
		entry.next.prev = entry.prev
	}
}

func (c *TimeWheelCache[K, V]) releaseEntry(entry *twcEntry[K, V]) {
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

// Clear removes all entries, releasing them back to the pool. onRecycle is
// NOT invoked; callers that need per-entry side effects must handle them
// separately.
func (c *TimeWheelCache[K, V]) Clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, e := range c.data {
		c.releaseEntry(e)
	}
	c.data = make(map[K]*twcEntry[K, V], c.slotSize*2)
	c.slots = make([]*twcEntry[K, V], c.slotSize)
	c.invalidateReadSnapLocked()
}

// Close stops the time-wheel goroutine and waits for it to exit. The
// onRecycle callback must not call Close on the same cache (it would deadlock
// waiting for the goroutine that is executing the callback).
func (c *TimeWheelCache[K, V]) Close() error {
	c.cancel()
	<-c.done
	return nil
}
