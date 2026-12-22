/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"encoding/binary"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/dns"
	"github.com/daeuniverse/outbound/pool"
)

// dnsRespSmallCap is a cache-line-aligned (9*64B), non-power-of-two capacity
// used by the per-P lock-free DNS response buffer pool. Being non-power-of-two
// guarantees cap(b) == dnsRespSmallCap never collides with outbound/pool's
// power-of-two size classes, so putDnsRespBuf safely routes every buffer back
// to the right pool without extra ownership flags.
const dnsRespSmallCap = 576

var dnsRespBufPool = sync.Pool{
	New: func() any {
		return new([dnsRespSmallCap]byte)
	},
}

func getDnsRespBuf(n int) []byte {
	if n > 0 && n <= dnsRespSmallCap {
		buf := dnsRespBufPool.Get().(*[dnsRespSmallCap]byte)
		return buf[:n:dnsRespSmallCap]
	}
	return pool.GetBuffer(n)
}

func putDnsRespBuf(b []byte) {
	if cap(b) == dnsRespSmallCap {
		full := b[:dnsRespSmallCap]
		dnsRespBufPool.Put((*[dnsRespSmallCap]byte)(unsafe.Pointer(&full[0])))
		return
	}
	pool.PutBuffer(b)
}

const (
	// extendCacheDur is the time wheel's default TTL. The DNS cache always
	// passes an explicit retention (record TTL + stale window), so this only
	// bounds the wheel's slot sizing.
	extendCacheDur = 1 * time.Hour
	minClientTtl   = 5
	// defaultMinSaveTtl applies when a caller leaves dnsCacheSaveOptions
	// .MinSaveTtl zero (tests and non-config call sites). Config always
	// supplies dns.min_save_ttl, which patchDnsCache keeps at >= 1s.
	defaultMinSaveTtl = 15 * time.Second

	// Background-refresh backoff bounds. After a failed asynchronous refresh
	// of an expired entry, the next attempt for the same key waits
	// dnsRefreshBackoffInitial, doubling per consecutive failure up to
	// dnsRefreshBackoffMax. The stale answer keeps being served meanwhile;
	// without the backoff, a down upstream turns every query on the entry
	// into one doomed dial (and a warn line) apiece.
	dnsRefreshBackoffInitial = 10 * time.Second
	dnsRefreshBackoffMax     = 5 * time.Minute
)

// 64位哈希，理论冲突概率为 1/2^64，不绝对安全但是够用
type HashKey uint64

func hashKeyU64(k HashKey) uint64 { return uint64(k) }

// cachedRespVerdict memoizes the ResponseSelect outcome for a cached DNS
// response when response routing does not depend on client identity (mac/sip).
// Tagging with (routing, fromUpstream) ensures hot-swapping DnsController or
// transferring the cache across update-dns never reuses a stale verdict.
type cachedRespVerdict struct {
	routing      *dns.Dns
	fromUpstream *dns.Upstream
	index        consts.DnsResponseOutboundIndex
	nextUpstream *dns.Upstream
}

type dnsCache struct {
	Data       []byte
	TTLOffsets []uint16
	FetchedAt  time.Time
	MinRawTTL  uint32 // minimum raw TTL across TTLOffsets for O(1) isExpired
	IsNew      int32

	// respVerdict caches the last client-independent ResponseSelect decision
	// for this immutable cached answer.
	respVerdict atomic.Pointer[cachedRespVerdict]

	// refreshDelay is the backoff delay applied after the most recent failed
	// background refresh of this entry, and refreshNotBefore is the earliest
	// unix-nano instant at which the next one may start. Both live on the
	// entry, so backoff state evaporates when the entry is evicted or
	// replaced by a successful Save; zero means no backoff is in effect.
	refreshDelay     atomic.Int64
	refreshNotBefore atomic.Int64
	echRegisteredAt  atomic.Int64 // unix seconds when ECH public names were last registered
}

type commonDnsCache struct {
	cache *common.ShardedTimeWheelCache[HashKey, *dnsCache]
}

func NewCommonDnsCache() *commonDnsCache {
	c := &commonDnsCache{}
	c.cache = common.NewShardedTimeWheelCache[HashKey, *dnsCache](
		extendCacheDur, 5*time.Second, hashKeyU64, func(key HashKey, value *dnsCache, replaced bool) {
			common.Metrics.DnsCacheSize.With0().Dec()
			atomic.StoreInt32(&value.IsNew, 0)
		})
	return c
}

func (c *commonDnsCache) SetMaxEntries(maxTotal int) {
	c.cache.SetMaxEntries(maxTotal)
}

func (e *dnsCache) isExpired(now time.Time) bool {
	if len(e.TTLOffsets) == 0 {
		return false
	}
	elapsed := uint32(max(int64(now.Sub(e.FetchedAt)/time.Second), 0))
	if e.MinRawTTL <= elapsed {
		return true
	}
	return e.MinRawTTL-elapsed < minClientTtl
}

func (e *dnsCache) takeIsNew() bool {
	// Read-only load first avoids issuing a LOCK CMPXCHG (MESI write-invalidation)
	// on 99.99% of steady-state cache hits where IsNew is already 0.
	return atomic.LoadInt32(&e.IsNew) == 1 && atomic.CompareAndSwapInt32(&e.IsNew, 1, 0)
}

// Fresh reports whether key holds an entry that is not expired yet, mirroring
// the expiry rule of copyResponseFromCache (client ttl below minClientTtl
// counts as expired) without copying the payload.
func (c *commonDnsCache) Fresh(key HashKey, now time.Time) bool {
	e, ok := c.cache.Get(key)
	if !ok {
		return false
	}
	return !e.isExpired(now)
}

// PeekEntry looks up key and checks expiry without copying the response payload.
func (c *commonDnsCache) PeekEntry(key HashKey, now time.Time) (entry *dnsCache, expired bool, ok bool) {
	e, ok := c.cache.Get(key)
	if !ok {
		return nil, false, false
	}
	return e, e.isExpired(now), true
}

func (c *commonDnsCache) Get(key HashKey) (resp []byte, expired bool, isNew bool) {
	_, resp, expired, isNew = c.GetWithEntry(key)
	return resp, expired, isNew
}

func (c *commonDnsCache) GetWithEntry(key HashKey) (entry *dnsCache, resp []byte, expired bool, isNew bool) {
	cache, ok := c.cache.Get(key)
	if !ok {
		return nil, nil, false, false
	}
	resp, expired = copyResponseFromCache(cache)
	return cache, resp, expired, cache.takeIsNew()
}

// RefreshDelayed reports whether background refresh attempts for key are
// currently inside their failure backoff window.
func (c *commonDnsCache) RefreshDelayed(key HashKey, now time.Time) bool {
	e, ok := c.cache.Get(key)
	if !ok {
		return false
	}
	return now.UnixNano() < e.refreshNotBefore.Load()
}

// PostponeRefresh records a failed background refresh of key and backs the
// next attempt off exponentially, capped at max. It is a no-op when the
// entry is already gone. The delay lives on the entry, so a successful Save
// replaces it together with the rest of the backoff state.
func (c *commonDnsCache) PostponeRefresh(key HashKey, now time.Time) {
	e, ok := c.cache.Get(key)
	if !ok {
		return
	}
	delay := time.Duration(e.refreshDelay.Load())
	if delay == 0 {
		delay = dnsRefreshBackoffInitial
	} else {
		delay = min(delay*2, dnsRefreshBackoffMax)
	}
	e.refreshDelay.Store(int64(delay))
	e.refreshNotBefore.Store(now.Add(delay).UnixNano())
}

// Range iterates over every cached DNS response. See common.TimeWheelCache.Range.
func (c *commonDnsCache) Range(fn func(key HashKey, value *dnsCache, ttl time.Duration) bool) {
	c.cache.Range(fn)
}

func copyResponseFromCache(cache *dnsCache) ([]byte, bool) {
	return copyResponseFromCacheAt(cache, time.Now())
}

func copyResponseFromCacheAt(cache *dnsCache, now time.Time) ([]byte, bool) {
	respData := getDnsRespBuf(len(cache.Data))
	copy(respData, cache.Data)

	elapsed := uint32(max(int64(now.Sub(cache.FetchedAt)/time.Second), 0))
	expired := false
	for _, offset := range cache.TTLOffsets {
		rawTtl := binary.BigEndian.Uint32(respData[offset : offset+4])
		clientTtl := uint32(0)
		if rawTtl > elapsed {
			clientTtl = rawTtl - elapsed
		}
		if clientTtl < minClientTtl {
			clientTtl = minClientTtl
			expired = true
		}
		binary.BigEndian.PutUint32(respData[offset:offset+4], clientTtl)
	}
	return respData, expired
}

// dnsCacheSaveOptions configures how a forwarded answer is stored.
type dnsCacheSaveOptions struct {
	// FixedTtl, when positive, overrides every answer TTL
	// (dns.fixed_domain_ttl).
	FixedTtl int
	// DirectSave stores data without copying; the caller must not reuse it.
	DirectSave bool
	// StaleWindow is how long the entry is retained past its record TTL, so an
	// expired answer can still be served while it refreshes. Zero means the
	// entry is dropped as soon as its records expire (no stale answers).
	StaleWindow time.Duration
	// MinSaveTtl drops answers whose longest TTL is shorter than this. Zero
	// falls back to defaultMinSaveTtl.
	MinSaveTtl time.Duration
}

func (c *commonDnsCache) Save(key HashKey, data []byte, opt dnsCacheSaveOptions) {
	it, ok := newDNSRRIterator(data)
	if !ok {
		return
	}
	lenRRs := it.remain
	if lenRRs == 0 {
		return
	}

	ttlOffsets := make([]uint16, 0, min(lenRRs, 16))
	var maxTTL uint32
	minTTL := ^uint32(0)
	if opt.FixedTtl > 0 {
		maxTTL = uint32(opt.FixedTtl)
		minTTL = maxTTL
		for off, ok := it.Next(); ok; off, ok = it.Next() {
			ttlOffsets = append(ttlOffsets, uint16(off+4))
			binary.BigEndian.PutUint32(data[off+4:off+8], maxTTL)
		}
	} else {
		// Every answer RR ages independently on serve (copyResponseFromCache
		// walks all ttOffsets), so the entry lives for the longest TTL in the
		// answer section whatever its type. Taking maxTTL from A/AAAA alone used
		// to skip caching answers that carry no address records at all -
		// HTTPS/SVCB, TXT, MX, SRV - so those were re-queried every time.
		for off, ok := it.Next(); ok; off, ok = it.Next() {
			ttlOffsets = append(ttlOffsets, uint16(off+4))
			ttl := binary.BigEndian.Uint32(data[off+4 : off+8])
			if ttl > maxTTL {
				maxTTL = ttl
			}
			if ttl < minTTL {
				minTTL = ttl
			}
		}
	}
	if len(ttlOffsets) == 0 {
		// Without answer RR TTL offsets, copyResponseFromCache cannot age the
		// entry; refusing to cache avoids pinning empty/malformed answers forever
		// when FixedTtl > 0.
		return
	}
	// A TTL of zero means "do not cache" (RFC 2181), and min_save_ttl is the
	// operator's larger floor.
	minSave := opt.MinSaveTtl
	if minSave <= 0 {
		minSave = defaultMinSaveTtl
	}
	if maxTTL == 0 || maxTTL < uint32(minSave/time.Second) {
		return
	}

	newCache := &dnsCache{}
	newCache.TTLOffsets = ttlOffsets
	newCache.MinRawTTL = minTTL
	newCache.FetchedAt = time.Now()
	atomic.StoreInt32(&newCache.IsNew, 1)

	// Only take direct ownership when the slice doesn't pin significant slack
	// capacity (e.g. a 1500B read buffer holding a 90B reply).
	if opt.DirectSave && cap(data) <= len(data)+64 {
		newCache.Data = data
	} else {
		dataCopy := make([]byte, len(data))
		copy(dataCopy, data)
		newCache.Data = dataCopy
	}

	// Retain the entry for its records' lifetime plus the stale window, so a
	// record that is still valid is never evicted and an expired one stays
	// available for the optimistic answer. The wheel rounds the TTL up to its
	// tick, so the entry cannot disappear before the records expire.
	retention := time.Duration(maxTTL)*time.Second + opt.StaleWindow
	c.cache.SaveWithTTL(key, newCache, retention)
	common.Metrics.DnsCacheSize.With0().Inc()
}

func (c *commonDnsCache) Close() error {
	c.cache.Close()
	return nil
}
