/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"encoding/binary"
	"net/netip"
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

// respVerdictClientKey identifies the inputs of a client-specific ResponseSelect
// decision. The cache entry already scopes qname/qtype/outbound/dialer, but not
// the answering upstream: race-group members with the same outbound/dialer share
// an entry, so their verdicts must not overwrite each other for the same client.
type respVerdictClientKey struct {
	mac          [6]byte
	srcIP        netip.Addr
	fromUpstream *dns.Upstream
}

const maxClientVerdicts = 16

// dnsCacheEpoch anchors monotonic timestamps stored in dnsCache.fetchedNano so
// each cache entry saves 16 bytes compared to time.Time without truncation drift.
var dnsCacheEpoch = time.Now()

func (e *dnsCache) elapsedSec(now time.Time) uint32 {
	diff := now.Sub(dnsCacheEpoch).Nanoseconds() - e.fetchedNano
	if diff <= 0 {
		return 0
	}
	return uint32(diff / int64(time.Second))
}

func (e *dnsCache) setFetchedAt(t time.Time) {
	e.fetchedNano = t.Sub(dnsCacheEpoch).Nanoseconds()
}

type dnsCache struct {
	Data          []byte
	TTLOffsets    []uint16
	ttlOffsetsBuf [4]uint16
	fetchedNano   int64
	MinRawTTL     uint32 // minimum raw TTL across TTLOffsets for O(1) isExpired
	IsNew         int32

	// respVerdict caches the last client-independent ResponseSelect decision
	// for this immutable cached answer.
	respVerdict atomic.Pointer[cachedRespVerdict]

	// clientVerdicts holds client-dependent ResponseSelect decisions. It is
	// only populated when the response routing contains mac()/sip() rules;
	// the map is copy-on-write so the hot lookup needs no lock. Keeping the
	// map bounded prevents a large client population from pinning verdict
	// objects for every cached answer.
	clientVerdicts atomic.Pointer[map[respVerdictClientKey]*cachedRespVerdict]

	// A cache entry can be shared by several race-group upstreams: the cache
	// key contains qname/qtype/outbound/dialer but not the upstream itself.
	// Refresh deduplication and failure backoff must therefore be per
	// (entry, upstream), not per entry, or a failing member would suppress a
	// healthy sibling's refresh. AsIs upstreams are allocated per query, so
	// they use a stable address/port key instead of the pointer.
	refreshMu       sync.Mutex
	refreshStates   map[dnsRefreshKey]*dnsRefreshState
	echRegisteredAt atomic.Int64 // unix seconds when ECH public names were last registered
}

type dnsRefreshState struct {
	inFlight  bool
	delay     int64 // nanoseconds
	notBefore int64 // unix nanoseconds
}

type dnsRefreshKey struct {
	upstream *dns.Upstream
	asisAddr netip.AddrPort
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

// ClearVerdicts drops all cached ResponseSelect results and in-flight/backoff
// refresh state while keeping the response payloads. It is used by
// TransferResponseCache: a routing hot-swap keeps the answers but invalidates
// the old routing/upstream references held by verdict and refresh caches.
// Client verdicts would otherwise pin old *dns.Dns and *dns.Upstream objects
// and fill the bounded client map with unusable slots.
func (c *commonDnsCache) ClearVerdicts() {
	c.cache.Range(func(_ HashKey, value *dnsCache, _ time.Duration) bool {
		if value != nil {
			value.respVerdict.Store(nil)
			value.clientVerdicts.Store(nil)
			value.clearRefreshStates()
		}
		return true
	})
}

func (e *dnsCache) clearRefreshStates() {
	e.refreshMu.Lock()
	e.refreshStates = nil
	e.refreshMu.Unlock()
}

func (e *dnsCache) loadClientVerdict(key respVerdictClientKey) *cachedRespVerdict {
	if m := e.clientVerdicts.Load(); m != nil {
		return (*m)[key]
	}
	return nil
}

func (e *dnsCache) storeClientVerdict(key respVerdictClientKey, verdict *cachedRespVerdict) {
	for {
		old := e.clientVerdicts.Load()
		if old != nil && len(*old) >= maxClientVerdicts {
			if _, exists := (*old)[key]; !exists {
				hasStale := false
				for _, v := range *old {
					if v.routing != verdict.routing {
						hasStale = true
						break
					}
				}
				if !hasStale {
					return
				}
			}
		}
		capHint := 1
		if old != nil {
			capHint = min(len(*old)+1, maxClientVerdicts)
		}
		next := make(map[respVerdictClientKey]*cachedRespVerdict, capHint)
		if old != nil {
			// Entries from an older routing generation must not pin old
			// *dns.Dns/*dns.Upstream objects or consume the client-slot cap.
			// Prune them on every store; the common case of a single routing
			// generation is a plain copy-on-write copy.
			for k, v := range *old {
				if v.routing == verdict.routing {
					next[k] = v
				}
			}
		}
		if _, exists := next[key]; !exists && len(next) >= maxClientVerdicts {
			return
		}
		next[key] = verdict
		if e.clientVerdicts.CompareAndSwap(old, &next) {
			return
		}
	}
}

func (e *dnsCache) isExpired(now time.Time) bool {
	if len(e.TTLOffsets) == 0 {
		return false
	}
	elapsed := e.elapsedSec(now)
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

func refreshKeyForUpstream(upstream *dns.Upstream) dnsRefreshKey {
	if upstream == nil {
		return dnsRefreshKey{}
	}
	if !upstream.IsAsIs {
		return dnsRefreshKey{upstream: upstream}
	}
	addr := upstream.Ip4
	if !addr.IsValid() {
		addr = upstream.Ip6
	}
	if addr.IsValid() {
		return dnsRefreshKey{asisAddr: netip.AddrPortFrom(addr, upstream.Port)}
	}
	// Malformed AsIs upstreams fall back to the entry-level sentinel rather
	// than retaining a fresh per-query pointer forever.
	return dnsRefreshKey{}
}

func (e *dnsCache) refreshStateLocked(key dnsRefreshKey) *dnsRefreshState {
	if e.refreshStates == nil {
		e.refreshStates = make(map[dnsRefreshKey]*dnsRefreshState)
	}
	state := e.refreshStates[key]
	if state == nil {
		state = &dnsRefreshState{}
		e.refreshStates[key] = state
	}
	return state
}

// tryStartRefresh admits at most one background refresh goroutine per
// (cache entry, upstream identity) and returns a token identifying that
// generation of refresh state. A shared entry may be served by multiple
// race-group members; they must not suppress each other's refresh or share a
// failure backoff. Dynamic AsIs upstreams use their address/port as identity.
func (e *dnsCache) tryStartRefresh(upstream *dns.Upstream, now time.Time) (*dnsRefreshState, bool) {
	key := refreshKeyForUpstream(upstream)
	e.refreshMu.Lock()
	defer e.refreshMu.Unlock()
	state := e.refreshStates[key]
	if state == nil {
		state = e.refreshStateLocked(key)
	}
	if state.inFlight || now.UnixNano() < state.notBefore {
		return nil, false
	}
	state.inFlight = true
	return state, true
}

// finishRefresh releases the per-upstream in-flight slot. On success the
// backoff state is discarded; on failure postponeRefresh has already retained
// it for the next attempt. The token must still be the state installed in the
// map; a late goroutine from before a handoff must not touch a new generation.
func (e *dnsCache) finishRefresh(upstream *dns.Upstream, token *dnsRefreshState, success bool) {
	key := refreshKeyForUpstream(upstream)
	e.refreshMu.Lock()
	defer e.refreshMu.Unlock()
	state := e.refreshStates[key]
	if token == nil || state != token {
		return
	}
	state.inFlight = false
	if success || state.delay == 0 {
		delete(e.refreshStates, key)
		if len(e.refreshStates) == 0 {
			e.refreshStates = nil
		}
	}
}

func (e *dnsCache) bumpRefreshBackoffLocked(state *dnsRefreshState, now time.Time) {
	delay := time.Duration(state.delay)
	if delay == 0 {
		delay = dnsRefreshBackoffInitial
	} else {
		delay = min(delay*2, dnsRefreshBackoffMax)
	}
	state.delay = int64(delay)
	state.notBefore = now.Add(delay).UnixNano()
}

// postponeRefresh records a failure on the state created by tryStartRefresh.
// It deliberately does not recreate state cleared by a handoff, and a token
// from an older generation must not apply its failure to the new state under
// the same (entry, upstream) key.
func (e *dnsCache) postponeRefresh(upstream *dns.Upstream, token *dnsRefreshState, now time.Time) {
	key := refreshKeyForUpstream(upstream)
	e.refreshMu.Lock()
	defer e.refreshMu.Unlock()
	state := e.refreshStates[key]
	if token == nil || state != token {
		return
	}
	e.bumpRefreshBackoffLocked(state, now)
}

// postponeRefreshOrCreate is the legacy entry-level helper used by tests and
// the no-entry fallback; refresh goroutines use postponeRefresh instead.
func (e *dnsCache) postponeRefreshOrCreate(upstream *dns.Upstream, now time.Time) {
	key := refreshKeyForUpstream(upstream)
	e.refreshMu.Lock()
	defer e.refreshMu.Unlock()
	state := e.refreshStateLocked(key)
	e.bumpRefreshBackoffLocked(state, now)
}

func (e *dnsCache) refreshDelayed(upstream *dns.Upstream, now time.Time) bool {
	key := refreshKeyForUpstream(upstream)
	e.refreshMu.Lock()
	defer e.refreshMu.Unlock()
	state := e.refreshStates[key]
	return state != nil && now.UnixNano() < state.notBefore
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
	cache, ok := c.cache.Get(key)
	if !ok {
		return nil, false, false
	}
	resp, expired = copyResponseFromCache(cache)
	return resp, expired, cache.takeIsNew()
}

// RefreshDelayed reports whether background refresh attempts for key are
// currently inside their failure backoff window.
func (c *commonDnsCache) RefreshDelayed(key HashKey, now time.Time) bool {
	e, ok := c.cache.Get(key)
	if !ok {
		return false
	}
	return e.refreshDelayed(nil, now)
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
	e.postponeRefreshOrCreate(nil, now)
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

	elapsed := cache.elapsedSec(now)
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

func (c *commonDnsCache) Save(key HashKey, data []byte, opt dnsCacheSaveOptions) bool {
	_, ok := c.saveEntry(key, data, opt)
	return ok
}

func (c *commonDnsCache) saveEntry(key HashKey, data []byte, opt dnsCacheSaveOptions) (*dnsCache, bool) {
	it, ok := newDNSRRIterator(data)
	if !ok {
		return nil, false
	}
	lenRRs := it.remain
	if lenRRs == 0 {
		return nil, false
	}

	var ttlBuf [8]uint16
	ttlOffsets := ttlBuf[:0]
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
		return nil, false
	}
	// A TTL of zero means "do not cache" (RFC 2181), and min_save_ttl is the
	// operator's larger floor.
	minSave := opt.MinSaveTtl
	if minSave <= 0 {
		minSave = defaultMinSaveTtl
	}
	if maxTTL == 0 || maxTTL < uint32(minSave/time.Second) {
		return nil, false
	}

	newCache := &dnsCache{}
	if len(ttlOffsets) <= len(newCache.ttlOffsetsBuf) {
		copy(newCache.ttlOffsetsBuf[:], ttlOffsets)
		newCache.TTLOffsets = newCache.ttlOffsetsBuf[:len(ttlOffsets)]
	} else {
		heapOffsets := make([]uint16, len(ttlOffsets))
		copy(heapOffsets, ttlOffsets)
		newCache.TTLOffsets = heapOffsets
	}
	newCache.MinRawTTL = minTTL
	newCache.setFetchedAt(time.Now())
	atomic.StoreInt32(&newCache.IsNew, 1)

	// Only take direct ownership when the slice doesn't pin significant slack
	// capacity (e.g. a 1500B read buffer holding a 90B reply) and never steals
	// a buffer belonging to dnsRespBufPool.
	if opt.DirectSave && cap(data) <= len(data)+64 && cap(data) != dnsRespSmallCap {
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
	return newCache, true
}

func (c *commonDnsCache) Len() int {
	if c == nil || c.cache == nil {
		return 0
	}
	return c.cache.Len()
}

func (c *commonDnsCache) Close() error {
	c.cache.Close()
	return nil
}
