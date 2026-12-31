/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"encoding/binary"
	"fmt"
	"hash/maphash"
	"io"
	"maps"
	"math"
	"math/bits"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/dnswire"
	"github.com/daeuniverse/dae/common/netutils"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/dns"
	"github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/dae/component/sniffing"
	"github.com/daeuniverse/dae/config"
	"github.com/daeuniverse/dae/internal/dnstop"
	log "github.com/daeuniverse/dae/pkg/logger"
	"github.com/daeuniverse/dae/pkg/logger/fastlog"
	"github.com/daeuniverse/outbound/pkg/fastrand"
	"github.com/daeuniverse/outbound/pool"
)

// TODO: reload时保留lookup cache

const (
	MaxDnsLookupDepth = 3
	// A response rule can upgrade a query to another upstream (e.g. cn_dns
	// answering a foreign IP), so every cache hit for that name takes two
	// probes: the intermediate answer is always discarded. Learning the final
	// upstream lets the request phase dial it directly. The learned entry is
	// trusted for as long as the answer that justified it would still be fresh,
	// so its lifetime follows that answer's TTL, clamped to avoid churn on very
	// short TTLs and to re-validate very long ones. It stays advisory: the
	// response rules still run on every answer, so a stale value costs
	// efficiency, never correctness, and a DNS hot-swap rebuilds the request
	// cache from scratch.
	minLearnedRouteTTL = 30 * time.Second
	maxLearnedRouteTTL = 10 * time.Minute
)

type IpVersionPrefer int

const (
	IpVersionPrefer_No IpVersionPrefer = 0
	IpVersionPrefer_4  IpVersionPrefer = 4
	IpVersionPrefer_6  IpVersionPrefer = 6
)

var (
	// ErrDnsForwardersClosed is returned when a forwarder is requested
	// after the controller's forwarder cache has been swept by Close.
	// In-flight queries that outlived the close handle-gate must fail
	// instead of repopulating forwarders nothing will ever close again.
	ErrDnsForwardersClosed = fmt.Errorf("dns forwarder cache is closed")
	// ErrDnsDialerClosed is returned when the dialer a forwarder would be
	// pinned to is already closed (removed by update-sub or shutdown), so the
	// caller must not cache or dial through it.
	ErrDnsDialerClosed = fmt.Errorf("dns forwarder's dialer is closed")
)

type DnsControllerOption struct {
	MatchBitmap        func(fqdn string, bitmap []uint32)
	NewLookupCache     func(ip netip.Addr, domainBitmap *[32]uint32) error
	LookupCacheTimeout func(ip netip.Addr, domainBitmap *[32]uint32) error
	ClearLookupCache   func() error
	BestDialerChooser  func(req *dnsRequest, upstream *dns.Upstream, outArg *dialArgument) error
	IpVersionPrefer    int
	FixedDomainTtl     map[string]int
	MinSniffingTtl     time.Duration
	EnableCache        bool
	OptimisticCache    bool
	CacheStaleWindow   time.Duration
	MinSaveTtl         time.Duration
	SniffVerifyMode    consts.SniffVerifyMode
	// EcsDefault is the global dns.ecs policy ("strip"/"pass"),
	// already validated by ParseEcsDefault. Nil means pass-through.
	EcsDefault string
}

type lookupCacheOpKind uint8

const (
	lookupOpAdd lookupCacheOpKind = iota
	lookupOpRemove
	lookupOpClear
)

type lookupCacheOp struct {
	kind   lookupCacheOpKind
	ip     netip.Addr
	bitmap *[32]uint32
}

type coreIpDomainCacheValue struct {
	ip     netip.Addr
	bitmap *[32]uint32
}

type staticSeenKey struct {
	qhash HashKey
	qtype uint16
}

type staticSeenVal struct {
	entry     *dns.CompiledStaticEntry
	refreshAt int64
}

const maxStaticSeenEntries = 4096

type singleFlightResult struct {
	data       []byte
	saved      bool
	cacheEntry *dnsCache
}

type DnsController struct {
	routing     *dns.Dns
	qtypePrefer uint16

	matchBitmap        func(fqdn string, bitmap []uint32)
	newLookupCache     func(ip netip.Addr, domainBitmap *[32]uint32) error
	lookupCacheTimeout func(ip netip.Addr, domainBitmap *[32]uint32) error
	clearLookupCache   func() error
	bestDialerChooser  func(req *dnsRequest, upstream *dns.Upstream, outArg *dialArgument) error

	fixedDomainTtl   map[string]int
	minSniffingTtl   time.Duration
	enableCache      bool
	optimisticCache  bool
	cacheStaleWindow time.Duration
	minSaveTtl       time.Duration
	dnsCache         *commonDnsCache
	dnsCacheHashSeed maphash.Seed
	// dnsCacheShared is set when the response cache was handed to a successor
	// controller (update-dns). The old controller keeps the pointer so its
	// in-flight refresh goroutines still work, but must not close it. verdictMu
	// serializes its final verdict store against ClearVerdicts, so a retired
	// controller cannot reintroduce old-routing verdicts after the handoff.
	verdictMu      sync.RWMutex
	dnsCacheShared atomic.Bool
	// dnsForwardersClosed is set before Close sweeps the forwarder cache.
	// getOrCreate re-checks it after a store so an in-flight query that
	// outlived the close handle-gate cannot repopulate a forwarder that
	// nothing will ever sweep or close again.
	dnsForwardersClosed atomic.Bool
	dnsForwarderCache   dnsForwarderCache
	requestSelectCache  *common.ShardedTimeWheelCache[HashKey, consts.DnsRequestOutboundIndex]
	coreIpDomainCache   *common.ShardedTimeWheelCache[HashKey, coreIpDomainCacheValue] // Key: Hash by qname + ip
	sniffDomainCache    *common.ShardedTimeWheelCache[HashKey, struct{}]               // Key: Loose mode hashes by qname; Strict mode hashes by qname+ip. Used by VerifySniff.
	// sniffVerifyMode is hot-updatable (global.sniff_verify_mode); stored as an
	// atomic.Value so DNS request/response paths read one consistent mode.
	sniffVerifyMode atomic.Value // consts.SniffVerifyMode

	// ecsDefaultSpec is the effective dns.ecs default (validated at
	// construction). Per-dialer [ecs: ...] annotations override it;
	// nil means pass-through.
	ecsDefaultSpec *dialer.EcsSpec
	ecsDefaultHash uint64

	// bitmapIntern canonicalizes domain match bitmaps by content: domains with
	// an identical match result (e.g. every geosite:cn-only domain) share one
	// *[32]uint32. Cleared on routing reload; patterns are tied to the matcher.
	bitmapInternMu sync.Mutex
	bitmapIntern   map[[32]uint32]*[32]uint32

	// Serialized FIFO queue for eBPF domain lookup map updates (add/remove/clear)
	// so concurrent insertions and time-wheel evictions never reorder relative
	// to coreIpDomainCache mutations.
	// lookupCacheMu serializes ReplayDomainBitmaps (clear + lookupOpClear) and
	// TransferDomainState against concurrent updateLookupCache writers so adds
	// cannot slip between Clear and lookupOpClear or target a transferred cache.
	lookupCacheMu          sync.RWMutex
	domainStateTransferred atomic.Bool
	lookupOpMu             sync.Mutex
	lookupOps              []lookupCacheOp
	lookupOpClosed         bool
	lookupOpWake           chan struct{}
	lookupOpDone           chan struct{}

	staticSeenMu sync.Mutex
	staticSeen   map[staticSeenKey]staticSeenVal

	asIsUpstreamsMu sync.RWMutex
	asIsUpstreams   map[netip.AddrPort]*dns.Upstream

	singleFlightGroup common.SingleFlight[HashKey, singleFlightResult, singleFlightParam] // Key: Hash by qname + ip + *outbound
}

func parseIpVersionPreference(prefer int) (uint16, error) {
	switch prefer := IpVersionPrefer(prefer); prefer {
	case IpVersionPrefer_No:
		return 0, nil
	case IpVersionPrefer_4:
		return dnswire.TypeA, nil
	case IpVersionPrefer_6:
		return dnswire.TypeAAAA, nil
	default:
		return 0, fmt.Errorf("unknown preference: %v", prefer)
	}
}

func NewDnsController(routing *dns.Dns, option *DnsControllerOption) (c *DnsController, err error) {
	// Parse ip version preference and default ECS before spawning cache
	// time-wheel goroutines so error returns never leak background workers.
	prefer, err := parseIpVersionPreference(option.IpVersionPrefer)
	if err != nil {
		return nil, err
	}
	ecsDefaultSpec, err := ParseEcsDefault(option.EcsDefault)
	if err != nil {
		return nil, err
	}

	c = &DnsController{
		routing:     routing,
		qtypePrefer: prefer,

		matchBitmap:        option.MatchBitmap,
		newLookupCache:     option.NewLookupCache,
		lookupCacheTimeout: option.LookupCacheTimeout,
		clearLookupCache:   option.ClearLookupCache,
		bestDialerChooser:  option.BestDialerChooser,

		fixedDomainTtl:     option.FixedDomainTtl,
		minSniffingTtl:     option.MinSniffingTtl,
		enableCache:        option.EnableCache,
		optimisticCache:    option.OptimisticCache,
		cacheStaleWindow:   option.CacheStaleWindow,
		minSaveTtl:         option.MinSaveTtl,
		ecsDefaultSpec:     ecsDefaultSpec,
		dnsCache:           NewCommonDnsCache(),
		dnsCacheHashSeed:   maphash.MakeSeed(),
		requestSelectCache: common.NewShardedTimeWheelCache[HashKey, consts.DnsRequestOutboundIndex](1*time.Hour, 5*time.Second, hashKeyU64, nil),
		sniffDomainCache:   common.NewShardedTimeWheelCache[HashKey, struct{}](1*time.Hour, 5*time.Second, hashKeyU64, nil),
		bitmapIntern:       make(map[[32]uint32]*[32]uint32),
		lookupOpWake:       make(chan struct{}, 1),
		lookupOpDone:       make(chan struct{}),
	}
	c.syncHashSeed(c.dnsCacheHashSeed)
	c.dnsCache.SetMaxEntries(32768)
	c.requestSelectCache.SetMaxEntries(32768)
	c.sniffDomainCache.SetMaxEntries(32768)
	c.sniffVerifyMode.Store(option.SniffVerifyMode)
	go c.lookupWorkerLoop()
	c.coreIpDomainCache = common.NewShardedTimeWheelCache(
		1*time.Hour, 5*time.Second, hashKeyU64, func(_ HashKey, v coreIpDomainCacheValue, replaced bool) {
			if !replaced {
				c.recycleLookupCache(v.ip, v.bitmap)
			}
		})
	c.coreIpDomainCache.SetSnapshotEnabled(false)
	return c, nil
}

func (c *DnsController) getSniffVerifyMode() consts.SniffVerifyMode {
	if v := c.sniffVerifyMode.Load(); v != nil {
		return v.(consts.SniffVerifyMode)
	}
	return ""
}

// SetSniffVerifyMode updates the mode without rebuilding the controller.
func (c *DnsController) SetSniffVerifyMode(mode consts.SniffVerifyMode) {
	c.sniffVerifyMode.Store(mode)
}

// dnsForwarderCache is a copy-on-write typed map for cached DNS forwarders.
// The key set is tiny and write-rare (one entry per upstream+dialer pair),
// while Load runs on every DNS cache miss; using atomic.Pointer eliminates
// the 192-byte key boxing that sync.Map incurs on every lookup.
type dnsForwarderCache struct {
	mu   sync.Mutex
	snap atomic.Pointer[map[dnsForwarderKey]*dnsForwarderEntry]
}

func (fc *dnsForwarderCache) Load(key dnsForwarderKey) (*dnsForwarderEntry, bool) {
	if m := fc.snap.Load(); m != nil {
		entry, ok := (*m)[key]
		return entry, ok
	}
	return nil, false
}

func (fc *dnsForwarderCache) Store(key dnsForwarderKey, entry *dnsForwarderEntry) {
	fc.mu.Lock()
	defer fc.mu.Unlock()
	old := fc.snap.Load()
	n := 1
	if old != nil {
		n += len(*old)
	}
	next := make(map[dnsForwarderKey]*dnsForwarderEntry, n)
	if old != nil {
		maps.Copy(next, *old)
	}
	next[key] = entry
	fc.snap.Store(&next)
}

func (fc *dnsForwarderCache) LoadOrStore(key dnsForwarderKey, entry *dnsForwarderEntry) (actual *dnsForwarderEntry, loaded bool) {
	fc.mu.Lock()
	defer fc.mu.Unlock()
	old := fc.snap.Load()
	if old != nil {
		if cur, ok := (*old)[key]; ok {
			return cur, true
		}
	}
	n := 1
	if old != nil {
		n += len(*old)
	}
	next := make(map[dnsForwarderKey]*dnsForwarderEntry, n)
	if old != nil {
		maps.Copy(next, *old)
	}
	next[key] = entry
	fc.snap.Store(&next)
	return entry, false
}

func (fc *dnsForwarderCache) LoadAndDelete(key dnsForwarderKey) (*dnsForwarderEntry, bool) {
	fc.mu.Lock()
	defer fc.mu.Unlock()
	old := fc.snap.Load()
	if old == nil {
		return nil, false
	}
	entry, ok := (*old)[key]
	if !ok {
		return nil, false
	}
	next := make(map[dnsForwarderKey]*dnsForwarderEntry, len(*old)-1)
	for k, v := range *old {
		if k != key {
			next[k] = v
		}
	}
	fc.snap.Store(&next)
	return entry, true
}

func (fc *dnsForwarderCache) TakeAll() map[dnsForwarderKey]*dnsForwarderEntry {
	fc.mu.Lock()
	old := fc.snap.Load()
	empty := make(map[dnsForwarderKey]*dnsForwarderEntry)
	fc.snap.Store(&empty)
	fc.mu.Unlock()
	if old == nil {
		return nil
	}
	return *old
}

// evictForwarder removes and closes a cached forwarder. Called by the dialer's
// close listener and by DnsController.Close.
func (c *DnsController) evictForwarder(key dnsForwarderKey) {
	entry, ok := c.dnsForwarderCache.LoadAndDelete(key)
	if !ok || entry == nil {
		return
	}
	if entry.unregister != nil {
		entry.unregister()
	}
	if closer, ok := entry.forwarder.(io.Closer); ok {
		_ = closer.Close()
	}
}

// dnsForwarderEntry is a cached forwarder plus the close-listener handle that
// evicts it when its dialer is closed. Keeping the handle here is what lets
// the cache avoid pinning a dialer that update-sub removed.
type dnsForwarderEntry struct {
	forwarder  DnsForwarder
	unregister func()
}

type dnsRequest struct {
	AddrPortPair
	routingResult *bpfRoutingResult
	isTcp         bool
}

var dnsRequestPool = sync.Pool{New: func() any { return &dnsRequest{} }}

func ObtainDnsRequest(src, dst netip.AddrPort, routingResult *bpfRoutingResult, isTcp bool) *dnsRequest {
	v := dnsRequestPool.Get()
	dq := v.(*dnsRequest)
	dq.Src = src
	dq.Dst = dst
	dq.routingResult = routingResult
	dq.isTcp = isTcp
	return dq
}

func RecycleDnsRequest(q *dnsRequest) {
	*q = dnsRequest{}
	dnsRequestPool.Put(q)
}

type dialArgument struct {
	networkType *common.NetworkType
	Dialer      *dialer.Dialer
	Outbound    *outbound.DialerGroup
	Target      netip.AddrPort
	// staticEntry names the static entry when the upstream answers in process
	// (no target is dialed); empty otherwise. Pooled with the struct, so it is
	// reset on every chooseBestDnsDialer call.
	staticEntry string
	// mark        uint32
}

var dialArgumentPool = sync.Pool{
	New: func() any {
		return &dialArgument{}
	},
}

type singleFlightParam struct {
	key          dnsForwarderKey
	upstream     *dns.Upstream
	dialArg      *dialArgument
	c            *DnsController
	data         []byte
	qi           queryInfo
	isBackground bool
}

type dnsForwarderKey struct {
	scheme      dns.UpstreamScheme
	hostname    string
	path        string
	networkType *common.NetworkType
	dialer      *dialer.Dialer
	target      netip.AddrPort
}

const maxAsIsUpstreams = 64

func (c *DnsController) getAsIsUpstream(dst netip.AddrPort) *dns.Upstream {
	c.asIsUpstreamsMu.RLock()
	up := c.asIsUpstreams[dst]
	c.asIsUpstreamsMu.RUnlock()
	if up != nil {
		return up
	}
	up = &dns.Upstream{
		Scheme:   "udp",
		Hostname: dst.Addr().String(),
		Port:     dst.Port(),
		Ip46:     netutils.FromAddr(dst.Addr()),
		IsAsIs:   true,
		Outbound: consts.OutboundLogicalAnd,
		// Every client-chosen resolver collapses into one series.
		Label: dnsAsIsMetricLabel,
	}
	c.asIsUpstreamsMu.Lock()
	if c.asIsUpstreams == nil {
		c.asIsUpstreams = make(map[netip.AddrPort]*dns.Upstream)
	}
	if existing, ok := c.asIsUpstreams[dst]; ok {
		c.asIsUpstreamsMu.Unlock()
		return existing
	}
	if len(c.asIsUpstreams) >= maxAsIsUpstreams {
		clear(c.asIsUpstreams)
	}
	c.asIsUpstreams[dst] = up
	c.asIsUpstreamsMu.Unlock()
	return up
}

type queryInfo struct {
	qname string
	qtype uint16
	qhash HashKey
}

type dnsResponseData struct {
	respData []byte
	fromPool bool
	isNew    bool
	// rejected marks a policy reject (routing/response rule or AAAA without a
	// v6 dialer), so the top-domains collector can tell a blocked name from a
	// resolved one once, at the end of the request.
	rejected bool

	upstreamFrom *dns.Upstream
	cacheEntry   *dnsCache
	staticEntry  *dns.CompiledStaticEntry
}

var dnsResponseDataPool = sync.Pool{
	New: func() any {
		return &dnsResponseData{}
	},
}

// mixDnsAnnotationKey folds the per-dialer annotation identity and the
// effective ECS policy into the DNS cache key. Returns (mixed,
// isolated): isolated reports whether a dns_cache_tag domain was
// applied (callers stop mixing further keys). The annotation's ECS
// policy wins over the global default; dialers applying different ECS
// policies must not share cached answers, so the canonical ECS key is
// mixed into both branches. With no annotations and no global default
// the key stays bit-identical to the legacy scheme.
func (c *DnsController) syncHashSeed(seed maphash.Seed) {
	c.dnsCacheHashSeed = seed
	if c.ecsDefaultSpec != nil {
		c.ecsDefaultHash = maphash.String(seed, c.ecsDefaultSpec.Key)
	} else {
		c.ecsDefaultHash = 0
	}
}

func mixDnsAnnotationKey(h1 uint64, seed maphash.Seed, anno *dialer.Annotation, ecsDefaultHash uint64) (uint64, bool) {
	if anno != nil && anno.Ecs != nil {
		h1 ^= maphash.String(seed, anno.Ecs.Key)
	} else {
		h1 ^= ecsDefaultHash
	}
	if anno == nil {
		return h1, false
	}
	if anno.DnsCacheTag != "" {
		h1 ^= maphash.String(seed, anno.DnsCacheTag)
	}
	return h1, anno.DnsCacheTag != ""
}

func (c *DnsController) getHashKeyWithQHash(qhash HashKey, qtype uint16, outboundArg *outbound.DialerGroup, dialerArg *dialer.Dialer) HashKey {
	h1 := uint64(qhash) ^ (uint64(qtype) << 32)
	if outboundArg != nil {
		// If the dialer has a dns_cache_tag annotation, use it as the cache domain.
		// Dialers with the same tag share DNS cache; different tags are isolated.
		var anno *dialer.Annotation
		if dialerArg != nil {
			anno = outboundArg.GetAnnotation(dialerArg)
		}
		var isolated bool
		if h1, isolated = mixDnsAnnotationKey(h1, c.dnsCacheHashSeed, anno, c.ecsDefaultHash); isolated {
			return HashKey(h1)
		}
		h1 ^= uint64(uintptr(unsafe.Pointer(outboundArg)))
	}
	return HashKey(h1)
}

func (c *DnsController) GetHashKey(qname string, qtype uint16, outboundArg *outbound.DialerGroup, dialerArg *dialer.Dialer) HashKey {
	return c.getHashKeyWithQHash(c.QnameHash(qname), qtype, outboundArg, dialerArg)
}

func (c *DnsController) qhashForQuery(qi queryInfo) HashKey {
	if qi.qhash != 0 {
		return qi.qhash
	}
	return c.QnameHash(qi.qname)
}

func (c *DnsController) QnameHash(qname string) HashKey {
	return HashKey(maphash.String(c.dnsCacheHashSeed, qname))
}

func QnameIpHash(qhash HashKey, ip netip.Addr) HashKey {
	h1 := uint64(qhash)
	addr := ip.As16()
	h1 ^= binary.LittleEndian.Uint64(addr[0:8])
	h1 ^= binary.LittleEndian.Uint64(addr[8:16])
	return HashKey(h1)
}

func (c *DnsController) hashKeyForDnsRequestWithQHash(qhash HashKey, qtype uint16, srcMac [6]byte, srcIp netip.Addr) HashKey {
	h1 := uint64(c.getHashKeyWithQHash(qhash, qtype, nil, nil))
	if !c.routing.HasClientRequestRules() {
		return HashKey(h1)
	}
	// Mix in MAC (6 bytes, zero-padded to 8).
	var mac8 [8]byte
	copy(mac8[:], srcMac[:])
	h1 ^= binary.LittleEndian.Uint64(mac8[:])
	if srcIp.IsValid() {
		// Mix in source IP (16 bytes as two uint64).
		addr := srcIp.As16()
		h1 ^= binary.LittleEndian.Uint64(addr[0:8])
		h1 ^= binary.LittleEndian.Uint64(addr[8:16])
	}
	return HashKey(h1)
}

func (c *DnsController) hashKeyForDnsRequest(qname string, qtype uint16, srcMac [6]byte, srcIp netip.Addr) HashKey {
	return c.hashKeyForDnsRequestWithQHash(c.QnameHash(qname), qtype, srcMac, srcIp)
}

func dnsQueryInfoInto(data []byte, buf *[256]byte) (queryInfo queryInfo) {
	qname, qtype, ok := dnsQuestionInto(data, buf)
	if !ok {
		return queryInfo
	}
	queryInfo.qname = qname
	queryInfo.qtype = qtype
	return queryInfo
}

func dnsQueryInfo(data []byte) (queryInfo queryInfo) {
	qname, qtype, ok := dnsQuestion(data)
	if !ok {
		return
	}
	queryInfo.qname = qname
	queryInfo.qtype = qtype
	return
}

// Pre-cached lazy metric slots for bounded high-QPS DNS counters. Each slot
// resolves its *common.Series via Gauge.With1 on first observation, preserving
// lazy registration while eliminating per-query maphash + sync.Map lookups.
var (
	dnsCacheLookupHitSeries   common.SeriesSlot
	dnsCacheLookupStaleSeries common.SeriesSlot
	dnsCacheLookupMissSeries  common.SeriesSlot

	dnsQuerySeriesA     common.SeriesSlot
	dnsQuerySeriesAAAA  common.SeriesSlot
	dnsQuerySeriesHTTPS common.SeriesSlot
	dnsQuerySeriesPTR   common.SeriesSlot
	dnsQuerySeriesTXT   common.SeriesSlot
	dnsQuerySeriesSRV   common.SeriesSlot
	dnsQuerySeriesCAA   common.SeriesSlot
	dnsQuerySeriesMX    common.SeriesSlot
	dnsQuerySeriesNS    common.SeriesSlot
	dnsQuerySeriesSOA   common.SeriesSlot
	dnsQuerySeriesOther common.SeriesSlot
)

// dnsQtypeLabel bounds the qtype series to the types a dashboard cares about:
// every distinct label is a column in the metrics history, and an unknown type
// from a spray of random qtypes must not add more.
func dnsQtypeLabel(qtype uint16) string {
	switch qtype {
	case dnswire.TypeA:
		return "A"
	case dnswire.TypeAAAA:
		return "AAAA"
	case dnswire.TypeHTTPS:
		return "HTTPS"
	case dnswire.TypePTR:
		return "PTR"
	case dnswire.TypeTXT:
		return "TXT"
	case dnswire.TypeSRV:
		return "SRV"
	case dnswire.TypeCAA:
		return "CAA"
	case dnswire.TypeMX:
		return "MX"
	case dnswire.TypeNS:
		return "NS"
	case dnswire.TypeSOA:
		return "SOA"
	default:
		return "OTHER"
	}
}

func incDnsQueryMetric(qtype uint16) {
	g := common.Metrics.DnsQueries
	switch qtype {
	case dnswire.TypeA:
		dnsQuerySeriesA.Inc(g, "A")
	case dnswire.TypeAAAA:
		dnsQuerySeriesAAAA.Inc(g, "AAAA")
	case dnswire.TypeHTTPS:
		dnsQuerySeriesHTTPS.Inc(g, "HTTPS")
	case dnswire.TypePTR:
		dnsQuerySeriesPTR.Inc(g, "PTR")
	case dnswire.TypeTXT:
		dnsQuerySeriesTXT.Inc(g, "TXT")
	case dnswire.TypeSRV:
		dnsQuerySeriesSRV.Inc(g, "SRV")
	case dnswire.TypeCAA:
		dnsQuerySeriesCAA.Inc(g, "CAA")
	case dnswire.TypeMX:
		dnsQuerySeriesMX.Inc(g, "MX")
	case dnswire.TypeNS:
		dnsQuerySeriesNS.Inc(g, "NS")
	case dnswire.TypeSOA:
		dnsQuerySeriesSOA.Inc(g, "SOA")
	default:
		dnsQuerySeriesOther.Inc(g, "OTHER")
	}
}

const (
	dnsAsIsMetricLabel    = "asis"
	dnsUnknownMetricLabel = "unknown"
)

// dnsUpstreamLabel returns the metric label for an upstream. It is precomputed
// on the Upstream (see its Label field) so a per-query gauge update allocates
// nothing.
func dnsUpstreamLabel(upstream *dns.Upstream) string {
	if upstream == nil || upstream.Label == "" {
		return dnsUnknownMetricLabel
	}
	return upstream.Label
}

// countCacheLookup records how a query was answered from the cache: "hit" for a
// fresh answer, "stale" for an expired entry that is still served while it is
// refreshed in the background. Misses are counted by countCacheMiss.
func countCacheLookup(expired bool) {
	if expired {
		dnsCacheLookupStaleSeries.Inc(common.Metrics.DnsCacheLookups, "stale")
		return
	}
	dnsCacheLookupHitSeries.Inc(common.Metrics.DnsCacheLookups, "hit")
}

func countCacheMiss() {
	dnsCacheLookupMissSeries.Inc(common.Metrics.DnsCacheLookups, "miss")
}

// allowOptimisticCache reports whether an expired answer for qname may be
// served stale. The domain matcher is consulted per query, so a config
// hot-swap applies to cache entries that survived the swap.
func (c *DnsController) allowOptimisticCache(qname string) bool {
	if !c.optimisticCache {
		return false
	}
	if c.routing == nil {
		return true
	}
	return c.routing.OptimisticCacheAllowed(qname)
}

// staleWindowFor is the retention added past an answer's TTL: the configured
// window for optimistic names, none otherwise.
func (c *DnsController) staleWindowFor(qname string) time.Duration {
	if !c.allowOptimisticCache(qname) {
		return 0
	}
	return c.cacheStaleWindow
}

func (c *DnsController) Handle(data []byte, req *dnsRequest) bool {
	if len(data) < 12 {
		return false
	}

	// A message with the QR bit set is a response, not a query. Feeding one
	// through request routing would misroute its question section (a Reject
	// verdict would even evict a live cache family). Decline it untouched
	// and let the caller fall through to regular UDP routing toward the
	// original destination; real resolvers drop unsolicited responses
	// anyway. Past this gate every message is a query with QR already 0.
	if dnsResponse(data) {
		return false
	}

	var qnameBuf [256]byte
	queryInfo := dnsQueryInfoInto(data, &qnameBuf)
	if log.IsLevelEnabled(log.TraceLevel) {
		log.Tracef("Received UDP(DNS) %v <-> %v: %v %v",
			RefineSourceToShow(req.Src, req.Dst.Addr()), req.Dst.String(), queryInfo.qname, queryInfo.qtype)
	}

	// qname is empty when dnsQuestion failed to parse the question section
	// (malformed packet, non-INET class, etc.). Return false so the data
	// falls through to regular UDP routing.
	if queryInfo.qname == "" {
		return false
	}
	queryInfo.qhash = c.QnameHash(queryInfo.qname)

	id := dnsId(data)

	// Get pooled dnsResponseData and pass it as output parameter.
	dnsResp := dnsResponseDataPool.Get().(*dnsResponseData)
	defer func() {
		if dnsResp.respData != nil && dnsResp.fromPool {
			putDnsRespBuf(dnsResp.respData)
		}
		*dnsResp = dnsResponseData{}
		dnsResponseDataPool.Put(dnsResp)
	}()

	err := c.resolveQuery(data, req, queryInfo, dnsResp)
	dataToWrite := dnsResp.respData
	fromResp := dataToWrite != nil && dnsResponse(dataToWrite)
	if err != nil || !fromResp {
		// The client-facing record of the failure, with the requester and the
		// DNS server it asked: the pooled forwarder can only log its own
		// timeout at debug level (DnsManager is shared across clients), so this
		// is the only place that can say WHO asked. A timeout net error is
		// counted upstream (forwardError) but not re-logged at error level.
		fields := log.Fields{
			"client": req.Src.String(),
			"dns":    req.Dst.String(),
			"qname":  queryInfo.qname,
			"qtype":  queryInfo.qtype,
		}
		if err != nil {
			fields["err"] = err.Error()
			if isNetError, _, _, isTemporary := GetNetErrorInfo(err); !isNetError || !isTemporary {
				log.WithFields(fields).Errorf("dns lookup failed; answered SERVFAIL")
			} else {
				log.WithFields(fields).Warnln("dns upstream timeout; answered SERVFAIL")
			}
		} else {
			log.WithFields(fields).Warnln("dns lookup produced no usable answer; answered SERVFAIL")
		}
		dataToWrite = data
		fromResp = false
		dnsRcodeSet(dataToWrite, dnswire.RcodeServerFailure)
	}
	// Keep the id the same with request.
	dnsIdSet(dataToWrite, id)

	// Truncate oversized UDP DNS responses with TC bit set (RFC 1035)
	// so the client retries over TCP. The function reads the client's
	// EDNS0 size from the request bytes and truncates only when needed.
	if !req.isTcp {
		dataToWrite = truncateDNSResponse(data, dataToWrite)
	}

	// Send back the dns response.
	// req.Dst is the client's destination IP:53 (arbitrary per client), not the
	// upstream server address, so always apply a finite TTL on the Anyfrom
	// socket to prevent scanning port 53 across IPs from permanently leaking FDs.
	ttl := AnyfromTimeoutDefault
	afPool := getDefaultAnyfromPool()
	var af *Anyfrom
	if afPool == nil {
		err = fmt.Errorf("anyfrom pool is not initialized")
	} else {
		af, err = afPool.Obtain(req.Dst, ttl)
	}
	if err == nil {
		if fromResp && dnsResp.fromPool {
			// Hand our answer buffer to the batch writer: it sends
			// asynchronously (immediately when idle) and recycles the buffer, so
			// the deferred cleanup must not touch it again.
			dnsResp.respData = nil
			dnsResp.fromPool = false
			_, err = af.WriteToAddrPortBatched(dataToWrite, req.Src)
		} else {
			// The SERVFAIL fallback writes the caller's request buffer, and a
			// non-pooled answer belongs to someone else: both must stay sync.
			_, err = af.WriteToUDPAddrPort(dataToWrite, req.Src)
		}
		afPool.Recycle(req.Dst, af)
	}
	if err != nil {
		log.Warningf("failed to send dns message back: %v", err)
	}
	return true
}

// resolveQuery runs the shared DNS resolution pipeline for both UDP and TCP
// queries: ipversion_prefer alternate-qtype check, response rejection, and
// dnstop accounting.
func (c *DnsController) resolveQuery(
	data []byte,
	req *dnsRequest,
	queryInfo queryInfo,
	dnsResp *dnsResponseData,
) (err error) {
	defer func() {
		// Top domains: one record per client query, once the outcome is known.
		// The A/AAAA preference alternate resolves into its own dnsResp2, so it
		// cannot double count here.
		if dnsResp.rejected {
			dnstop.ObserveReject(queryInfo.qname)
		} else {
			dnstop.ObserveDone(queryInfo.qname)
		}
	}()

	// Check ip version preference and qtype.
	// Skip the alternate lookup completely when the query is already for the
	// preferred qtype (the preferred type is never rejected).
	switch queryInfo.qtype {
	case dnswire.TypeA, dnswire.TypeAAAA:
		if c.qtypePrefer == 0 || c.qtypePrefer == queryInfo.qtype {
			err = c.handleDNSRequest(data, req, queryInfo, dnsResp)
		} else {
			// Non-preferred qtype: check whether the preferred qtype has an answer.
			altQtype := dnswire.TypeAAAA
			if queryInfo.qtype == dnswire.TypeAAAA {
				altQtype = dnswire.TypeA
			}
			if decided, hasAnswer := c.tryPreferFastPath(req, queryInfo, altQtype); decided {
				err = c.handleDNSRequest(data, req, queryInfo, dnsResp)
				if err == nil && hasAnswer && dnsResp.respData != nil {
					dnsResp.rejected = true
					dnsResp.respData = c.reject(dnsResp.respData)
				}
				break
			}
			// Copy data synchronously before spawning the goroutine so any concurrent
			// handling on the main goroutine never races with reading data.
			type alternateResult struct {
				err       error
				hasAnswer bool
			}
			data2 := getDnsRespBuf(len(data))
			copy(data2, data)
			resultCh := make(chan alternateResult, 1)
			go func() {
				var dnsResp2 dnsResponseData
				defer func() {
					putDnsRespBuf(data2)
					if dnsResp2.respData != nil && dnsResp2.fromPool {
						putDnsRespBuf(dnsResp2.respData)
					}
				}()
				if !dnsSwitchQtype(data2) {
					// Malformed after the switch; treat as no answer.
					resultCh <- alternateResult{err: common.Errf("alternate query malformed")}
					return
				}
				queryInfo2 := queryInfo
				queryInfo2.qname = strings.Clone(queryInfo.qname)
				queryInfo2.qtype = altQtype
				err := c.handleDNSRequest(data2, req, queryInfo2, &dnsResp2)
				if err != nil {
					resultCh <- alternateResult{err: err}
					return
				}
				var altIPs [8]netip.Addr
				ips, _ := dnsAnswersInto(dnsResp2.respData, altIPs[:0])
				resultCh <- alternateResult{hasAnswer: len(ips) > 0}
			}()
			err = c.handleDNSRequest(data, req, queryInfo, dnsResp)
			result := <-resultCh
			if result.err != nil && log.IsLevelEnabled(log.DebugLevel) {
				log.WithError(result.err).Debugf("alternate ipversion_prefer lookup failed for %s", queryInfo.qname)
			}
			if err != nil {
				break
			}
			if result.hasAnswer && dnsResp.respData != nil {
				dnsResp.rejected = true
				dnsResp.respData = c.reject(dnsResp.respData)
			}
		}
	default:
		err = c.handleDNSRequest(data, req, queryInfo, dnsResp)
	}
	return err
}

// tryPreferFastPath synchronously decides whether the preferred qtype has an
// answer using only cached routing/response entries, avoiding spawning a
// goroutine, channel, and query buffer copy on hot cache hits.
func (c *DnsController) tryPreferFastPath(req *dnsRequest, queryInfo queryInfo, altQtype uint16) (decided, hasAnswer bool) {
	qhash := c.qhashForQuery(queryInfo)
	hashKey := c.hashKeyForDnsRequestWithQHash(qhash, altQtype, req.routingResult.Mac, req.Src.Addr())
	reqIdx, ok := c.requestSelectCache.Get(hashKey)
	if !ok {
		return false, false
	}
	if reqIdx == consts.DnsRequestOutboundIndex_Reject {
		incDnsQueryMetric(altQtype)
		common.Metrics.DnsRejects.With1("routing").Inc()
		return true, false
	}
	if !c.enableCache || reqIdx == consts.DnsRequestOutboundIndex_AsIs {
		return false, false
	}
	altUpstream, err := c.routing.GetUpstream(reqIdx)
	if err != nil || altUpstream == nil || altUpstream.IsAsIs || altUpstream.IsRaceGroup() || altUpstream.Scheme == dns.UpstreamScheme_Static {
		return false, false
	}
	var altDialArg dialArgument
	if err := c.bestDialerChooser(req, altUpstream, &altDialArg); err != nil {
		return false, false
	}
	if rejectAAAAQuery(altUpstream, altDialArg.Dialer, altQtype) {
		incDnsQueryMetric(altQtype)
		common.Metrics.DnsRejects.With1("aaaa").Inc()
		return true, false
	}
	now := time.Now()
	key := c.getHashKeyWithQHash(qhash, altQtype, altDialArg.Outbound, altDialArg.Dialer)
	entry, expired, ok := c.dnsCache.PeekEntry(key, now)
	if !ok || expired || atomic.LoadInt32(&entry.IsNew) != 0 {
		return false, false
	}
	if c.routing.HasResponseRules() {
		var v *cachedRespVerdict
		if c.routing.HasClientResponseRules() {
			v = entry.loadClientVerdict(respVerdictClientKey{
				mac:          req.routingResult.Mac,
				srcIP:        req.Src.Addr(),
				fromUpstream: altUpstream,
			})
		} else {
			v = entry.respVerdict.Load()
		}
		if v == nil || v.routing != c.routing || v.fromUpstream != altUpstream || v.index != consts.DnsResponseOutboundIndex_Accept {
			return false, false
		}
	}
	incDnsQueryMetric(altQtype)
	countCacheLookup(false)
	var altIPs [8]netip.Addr
	ips, _ := dnsAnswersInto(entry.Data, altIPs[:0])
	return true, len(ips) > 0
}

func (c *DnsController) handleDNSRequest(
	data []byte,
	req *dnsRequest,
	queryInfo queryInfo,
	dnsResp *dnsResponseData,
) error {
	// Counted here rather than in Handle so the A/AAAA preference alternate lookup
	// is counted with its own qtype.
	incDnsQueryMetric(queryInfo.qtype)

	// Route Request.
	hashKey := c.hashKeyForDnsRequestWithQHash(c.qhashForQuery(queryInfo), queryInfo.qtype, req.routingResult.Mac, req.Src.Addr())
	RequestIndex, ok := c.requestSelectCache.Get(hashKey)
	if !ok {
		var err error
		RequestIndex, err = c.routing.RequestSelect(queryInfo.qname, queryInfo.qtype, req.routingResult.Mac, req.Src.Addr())
		if err != nil {
			return err
		}
		if shouldCacheDomainName(queryInfo.qname) {
			c.requestSelectCache.Save(hashKey, RequestIndex)
		}
	}

	if RequestIndex == consts.DnsRequestOutboundIndex_Reject {
		common.Metrics.DnsRejects.With1("routing").Inc()
		dnsResp.rejected = true
		respData := getDnsRespBuf(len(data))
		copy(respData, data)
		dnsResp.respData = c.reject(respData)
		dnsResp.fromPool = true
		dnsResp.isNew = false
		return nil
	}

	// Resolve the upstream and dial. A race group resolves to its synthetic
	// group upstream (members attached); handleDNSRequestByUpstream expands it.
	var upstream *dns.Upstream
	if RequestIndex == consts.DnsRequestOutboundIndex_AsIs {
		upstream = c.getAsIsUpstream(req.Dst)
	} else {
		var err error
		upstream, err = c.routing.GetUpstream(RequestIndex)
		if err != nil {
			return err
		}
	}

	return c.handleDNSRequestByUpstream(data, req, queryInfo, upstream, dnsResp)
}

// rejectAAAAQuery reports whether an AAAA query should be answered with a
// zero-answer response because the dialer that would forward it cannot proxy
// IPv6. Static upstreams are exempt: their answers are generated in-process
// and never traverse a dialer, so the dummy dial argument they carry (direct,
// picked only to keep the plumbing typed) must not gate them. Without the
// exemption, a direct dialer whose discovery ran before the network's IPv6 came
// up — and whose tcp4 primary never triggers a re-discovery — froze noIpv6 at
// true and silently refused every static AAAA answer while all upstream names
// kept resolving.
func rejectAAAAQuery(upstream *dns.Upstream, dialer *dialer.Dialer, qtype uint16) bool {
	if qtype != dnswire.TypeAAAA || dialer == nil {
		return false
	}
	if upstream.Scheme == dns.UpstreamScheme_Static {
		return false
	}
	return dialer.NoIpv6()
}

// handleDNSRequestByUpstream resolves one client query. It loops over lookup
// rounds; each round runs a request phase (expand the upstream - a race group
// fans out to its members - pick a dialer per member, probe the cache, forward)
// and a response phase (response rules may accept, reject, or name the upstream
// of the next round). The loop counter IS the lookup depth, so there is no
// recursion and the bound also covers race-group expansion.
func (c *DnsController) handleDNSRequestByUpstream(
	data []byte,
	req *dnsRequest,
	queryInfo queryInfo,
	upstream *dns.Upstream,
	dnsResp *dnsResponseData,
) error {
	// Mirrors the candidate that answered the current round, so logging and
	// metrics keep their routing labels after the candidate's own dial argument
	// has gone back to the pool.
	dialArg := dialArgumentPool.Get().(*dialArgument)
	defer func() {
		*dialArg = dialArgument{}
		dialArgumentPool.Put(dialArg)
	}()

	var err error
	// The answer parsed for the current round, reused by the upgrade log and
	// — when the loop exits through the accept path, where the final answer
	// is exactly the parsed one — by the lookup-cache update after the loop.
	// nil means "no reusable parse": the loop never parsed (no response
	// rules), or the reject path emptied the answer (c.reject() zeroes
	// ANCOUNT, and the cache update is supposed to see the emptied answer).
	// An accepted-but-empty answer also parses to nil, and re-parsing it is
	// harmlessly cheap, so nil doubles as the empty-answer sentinel.
	var finalIps []netip.Addr
	var finalTtl uint32
	// Stack buffer for answer IPs; avoids a heap slice allocation per query
	// whenever answers are parsed (up to 8 IPs, covering virtually all replies).
	var ipBuf [8]netip.Addr
	// learnedIdx is the response phase's re-resolution target for the current
	// chain, remembered so the next query for this client+name can dial it
	// straight away instead of probing the discarded intermediate answer.
	var learnedIdx consts.DnsRequestOutboundIndex
Dial:
	for invokingDepth := 1; invokingDepth <= MaxDnsLookupDepth; invokingDepth++ {
		// ---- request phase ----
		winner, err := c.forwardDNSRequest(data, req, queryInfo, upstream, dnsResp, dialArg)
		if err != nil {
			return err
		}
		if winner == nil {
			// Answered without forwarding (an AAAA reject). As before, that
			// bypasses response routing and the lookup-cache update.
			return nil
		}
		// Learn the ECH public names this answer advertises before the client
		// can use them: the sniffer needs them to tell a real ECH ClientHello
		// (outer SNI = public name) from GREASE ECH (outer SNI = real name).
		// On fresh answers register immediately; on cached hits (> 30m since
		// last registration) refresh via a single atomic load/CAS so ECH names
		// never expire while an HTTPS/SVCB entry remains cached past 1h.
		if qtype := queryInfo.qtype; qtype == dnswire.TypeSVCB || qtype == dnswire.TypeHTTPS || qtype == dnswire.TypeANY {
			needRegister := dnsResp.isNew
			if !needRegister && dnsResp.cacheEntry != nil {
				nowUnix := time.Now().Unix()
				last := dnsResp.cacheEntry.echRegisteredAt.Load()
				if last == 0 || nowUnix-last >= 1800 {
					if dnsResp.cacheEntry.echRegisteredAt.CompareAndSwap(last, nowUnix) {
						needRegister = true
					}
				}
			}
			if needRegister {
				if dnsResp.isNew && dnsResp.cacheEntry != nil {
					dnsResp.cacheEntry.echRegisteredAt.Store(time.Now().Unix())
				}
				forEachDnsECHConfigList(dnsResp.respData, sniffing.RegisterECHConfigList)
			}
		}
		upstream = winner
		// ---- response phase ----
		if !c.routing.HasResponseRules() {
			if dnsResp.isNew {
				c.logDnsResponse(req, dialArg, queryInfo, true)
				// Parse here under the same guard the lookup-cache update
				// applies after the loop, so the post-loop code never has to
				// re-parse.
				if dnsResp.staticEntry != nil {
					finalIps, finalTtl = dnsResp.staticEntry.IPsForQtype(queryInfo.qtype), dnsResp.staticEntry.EffectiveTTL
				} else if isDnsResponseValid(dnsResp.respData) {
					finalIps, finalTtl = dnsAnswersInto(dnsResp.respData, ipBuf[:0])
				}
			}
			break Dial
		}
		var (
			ResponseIndex consts.DnsResponseOutboundIndex
			nextUpstream  *dns.Upstream
			ips           []netip.Addr
			answerTtl     uint32
			parsedAnswers bool
		)
		useClientVerdict := c.routing.HasClientResponseRules()
		canCacheVerdict := dnsResp.cacheEntry != nil && !upstream.IsAsIs
		var clientVerdictKey respVerdictClientKey
		if useClientVerdict {
			clientVerdictKey = respVerdictClientKey{
				mac:          req.routingResult.Mac,
				srcIP:        req.Src.Addr(),
				fromUpstream: upstream,
			}
		}
		verdictHit := false
		if !dnsResp.isNew && canCacheVerdict {
			var v *cachedRespVerdict
			if useClientVerdict {
				v = dnsResp.cacheEntry.loadClientVerdict(clientVerdictKey)
			} else {
				v = dnsResp.cacheEntry.respVerdict.Load()
			}
			if v != nil && v.routing == c.routing && v.fromUpstream == upstream {
				ResponseIndex, nextUpstream = v.index, v.nextUpstream
				verdictHit = true
			}
		}
		if !verdictHit {
			// Parse the answer once per round: ResponseSelect, the upgrade log
			// and the post-loop cache update all work on this same respData.
			if dnsResp.staticEntry != nil {
				ips, answerTtl = dnsResp.staticEntry.IPsForQtype(queryInfo.qtype), dnsResp.staticEntry.EffectiveTTL
			} else {
				ips, answerTtl = dnsAnswersInto(dnsResp.respData, ipBuf[:0])
			}
			parsedAnswers = true
			// Route response.
			ResponseIndex, nextUpstream, err = c.routing.ResponseSelect(queryInfo.qname, queryInfo.qtype, ips, uint16(dnsRcode(dnsResp.respData)), upstream, req.routingResult.Mac, req.Src.Addr())
			if err != nil {
				return err
			}
			if canCacheVerdict {
				verdict := &cachedRespVerdict{
					routing:      c.routing,
					fromUpstream: upstream,
					index:        ResponseIndex,
					nextUpstream: nextUpstream,
				}
				c.verdictMu.RLock()
				if !c.dnsCacheShared.Load() {
					if useClientVerdict {
						dnsResp.cacheEntry.storeClientVerdict(clientVerdictKey, verdict)
					} else {
						dnsResp.cacheEntry.respVerdict.Store(verdict)
					}
				}
				c.verdictMu.RUnlock()
			}
		}
		if ResponseIndex.IsReserved() {
			if dnsResp.isNew {
				c.logDnsResponse(req, dialArg, queryInfo, ResponseIndex == consts.DnsResponseOutboundIndex_Accept)
			}
			switch ResponseIndex {
			case consts.DnsResponseOutboundIndex_Reject:
				// c.reject() zeroes ANCOUNT, so finalIps stays nil and the
				// post-loop update acts on the emptied answer.
				common.Metrics.DnsRejects.With1("response").Inc()
				dnsResp.rejected = true
				dnsResp.respData = c.reject(dnsResp.respData)
				break Dial
			case consts.DnsResponseOutboundIndex_Accept:
				if invokingDepth > 1 && !parsedAnswers {
					if dnsResp.staticEntry != nil {
						ips, answerTtl = dnsResp.staticEntry.IPsForQtype(queryInfo.qtype), dnsResp.staticEntry.EffectiveTTL
					} else {
						ips, answerTtl = dnsAnswersInto(dnsResp.respData, ipBuf[:0])
					}
				}
				finalIps, finalTtl = ips, answerTtl
				// The answer was reached through at least one upgrade: the
				// intermediate entry is never served as-is, so teach the request
				// phase the upstream that actually answered. The next query then
				// probes the cache once instead of twice. The learned entry
				// expires with the answer (clamped), so a changed answer
				// re-validates the route instead of pinning it for an hour.
				if invokingDepth > 1 && !c.routing.HasClientResponseRules() && shouldCacheDomainName(queryInfo.qname) {
					ttl := min(max(time.Duration(finalTtl)*time.Second, minLearnedRouteTTL), maxLearnedRouteTTL)
					hashKey := c.hashKeyForDnsRequestWithQHash(c.qhashForQuery(queryInfo), queryInfo.qtype, req.routingResult.Mac, req.Src.Addr())
					c.requestSelectCache.SaveWithTTL(hashKey, learnedIdx, ttl)
				}
				break Dial
			default:
				return common.Errf("unknown upstream: %v", ResponseIndex.String())
			}
		}
		if invokingDepth == MaxDnsLookupDepth {
			return common.Errf("too deep DNS lookup invoking (depth: %v); there may be infinite loop in your DNS response routing", MaxDnsLookupDepth)
		}
		// Info-level record of the response-phase upgrade: WHICH answer was
		// discarded and WHERE the query is being re-sent. The [DNS] fastlog of
		// the next round only shows the new upstream, so this is the only
		// place that connects the discarded answer to the re-resolution —
		// e.g. cn_dns answering a geosite:cn domain with a foreign IP and the
		// response rule sending it to race_dns.
		if fastlog.Enabled() {
			if !parsedAnswers {
				if dnsResp.staticEntry != nil {
					ips, answerTtl = dnsResp.staticEntry.IPsForQtype(queryInfo.qtype), dnsResp.staticEntry.EffectiveTTL
				} else {
					ips, answerTtl = dnsAnswersInto(dnsResp.respData, ipBuf[:0])
				}
			}
			fastlog.LogDnsUpgrade(req.Src, queryInfo.qname, queryInfo.qtype,
				uint32(invokingDepth), dnsRcode(dnsResp.respData),
				ips, answerTtl,
				upstream.String(), nextUpstream.String())
		}
		learnedIdx = consts.DnsRequestOutboundIndex(ResponseIndex)
		upstream = nextUpstream
		dnsResp.cacheEntry = nil
		if dnsResp.respData != nil && dnsResp.fromPool {
			putDnsRespBuf(dnsResp.respData)
		}
		// Always clear both: non-pooled responses from an earlier round must
		// also be dropped so a failed next round never observes stale bytes.
		dnsResp.respData = nil
		dnsResp.fromPool = false
		dnsResp.staticEntry = nil
	}

	if dnsResp.isNew && isDnsResponseValid(dnsResp.respData) {
		// finalIps is nil exactly when there are no answer records to act
		// on: the reject path emptied the answer, or the accepted answer was
		// empty. Both proceed with the zero values — the same results the
		// eager parse of the no-response-rules path would have produced.
		ips, ttl := finalIps, finalTtl
		qhash := c.qhashForQuery(queryInfo)
		c.saveSniffDomainCacheWithQHash(qhash, ips, ttl)
		// Update eBPF lookup cache. Always register the domain — even when its
		// bitmap is all zero — so domainStates[ip].total counts every cached
		// domain and the domain_routing_map invariant (matched[i] == total)
		// stays correct (see computeDomainBitmaps).
		domainBitmap := common.ObtainDomainBitmap()
		defer common.RecycleDomainBitmap(domainBitmap)
		c.matchBitmap(queryInfo.qname, domainBitmap)
		err = c.updateLookupCacheWithQHash(qhash, domainBitmap, ips, time.Duration(ttl)*time.Second)
	}
	return err
}

// rejectAAAA answers an AAAA query with an empty response when the dialer that
// would carry it cannot proxy IPv6. It uses a fresh buffer because the query
// bytes may be shared across racing dialers.
func (c *DnsController) rejectAAAA(queryInfo queryInfo, data []byte, dnsResp *dnsResponseData) {
	common.Metrics.DnsRejects.With1("aaaa").Inc()
	dnsResp.rejected = true
	if log.IsLevelEnabled(log.DebugLevel) {
		log.WithFields(log.Fields{
			"qname": queryInfo.qname,
		}).Debugln("Reject AAAA query: no dialer can proxy IPv6")
	}
	respData := getDnsRespBuf(len(data))
	copy(respData, data)
	dnsResp.respData = c.reject(respData)
	dnsResp.fromPool = true
	dnsResp.isNew = false
	dnsResp.cacheEntry = nil
}

// forwardDNSRequest is the request phase of one lookup round: it resolves
// upstream (a race group fans out to its members, anything else is sent
// directly), probes the cache in config order and, on a miss, forwards - racing
// the members when there is more than one. It reuses out for the answering
// candidate's dial argument and returns the upstream that answered, or nil when
// the round was answered without forwarding.
func (c *DnsController) forwardDNSRequest(
	data []byte,
	req *dnsRequest,
	queryInfo queryInfo,
	upstream *dns.Upstream,
	dnsResp *dnsResponseData,
	out *dialArgument,
) (*dns.Upstream, error) {
	if !upstream.IsRaceGroup() {
		return c.forwardDNSSingle(data, req, queryInfo, upstream, dnsResp, out)
	}
	if upstream.RaceGroup == nil || len(upstream.RaceGroup.Members) == 0 {
		return nil, common.Errf("race group %s has no usable member", upstream.String())
	}
	return c.forwardDNSRaceGroup(data, req, queryInfo, upstream.RaceGroup.Members, dnsResp, out)
}

// forwardDNSSingle is the request phase for the common case: exactly one
// upstream and no group. It works straight on the round's pooled dial argument,
// so a cache hit allocates nothing here at all.
func (c *DnsController) forwardDNSSingle(
	data []byte,
	req *dnsRequest,
	queryInfo queryInfo,
	upstream *dns.Upstream,
	dnsResp *dnsResponseData,
	dialArg *dialArgument,
) (*dns.Upstream, error) {
	if err := c.bestDialerChooser(req, upstream, dialArg); err != nil {
		return nil, err
	}
	if upstream != nil && upstream.Scheme == dns.UpstreamScheme_Static {
		if err := c.dialSendStatic(data, upstream, queryInfo, dnsResp); err != nil {
			return nil, err
		}
		return upstream, nil
	}
	if rejectAAAAQuery(upstream, dialArg.Dialer, queryInfo.qtype) {
		c.rejectAAAA(queryInfo, data, dnsResp)
		return nil, nil
	}
	if c.enableCache {
		now := time.Now()
		key := c.getHashKeyWithQHash(c.qhashForQuery(queryInfo), queryInfo.qtype, dialArg.Outbound, dialArg.Dialer)
		if entry, expired, ok := c.dnsCache.PeekEntry(key, now); ok && (!expired || c.allowOptimisticCache(queryInfo.qname)) {
			countCacheLookup(expired)
			if expired {
				if token, ok := entry.tryStartRefresh(upstream, now); ok {
					// Refresh asynchronously. A failed refresh backs the next one
					// off exponentially: while an upstream is down, every query on
					// the expired entry would otherwise spawn one doomed dial.
					c.refreshDNSInBackground(data, queryInfo, upstream, dialArg, entry, token)
				}
			}
			respData, _ := copyResponseFromCacheAt(entry, now)
			c.useCachedResponse(queryInfo, data, dnsResp, upstream, entry, respData, entry.takeIsNew())
			return upstream, nil
		}
	}
	countCacheMiss()
	primary := [1]dnsForwardCandidate{{upstream: upstream, dialArg: *dialArg}}
	cands := expandRaceTagCandidates(primary[:], queryInfo.qtype)
	if len(cands) == 1 {
		if err := c.forwardOne(data, upstream, dialArg, queryInfo, dnsResp); err != nil {
			return nil, err
		}
		return upstream, nil
	}
	return c.forwardCandidatesRace(data, queryInfo, cands, 1, dnsResp, dialArg)
}

// forwardOne sends the query to one already-chosen upstream and files the
// answer, applying the forwarding-failure policy.
func (c *DnsController) forwardOne(
	data []byte,
	upstream *dns.Upstream,
	dialArg *dialArgument,
	queryInfo queryInfo,
	dnsResp *dnsResponseData,
) error {
	if err := c.dialSend(data, upstream, dialArg, queryInfo, dnsResp); err != nil {
		err, demote := c.forwardError(err, dialArg, queryInfo)
		// Nothing can absorb this failure: both callers treat it as fatal.
		if demote {
			dialArg.Dialer.ReportUnavailable()
		}
		common.Metrics.ErrorCount.With5(dnsDialErrorLabels(dialArg)).Inc()
		return err
	}
	if dnsResp.isNew && dnsResp.cacheEntry != nil {
		// Consume IsNew exactly once; if a concurrent cache reader already
		// observed and consumed this entry right after SaveWithTTL, skip
		// repeating first-seen work here.
		dnsResp.isNew = dnsResp.cacheEntry.takeIsNew()
	}
	return nil
}

// dnsForwardCandidate is one member of a concurrent race round (either a
// primary race() upstream group member or a race_tag backup dialer expanded
// from a primary candidate).
type dnsForwardCandidate struct {
	upstream *dns.Upstream
	// dialArg is a value, not a pooled pointer: the candidate already lives on
	// the heap, and owning the argument outright removes every get/put pairing
	// question (and the chance of copying it after it went back to the pool).
	dialArg dialArgument
	// launchDelay is this backup's launch delay relative to t=0 (always 0 for
	// primary candidates at indices 0..primaryCount-1).
	launchDelay time.Duration
	// parentIdx is the owning primary index (0..primaryCount-1) for backup
	// candidates; ignored for primaries.
	parentIdx int
}

// expandRaceTagCandidates keeps all primaries at indices 0..len(primaries)-1
// (launched immediately at t=0) and appends up to maxRaceCandidates-1 alive,
// compatible race_tag backups for each primary. Each backup retains its own
// EffectiveRaceDelay relative to t=0 (primaries' own race_delay values are
// ignored) and records parentIdx so an early primary failure triggers only its
// own backups immediately at 0ms. When no primary has any backup it returns
// primaries unchanged with zero allocations.
func expandRaceTagCandidates(primaries []dnsForwardCandidate, qtype uint16) []dnsForwardCandidate {
	var out []dnsForwardCandidate
	var rawBuf [8]outbound.RaceCandidate
	maxFetch := maxRaceCandidates
	if qtype == dnswire.TypeAAAA {
		// Fetch all ranked alive backups before filtering out NoIpv6() dialers
		// so IPv4-only dialers cannot occupy the maxRaceCandidates slots and
		// hide a viable IPv6 backup behind them.
		maxFetch = 0
	}
	for i := range primaries {
		p := &primaries[i]
		if p.dialArg.Outbound == nil || p.dialArg.Dialer == nil || p.dialArg.networkType == nil {
			continue
		}
		raw := p.dialArg.Outbound.AppendRaceCandidates(rawBuf[:0], p.dialArg.Dialer, p.dialArg.networkType, maxFetch)
		if len(raw) <= 1 {
			continue
		}
		added := 0
		for _, rc := range raw[1:] {
			if rejectAAAAQuery(p.upstream, rc.Dialer, qtype) {
				continue
			}
			if out == nil {
				out = make([]dnsForwardCandidate, len(primaries), len(primaries)*maxRaceCandidates)
				copy(out, primaries)
			}
			arg := p.dialArg
			arg.Dialer = rc.Dialer
			out = append(out, dnsForwardCandidate{
				upstream:    p.upstream,
				dialArg:     arg,
				launchDelay: rc.Delay,
				parentIdx:   i,
			})
			added++
			if added == maxRaceCandidates-1 {
				break
			}
		}
	}
	if out == nil {
		return primaries
	}
	return out
}

// dnsForwardResult is what a member of a concurrent round reports back.
type dnsForwardResult struct {
	idx       int
	candidate dnsForwardCandidate
	resp      dnsResponseData
	win       bool
	err       error
	// demote is the forwarding-failure policy's verdict on marking this
	// member's dialer unavailable.
	demote bool
}

// forwardCandidatesRace forwards queryInfo concurrently across candidates.
// The first primaryCount candidates launch immediately at t=0; each backup
// (indices primaryCount..) launches independently at its own launchDelay
// relative to t=0 (launchDelay <= 0 launches immediately at t=0). An early
// primary failure launches all unlaunched backups owned by that primary
// immediately at 0ms; backup failures do not trigger sibling backups.
func (c *DnsController) forwardCandidatesRace(
	data []byte,
	queryInfo queryInfo,
	candidates []dnsForwardCandidate,
	primaryCount int,
	dnsResp *dnsResponseData,
	out *dialArgument,
) (*dns.Upstream, error) {
	// Losing candidate goroutines may outlive the caller's stack-backed qname buffer.
	queryInfo.qname = strings.Clone(queryInfo.qname)
	var winnerFlag atomic.Bool
	results := make(chan dnsForwardResult, len(candidates))
	var (
		dueBuf [8]time.Time
		dueAt  []time.Time
	)
	if len(candidates) <= len(dueBuf) {
		dueAt = dueBuf[:len(candidates)]
	} else {
		dueAt = make([]time.Time, len(candidates))
	}

	launch := func(idx int) {
		dueAt[idx] = time.Time{}
		cand := candidates[idx]
		// Snapshot the query synchronously BEFORE spawning: this function returns
		// as soon as a winner is known, but losing goroutines keep running, and
		// the caller recycles the request buffer the moment it returns.
		dataCopy := pool.GetBuffer(len(data))
		copy(dataCopy, data)
		go func(idx int, cand dnsForwardCandidate, dataCopy []byte) {
			defer pool.PutBuffer(dataCopy)
			localResp := dnsResponseDataPool.Get().(*dnsResponseData)
			err := c.dialSend(dataCopy, cand.upstream, &cand.dialArg, queryInfo, localResp)
			var demote bool
			if err != nil {
				err, demote = c.forwardError(err, &cand.dialArg, queryInfo)
			}
			win := err == nil && winnerFlag.CompareAndSwap(false, true)
			var winResp dnsResponseData
			if win {
				if localResp.isNew && localResp.cacheEntry != nil {
					localResp.isNew = localResp.cacheEntry.takeIsNew()
				}
				winResp = *localResp
			} else if localResp.respData != nil && localResp.fromPool {
				putDnsRespBuf(localResp.respData)
			}
			*localResp = dnsResponseData{}
			dnsResponseDataPool.Put(localResp)
			results <- dnsForwardResult{idx: idx, candidate: cand, resp: winResp, win: win, err: err, demote: demote}
		}(idx, cand, dataCopy)
	}

	var delayTimer raceDelayTimer
	defer delayTimer.stop()

	for i := range primaryCount {
		launch(i)
	}
	var initNow time.Time
	for i := primaryCount; i < len(candidates); i++ {
		d := candidates[i].launchDelay
		if d <= 0 {
			launch(i)
			continue
		}
		if initNow.IsZero() {
			initNow = time.Now()
		}
		dueAt[i] = initNow.Add(d)
	}
	if !initNow.IsZero() {
		delayTimer.arm(initNow, dueAt, primaryCount)
	}

	var (
		failed          int
		primaryErr      error
		primaryArg      dialArgument
		hasPrimaryErr   bool
		demotePrimaries [8]*dialer.Dialer
		demoteCount     int
		demoteOverflow  []*dialer.Dialer
		firstErr        error
		firstFailedArg  dialArgument
		hasFirstFailed  bool
	)
	recordPrimaryDemote := func(d *dialer.Dialer) {
		if d == nil {
			return
		}
		for i := range demoteCount {
			if demotePrimaries[i] == d {
				return
			}
		}
		for _, prev := range demoteOverflow {
			if prev == d {
				return
			}
		}
		if demoteCount < len(demotePrimaries) {
			demotePrimaries[demoteCount] = d
			demoteCount++
			return
		}
		demoteOverflow = append(demoteOverflow, d)
	}
	for {
		select {
		case res := <-results:
			if res.win {
				*out = res.candidate.dialArg
				*dnsResp = res.resp
				return res.candidate.upstream, nil
			}
			failed++
			if res.err != nil {
				if log.IsLevelEnabled(log.DebugLevel) {
					log.WithFields(log.Fields{
						"upstream": res.candidate.upstream.String(),
						"dialer":   res.candidate.dialArg.Dialer.Name,
						"qname":    queryInfo.qname,
						"qtype":    queryInfo.qtype,
					}).WithError(res.err).Debugln("DNS race candidate failed")
				}
				if res.idx == 0 {
					primaryErr = res.err
					primaryArg = res.candidate.dialArg
					hasPrimaryErr = true
				}
				if res.idx < primaryCount && res.demote {
					recordPrimaryDemote(res.candidate.dialArg.Dialer)
				}
				if firstErr == nil {
					firstErr = res.err
					firstFailedArg = res.candidate.dialArg
					hasFirstFailed = true
				}
				if !winnerFlag.Load() && res.idx < primaryCount {
					launchedAny := false
					for i := primaryCount; i < len(candidates); i++ {
						if !dueAt[i].IsZero() && candidates[i].parentIdx == res.idx {
							launch(i)
							launchedAny = true
						}
					}
					if launchedAny {
						delayTimer.arm(time.Now(), dueAt, primaryCount)
					}
				}
			}
			if failed == len(candidates) {
				if hasPrimaryErr {
					common.Metrics.ErrorCount.With5(dnsDialErrorLabels(&primaryArg)).Inc()
					firstErr = primaryErr
				} else if hasFirstFailed {
					common.Metrics.ErrorCount.With5(dnsDialErrorLabels(&firstFailedArg)).Inc()
				}
				for i := range demoteCount {
					demotePrimaries[i].ReportUnavailable()
				}
				for _, d := range demoteOverflow {
					d.ReportUnavailable()
				}
				return nil, fmt.Errorf("all %d race candidates failed: %w", len(candidates), firstErr)
			}
		case <-delayTimer.ch:
			if winnerFlag.Load() {
				delayTimer.stop()
				continue
			}
			delayTimer.fire(dueAt, primaryCount, launch)
		}
	}
}

// forwardDNSRaceGroup is the request phase for a race group: every member is a
// candidate, the cache is probed in config order, and a miss forwards on all
// of them concurrently.
func (c *DnsController) forwardDNSRaceGroup(
	data []byte,
	req *dnsRequest,
	queryInfo queryInfo,
	members []*dns.Upstream,
	dnsResp *dnsResponseData,
	out *dialArgument,
) (*dns.Upstream, error) {
	// Choose a dialer per member up front using the caller's pooled out struct
	// as scratch space so usableBuf stays on the stack (zero heap allocations on
	// cache hit for groups of up to 4 members).
	var usableBuf [4]dnsForwardCandidate
	var usable []dnsForwardCandidate
	if len(members) <= len(usableBuf) {
		usable = usableBuf[:len(members)]
	} else {
		usable = make([]dnsForwardCandidate, len(members))
	}
	n := 0
	chosen := 0
	canProxyIpv6 := false
	var chooserErr error
	for _, member := range members {
		*out = dialArgument{}
		if err := c.bestDialerChooser(req, member, out); err != nil {
			chooserErr = err
			continue
		}
		chosen++
		// AAAA queries are rejected only when NO member can proxy IPv6: a group
		// may well contain one that can (race(cf4_dns, cf6_dns)), and rejecting
		// on the first member that cannot would answer an empty AAAA even
		// though another member could have resolved it.
		if rejectAAAAQuery(member, out.Dialer, queryInfo.qtype) {
			continue
		}
		canProxyIpv6 = true
		usable[n] = dnsForwardCandidate{
			upstream: member,
			dialArg:  *out,
		}
		n++
	}
	usable = usable[:n]
	switch {
	case chosen == 0:
		// Every member failed to choose a dialer; reporting the AAAA reject
		// here would hide that.
		if chooserErr != nil {
			return nil, chooserErr
		}
		return nil, common.Errf("no usable upstream for %q", queryInfo.qname)
	case !canProxyIpv6:
		c.rejectAAAA(queryInfo, data, dnsResp)
		return nil, nil
	}

	// Probe every member in config order without copying payloads. The first
	// fresh entry answers; failing that, the first expired entry is served
	// stale. Only the winning entry is copied out of the cache, eliminating
	// wasted buffer copies and TTL rewrites for non-winning members. Expired
	// entries are still refreshed in the background so sibling caches stay warm.
	chosenIdx := -1
	var chosenEntry *dnsCache
	var chosenKey HashKey
	chosenFresh := false
	var chosenNow time.Time
	if c.enableCache {
		chosenNow = time.Now()
		now := chosenNow
		qhash := c.qhashForQuery(queryInfo)
		for i := range usable {
			cand := &usable[i]
			key := c.getHashKeyWithQHash(qhash, queryInfo.qtype, cand.dialArg.Outbound, cand.dialArg.Dialer)
			if chosenFresh && key == chosenKey {
				continue
			}
			entry, expired, ok := c.dnsCache.PeekEntry(key, now)
			if !ok {
				continue
			}
			if expired && !c.allowOptimisticCache(queryInfo.qname) {
				// Strict: never serve stale for this name and do not refresh in
				// the background; the member is only useful for the forward phase.
				continue
			}
			if expired {
				if token, ok := entry.tryStartRefresh(cand.upstream, now); ok {
					// A failed refresh backs the next one off exponentially; without
					// this gate a downed member is redialed once per query.
					// Pass the pooled out pointer so usableBuf never escapes.
					*out = cand.dialArg
					c.refreshDNSInBackground(data, queryInfo, cand.upstream, out, entry, token)
				}
			}
			if chosenFresh {
				continue
			}
			if expired && chosenEntry != nil {
				// Keep the first stale entry in config order.
				continue
			}
			chosenIdx = i
			chosenEntry = entry
			chosenKey = key
			chosenFresh = !expired
		}
	}
	if chosenEntry != nil {
		cand := &usable[chosenIdx]
		respData, _ := copyResponseFromCacheAt(chosenEntry, chosenNow)
		*out = cand.dialArg
		c.useCachedResponse(queryInfo, data, dnsResp, cand.upstream, chosenEntry, respData, chosenEntry.takeIsNew())
		countCacheLookup(!chosenFresh)
		return cand.upstream, nil
	}

	// Miss: forward. A single candidate sends directly; a race group's members
	// send concurrently and the first success wins.
	countCacheMiss()
	cands := expandRaceTagCandidates(usable, queryInfo.qtype)
	if len(cands) == 1 {
		// Filtering left exactly one member: same as a plain upstream, only
		// its dialer was chosen as part of the group.
		*out = cands[0].dialArg
		if err := c.forwardOne(data, cands[0].upstream, out, queryInfo, dnsResp); err != nil {
			return nil, err
		}
		return cands[0].upstream, nil
	}
	return c.forwardCandidatesRace(data, queryInfo, cands, len(usable), dnsResp, out)
}

// useCachedResponse files a cached answer into dnsResp, stamped with the
// client's transaction id (the cache stores answers under their own id).
func (c *DnsController) useCachedResponse(
	queryInfo queryInfo,
	data []byte,
	dnsResp *dnsResponseData,
	upstream *dns.Upstream,
	entry *dnsCache,
	respData []byte,
	isNew bool,
) {
	if log.IsLevelEnabled(log.DebugLevel) {
		log.WithFields(log.Fields{
			"answer": FormatDnsRsc(respData),
		}).Debugf("UDP(DNS) <-> Cache: %v %v", queryInfo.qname, queryInfo.qtype)
	}
	// Use the caller's pooled dnsResp to avoid extra allocation.
	dnsResp.respData = respData
	dnsResp.fromPool = true
	dnsResp.isNew = isNew
	dnsResp.upstreamFrom = upstream
	dnsResp.cacheEntry = entry
	dnsIdSet(dnsResp.respData, dnsId(data))
}

// refreshDNSInBackground refreshes an expired cache entry without blocking the
// query. The rewrite (payload clamp, ECS policy) happens here, as it would on
// the forwarding path: the refresh must query with the same rewritten message
// the entry was built from. The pooled dial argument stays with the caller.
func (c *DnsController) refreshDNSInBackground(data []byte, queryInfo queryInfo, upstream *dns.Upstream, dialArg *dialArgument, entry *dnsCache, token *dnsRefreshState) {
	rewritten, pooled := rewriteUpstreamQuery(data, c.resolveEcsPolicy(dialArg.Outbound, dialArg.Dialer))
	p := obtainDnsRefreshParam(rewritten, pooled, queryInfo, upstream, dialArg)
	// Randomize the upstream transaction ID on the owned refresh buffer.
	dnsIdSet(p.data, uint16(fastrand.Intn(math.MaxUint16)))
	go func(c *DnsController, p *dnsRefreshParam) {
		defer recycleDnsRefreshParam(p)
		refreshSucceeded := false
		defer func() { entry.finishRefresh(upstream, token, refreshSucceeded) }()
		// The refresh captured the dialer at request time; update-sub may have
		// removed it since. Fail fast with backoff instead of dialing a dead/
		// closed dialer or spawning a goroutine on every expired query.
		if p.dialArg.Dialer != nil && (!p.dialArg.Dialer.Alive() || p.dialArg.Dialer.Closed()) {
			entry.postponeRefresh(upstream, token, time.Now())
			return
		}
		r, saved, _, leader, shared, err := c.singleFlightForwardDNSWithSaved(p.qi, p.data, p.upstream, &p.dialArg, true)
		if r != nil && !shared && cap(r) == dnsRespSmallCap {
			putDnsRespBuf(r)
		}
		if err != nil || !saved {
			// Only the singleflight leader postpones: shared callers observed
			// the same failure/uncacheable reply and would double-count the attempt.
			if leader {
				entry.postponeRefresh(upstream, token, time.Now())
			}
			if err != nil {
				log.Warnf("failed to refresh dns cache for %v: %+v", p.qi, err)
			}
		} else {
			refreshSucceeded = true
		}
	}(c, p)
}

// dnsDialErrorLabels builds the metric labels of a counted DNS forwarding
// failure (outbound, subscription tag, dialer, network, dialer ID).
func dnsDialErrorLabels(dialArg *dialArgument) [5]string {
	return [5]string{
		dialArg.Outbound.Name,
		dialArg.Dialer.Property.SubscriptionTag,
		dialArg.Dialer.Name,
		dialArg.networkType.String(),
		dialArg.Dialer.MetricID(),
	}
}

// forwardError applies the forwarding-failure policy: wrap the error with its
// routing context and report whether the failure indicates a broken route (in
// which case the dialer should be marked unavailable).
//
// Marking the dialer unavailable is left to the caller: only it knows whether a
// race sibling absorbed the failure, and an absorbed failure must not move the
// dialer away.
func (c *DnsController) forwardError(err error, dialArg *dialArgument, queryInfo queryInfo) (error, bool) {
	isNetError, isClosed, isTimeout, isTemporary := GetNetErrorInfo(err)
	err = common.
		In("DialContext").
		With("Is NetError", isNetError).
		With("Is Temporary", isTemporary).
		With("Is Timeout", isTimeout).
		With("qname", strings.Clone(queryInfo.qname)).
		With("qtype", queryInfo.qtype).
		With("Outbound", dialArg.Outbound.Name).
		With("Dialer", dialArg.Dialer.Name).
		Wrapf(err, "DNS dialSend error")
	// Counting is deliberately NOT done here: this function cannot know
	// whether a race sibling will absorb the failure. The callers that do
	// know count it -- forwardOne for a fatal single-upstream failure, and
	// the race loop only when no member answered at all.
	demote := isNetError && !isClosed && !isTimeout && dialArg.Dialer.NeedAliveState()
	return err, demote
}

// saveSniffDomainCache populates sniffDomainCache for qname/ips under the
// active sniff_verify_mode.
func (c *DnsController) saveSniffDomainCache(qname string, ips []netip.Addr, ttl uint32) {
	if len(ips) == 0 || c.getSniffVerifyMode() == consts.SniffVerifyMode_None {
		return
	}
	c.saveSniffDomainCacheWithQHash(c.QnameHash(qname), ips, ttl)
}

func (c *DnsController) saveSniffDomainCacheWithQHash(qHash HashKey, ips []netip.Addr, ttl uint32) {
	sniffVerifyMode := c.getSniffVerifyMode()
	if len(ips) == 0 || sniffVerifyMode == consts.SniffVerifyMode_None {
		return
	}
	lookupTTL := max(time.Duration(ttl)*time.Second, c.minSniffingTtl)
	switch sniffVerifyMode {
	case consts.SniffVerifyMode_Loose:
		// Loose mode: key by qname only; existence signals "was resolved".
		c.sniffDomainCache.RefreshOrSaveWithTTL(qHash, lookupTTL, func() struct{} { return struct{}{} })
	case consts.SniffVerifyMode_Strict:
		// Strict mode: key by qname+ip for per-IP exact matching.
		for _, ip := range ips {
			c.sniffDomainCache.RefreshOrSaveWithTTL(QnameIpHash(qHash, ip), lookupTTL, func() struct{} { return struct{}{} })
		}
	}
}

// ResolveForVerification triggers a real DNS query through DAE's full DNS pipeline
// (routing, upstream selection, forwarding, caching, and eBPF domain sync).
// It is used by VerifySniff as the slow path when sniffDomainCache misses,
// replacing the old netutils.ResolveIp46 which bypassed DAE and leaked DNS.
func (c *DnsController) ResolveForVerification(fqdn string, src netip.AddrPort, routingResult *bpfRoutingResult) (ok bool) {
	// fqdn may be an IP literal (e.g. from SNI when connecting to an IP
	// directly). Skip DNS lookup — IPs don't have A/AAAA records.
	if _, err := netip.ParseAddr(strings.TrimSuffix(fqdn, ".")); err == nil {
		return false
	}

	dataBuf := pool.GetBuffer(consts.EthernetMtu)
	defer pool.PutBuffer(dataBuf)
	// Try A first; if it resolves, skip AAAA. Verification only needs to
	// confirm the domain has DNS records — one record type is sufficient.
	for _, qtype := range []uint16{dnswire.TypeA, dnswire.TypeAAAA} {
		data, packErr := dnswire.PackQuery(dataBuf, 0, dnswire.Fqdn(fqdn), qtype, true)
		if packErr != nil {
			log.WithField("qname", fqdn).WithField("qtype", qtype).
				Errorf("ResolveForVerification: failed to pack DNS message: %v", packErr)
			return false
		}

		// handleDNSRequest handles routing (RequestSelect, race groups),
		// upstream resolution, forwarding, and auto-populates
		// sniffDomainCache, dnsCache, lookupCache, coreIpDomainCache,
		// and eBPF maps.
		dnsResp := dnsResponseDataPool.Get().(*dnsResponseData)
		// Dst is only used in case of ASIS, hard-code localhost:53 here.
		req := ObtainDnsRequest(src, loopbackDNSAddrPort, routingResult, false)
		qi := queryInfo{qname: fqdn, qtype: qtype}
		pipeErr := c.handleDNSRequest(data, req, qi, dnsResp)
		RecycleDnsRequest(req)
		if pipeErr != nil {
			log.WithField("qname", fqdn).WithField("qtype", qtype).
				Warnf("ResolveForVerification: %v", pipeErr)
		} else {
			resolvedIps, resolvedTTL := dnsAnswers(dnsResp.respData)
			if len(resolvedIps) == 0 {
				log.WithField("qname", fqdn).WithField("qtype", qtype).
					Warnf("ResolveForVerification: no IPs resolved")
				pipeErr = io.EOF // Sasify the nil check below.
			} else if !dnsResp.isNew {
				// handleDNSRequest only writes sniffDomainCache when isNew is
				// true; repopulate it on a dnsCache hit (e.g. after update-dns
				// or toggling sniff_verify_mode) so subsequent VerifySniff
				// lookups hit the fast path.
				c.saveSniffDomainCache(fqdn, resolvedIps, resolvedTTL)
			}
		}
		if dnsResp.respData != nil && dnsResp.fromPool {
			putDnsRespBuf(dnsResp.respData)
		}
		*dnsResp = dnsResponseData{}
		dnsResponseDataPool.Put(dnsResp)
		if pipeErr == nil {
			return true
		}
	}
	return false
}

func (c *DnsController) logDnsResponse(req *dnsRequest, dialArgument *dialArgument, queryInfo queryInfo, accepted bool) {
	if !fastlog.Enabled() {
		return
	}

	fastlog.LogDnsResponse(
		req.Src, req.Dst,
		req.isTcp,
		dialArgument.Target,
		dialArgument.staticEntry,
		dialArgument.networkType.String(),
		dialArgument.Outbound.Name,
		string(dialArgument.Outbound.GetSelectionPolicy()),
		dialArgument.Dialer.Name,
		queryInfo.qname,
		queryInfo.qtype,
		req.routingResult.Pname,
		req.routingResult.Mac,
		req.routingResult.Pid,
		req.routingResult.Ifindex,
		req.routingResult.Dscp,
		accepted,
	)
}

func (c *DnsController) isDomainBitmapAllZero(qname string) bool {
	domainBitmap := common.ObtainDomainBitmap()
	defer common.RecycleDomainBitmap(domainBitmap)
	c.matchBitmap(qname, domainBitmap)
	return isBitmapZero(domainBitmap)
}

var (
	// zeroDomainBitmap is a shared, immutable all-zero bitmap used for domains
	// that match no routing rule, avoiding a 256-byte allocation per such domain.
	zeroDomainBitmap = new([32]uint32)
	// loopbackDNSAddrPort is used by ResolveForVerification for internal DNS lookups.
	loopbackDNSAddrPort = netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), 53)
)

func isBitmapZero(bitmap []uint32) bool {
	for _, v := range bitmap {
		if v != 0 {
			return false
		}
	}
	return true
}

// internBitmap returns a canonical, immutable *[32]uint32 for the given match
// bitmap. All-zero bitmaps share zeroDomainBitmap; identical non-zero bitmaps
// share one canonical array, so e.g. every geosite:cn-only domain points at
// the same 128 bytes.
func (c *DnsController) internBitmap(bitmap []uint32) *[32]uint32 {
	if isBitmapZero(bitmap) {
		return zeroDomainBitmap
	}
	// Reinterpret the 32-word slice as an array pointer (zero-copy; the slice
	// is always length 32). The map hashes/compares the array in place.
	key := (*[32]uint32)(bitmap)
	c.bitmapInternMu.Lock()
	defer c.bitmapInternMu.Unlock()
	if p, ok := c.bitmapIntern[*key]; ok {
		return p
	}
	p := new([32]uint32)
	copy(p[:], bitmap)
	c.bitmapIntern[*key] = p
	common.Metrics.CoreBitmapCount.With0().Inc()
	return p
}

func (c *DnsController) updateLookupCache(qname string, domainBitmap []uint32, ips []netip.Addr, ttl time.Duration) error {
	if len(ips) == 0 {
		return nil
	}
	return c.updateLookupCacheWithQHash(c.QnameHash(qname), domainBitmap, ips, ttl)
}

func (c *DnsController) updateLookupCacheWithQHash(qHash HashKey, domainBitmap []uint32, ips []netip.Addr, ttl time.Duration) error {
	if len(ips) == 0 {
		return nil
	}
	if c.domainStateTransferred.Load() || c.coreIpDomainCache == nil {
		// The controller is being torn down or already transferred its domain
		// state to a successor (update-dns); skip caching and eBPF adds so
		// domainStates refcounts cannot leak.
		return nil
	}
	c.lookupCacheMu.RLock()
	defer c.lookupCacheMu.RUnlock()
	if c.domainStateTransferred.Load() {
		return nil
	}
	lookupTTL := max(ttl, c.minSniffingTtl)
	// Avoid caching bytes from pool.
	var bitmapToCache *[32]uint32

	for _, ip := range ips {
		hashKey := QnameIpHash(qHash, ip)
		inserted := c.coreIpDomainCache.RefreshOrSaveWithTTL(hashKey, lookupTTL, func() coreIpDomainCacheValue {
			if bitmapToCache == nil {
				bitmapToCache = c.internBitmap(domainBitmap)
			}
			// Enqueue under the cache lock so the add is strictly ordered
			// before any subsequent time-wheel eviction for this key.
			c.enqueueLookupOp(lookupCacheOp{kind: lookupOpAdd, ip: ip, bitmap: bitmapToCache})
			return coreIpDomainCacheValue{ip: ip, bitmap: bitmapToCache}
		})
		if inserted {
			common.Metrics.CoreIpDomainBitmap.With0().Inc()
		}
	}
	return nil
}

func (c *DnsController) recycleLookupCache(ip netip.Addr, bitmap *[32]uint32) {
	c.enqueueLookupOp(lookupCacheOp{kind: lookupOpRemove, ip: ip, bitmap: bitmap})
	common.Metrics.CoreIpDomainBitmap.With0().Dec()
}

func (c *DnsController) enqueueLookupOp(op lookupCacheOp) {
	if c.lookupOpWake == nil {
		c.execLookupOp(op)
		return
	}
	c.lookupOpMu.Lock()
	if c.lookupOpClosed {
		c.lookupOpMu.Unlock()
		return
	}
	c.lookupOps = append(c.lookupOps, op)
	c.lookupOpMu.Unlock()
	select {
	case c.lookupOpWake <- struct{}{}:
	default:
	}
}

func (c *DnsController) lookupWorkerLoop() {
	defer close(c.lookupOpDone)
	for {
		c.lookupOpMu.Lock()
		if len(c.lookupOps) == 0 {
			if c.lookupOpClosed {
				c.lookupOpMu.Unlock()
				return
			}
			c.lookupOpMu.Unlock()
			<-c.lookupOpWake
			continue
		}
		batch := c.lookupOps
		c.lookupOps = nil
		c.lookupOpMu.Unlock()
		for _, op := range batch {
			c.execLookupOp(op)
		}
	}
}

func (c *DnsController) closeLookupWorker() {
	if c.lookupOpWake == nil {
		return
	}
	c.lookupOpMu.Lock()
	if !c.lookupOpClosed {
		c.lookupOpClosed = true
		select {
		case c.lookupOpWake <- struct{}{}:
		default:
		}
	}
	c.lookupOpMu.Unlock()
	<-c.lookupOpDone
}

func (c *DnsController) execLookupOp(op lookupCacheOp) {
	switch op.kind {
	case lookupOpAdd:
		if c.newLookupCache != nil {
			if err := c.newLookupCache(op.ip, op.bitmap); err != nil {
				log.Errorf("failed to update lookup cache to ebpf for ip %v: %v", op.ip, err)
			}
		}
	case lookupOpRemove:
		if c.lookupCacheTimeout != nil {
			if err := c.lookupCacheTimeout(op.ip, op.bitmap); err != nil {
				log.Errorf("failed to delete lookup cache from ebpf for ip %v: %v", op.ip, err)
			}
		}
	case lookupOpClear:
		if c.clearLookupCache != nil {
			if err := c.clearLookupCache(); err != nil {
				log.WithError(err).Warn("ReplayDomainBitmaps: failed to clear domain state")
			}
		}
	}
}

func (c *DnsController) MaybeUpdateLookupCache(qname string, ips []netip.Addr, ttl time.Duration) error {
	if len(ips) == 0 {
		return nil
	}
	domainBitmap := common.ObtainDomainBitmap()
	defer common.RecycleDomainBitmap(domainBitmap)
	c.matchBitmap(qname, domainBitmap)
	return c.updateLookupCache(qname, domainBitmap, ips, ttl)
}

func (c *DnsController) reject(data []byte) []byte {
	if len(data) < 12 {
		return data
	}
	data[2] |= 0x80           // 设置 QR = 1
	data[2] &= 0xFD           // 强制设置 TC = 0 (0xFD 是 11111101)
	data[3] = 0x80            // RA=1
	data[6], data[7] = 0, 0   // ANCOUNT = 0
	data[8], data[9] = 0, 0   // NSCOUNT = 0
	data[10], data[11] = 0, 0 // ARCOUNT = 0
	// Truncate trailing answer/authority/additional sections after Question so
	// rejected packets stay wire-valid and cannot trip UDP TC=1 truncation.
	if off, ok := dnsQuestionSectionEnd(data); ok {
		return data[:off]
	}
	return data
}

type dnsRefreshParam struct {
	data     []byte
	qi       queryInfo
	upstream *dns.Upstream
	dialArg  dialArgument
}

var dnsRefreshParamPool = sync.Pool{
	New: func() any { return &dnsRefreshParam{} },
}

func obtainDnsRefreshParam(data []byte, owned bool, qi queryInfo, upstream *dns.Upstream, dialArg *dialArgument) *dnsRefreshParam {
	p := dnsRefreshParamPool.Get().(*dnsRefreshParam)
	if owned {
		p.data = data
	} else {
		dataCopy := pool.GetBuffer(len(data))
		copy(dataCopy, data)
		p.data = dataCopy
	}
	p.qi = qi
	p.qi.qname = strings.Clone(qi.qname)
	p.upstream = upstream
	p.dialArg = *dialArg
	return p
}

func recycleDnsRefreshParam(p *dnsRefreshParam) {
	pool.PutBuffer(p.data)
	p.data = nil
	p.upstream = nil
	p.qi = queryInfo{}
	p.dialArg = dialArgument{}
	dnsRefreshParamPool.Put(p)
}

// rewriteUpstreamQuery applies the raw-byte rewrites dae performs on a client
// query before forwarding it upstream: the EDNS0 UDP payload size clamp and
// the effective ECS policy. The input query may be shared across racing
// dialers, so a rewrite always produces a fresh pooled buffer and the caller's
// bytes are never mutated. When pooled is true, the caller owns out and must
// return it via pool.PutBuffer(out) once the query is no longer needed.
func rewriteUpstreamQuery(data []byte, ecsSpec *dialer.EcsSpec) (out []byte, pooled bool) {
	if len(data) < 12 {
		return data, false
	}
	rrStart, rdStart, rdLen, hasOpt := dnsFindOpt(data)
	needClamp := hasOpt && rrStart+5 <= len(data) &&
		int(binary.BigEndian.Uint16(data[rrStart+3:rrStart+5])) > dnsUDPPayloadCap

	if ecsSpec != nil && !ecsSpec.PassThrough {
		if ecsSpec.Strip {
			if hasOpt {
				if stripped, optRemoved, changed := dnsStripEcsAt(data, rrStart, rdStart, rdLen); changed {
					if needClamp && !optRemoved {
						binary.BigEndian.PutUint16(stripped[rrStart+3:rrStart+5], uint16(dnsUDPPayloadCap))
					}
					return stripped, true
				}
			}
		} else if ecsSpec.Prefix.IsValid() {
			if rewritten, changed := dnsSetEcsAt(data, ecsSpec.Prefix, rrStart, rdStart, rdLen, hasOpt); changed {
				if needClamp {
					binary.BigEndian.PutUint16(rewritten[rrStart+3:rrStart+5], uint16(dnsUDPPayloadCap))
				}
				return rewritten, true
			}
		}
	}
	if needClamp {
		clamped := pool.GetBuffer(len(data))
		copy(clamped, data)
		binary.BigEndian.PutUint16(clamped[rrStart+3:rrStart+5], uint16(dnsUDPPayloadCap))
		return clamped, true
	}
	return data, false
}

// forwarderOverwritesDnsID reports whether the forwarder for scheme already
// replaces (or ignores) the DNS transaction ID in its own wire copy, so
// dialSend does not need to copy the query just to randomize the ID.
func forwarderOverwritesDnsID(scheme dns.UpstreamScheme) bool {
	switch scheme {
	case dns.UpstreamScheme_UDP,
		dns.UpstreamScheme_TCP,
		dns.UpstreamScheme_TCP_UDP,
		dns.UpstreamScheme_HTTPS,
		dns.UpstreamScheme_H3,
		dns.UpstreamScheme_QUIC:
		return true
	default:
		return false
	}
}

// dialSendStatic answers a static DNS upstream directly in-process using
// pre-encoded wire answers and a pooled response buffer, bypassing query
// rewrites, singleflight, and dnsForwarderCache.
func (c *DnsController) markStaticSeen(entry *dns.CompiledStaticEntry, queryInfo queryInfo) bool {
	key := staticSeenKey{
		qhash: c.qhashForQuery(queryInfo),
		qtype: queryInfo.qtype,
	}
	nowSec := time.Now().Unix()
	refreshAfter := max(int64(1), int64(entry.EffectiveTTL)/2)
	c.staticSeenMu.Lock()
	if c.staticSeen == nil {
		c.staticSeen = make(map[staticSeenKey]staticSeenVal)
	}
	if prev, ok := c.staticSeen[key]; ok && prev.entry == entry && nowSec < prev.refreshAt {
		c.staticSeenMu.Unlock()
		return false
	}
	if len(c.staticSeen) >= maxStaticSeenEntries {
		clear(c.staticSeen)
	}
	c.staticSeen[key] = staticSeenVal{
		entry:     entry,
		refreshAt: nowSec + refreshAfter,
	}
	c.staticSeenMu.Unlock()
	return true
}

func (c *DnsController) dialSendStatic(data []byte, upstream *dns.Upstream, queryInfo queryInfo, dnsResp *dnsResponseData) error {
	start := time.Now()
	var (
		entry *dns.CompiledStaticEntry
		resp  []byte
		err   error
	)
	if c.dnsForwardersClosed.Load() {
		err = ErrDnsForwardersClosed
	} else {
		var ok bool
		entry, ok = c.routing.GetCompiledStaticEntry(upstream.Hostname)
		if !ok {
			err = fmt.Errorf("failed to get static entry")
		} else {
			resp, err = forwardCompiledStaticDNS(entry, data, true)
		}
	}
	label := dnsUpstreamLabel(upstream)
	if err != nil {
		entry.RecordMetricErr(label)
	} else {
		entry.RecordMetricOk(label, time.Since(start).Microseconds())
		if log.IsLevelEnabled(log.DebugLevel) {
			log.WithFields(log.Fields{
				"qname": queryInfo.qname,
				"qtype": queryInfo.qtype,
				"rcode": dnsRcode(resp),
				"ans":   FormatDnsRsc(resp),
			}).Debugf("Got DNS response")
		}
	}
	isNew := true
	if err == nil && entry != nil {
		isNew = c.markStaticSeen(entry, queryInfo)
	}
	dnsResp.isNew = isNew
	dnsResp.upstreamFrom = upstream
	dnsResp.cacheEntry = nil
	dnsResp.staticEntry = entry
	dnsResp.respData = resp
	dnsResp.fromPool = resp != nil
	return err
}

// dialSend forwards one query to one upstream and files the answer in dnsResp.
// The cache is NOT consulted here - the request phase probes it, serves stale
// entries and launches refreshes - so this is only the upstream exchange itself
// (deduplicated per upstream+dialer by the singleflight, which also saves the
// answer to the cache).
func (c *DnsController) dialSend(data []byte, upstream *dns.Upstream, dialArg *dialArgument, queryInfo queryInfo, dnsResp *dnsResponseData) error {
	// Cap the client's advertised EDNS0 UDP payload size (see
	// dnsUDPPayloadCap) and apply the effective EDNS0 Client Subnet policy
	// (global dns.ecs default, overridden by the dialer's [ecs: ...]
	// annotation) before forwarding. The input query may be shared across
	// concurrent callers (e.g. qtypePrefer alternate goroutine), so never
	// mutate the caller's slice in place. Only copy to randomize the upstream
	// transaction ID when the forwarder does not already overwrite it (e.g. DoTLS).
	origId := dnsId(data)
	data, pooled := rewriteUpstreamQuery(data, c.resolveEcsPolicy(dialArg.Outbound, dialArg.Dialer))
	if pooled {
		defer pool.PutBuffer(data)
	}
	if !forwarderOverwritesDnsID(upstream.Scheme) {
		if !pooled {
			qCopy := pool.GetBuffer(len(data))
			defer pool.PutBuffer(qCopy)
			copy(qCopy, data)
			data = qCopy
		}
		dnsIdSet(data, uint16(fastrand.Intn(math.MaxUint16)))
	}
	// Pending for the same lookup.
	start := time.Now()
	respData, cacheEntry, leader, shared, err := c.singleFlightForwardDNS(queryInfo, data, upstream, dialArg, false)
	// Only the flight's leader performed the exchange: shared callers waited on
	// someone else's round trip, so timing (or counting an error) there would
	// double-count one upstream attempt.
	if leader {
		label := dnsUpstreamLabel(upstream)
		// One exchange actually went upstream (a race group counts one per member,
		// a background stale refresh counts too: it really did send the query).
		// The result label splits success from failure, so the panel derives both
		// the request count and the error rate from this one family.
		if err != nil {
			common.Metrics.DnsUpstreamReqs.With2([2]string{label, "error"}).Inc()
		} else {
			common.Metrics.DnsUpstreamReqs.With2([2]string{label, "ok"}).Inc()
			// A failed exchange's duration is mostly the timeout, which would make
			// the latency series spike for a reason the error label already tells.
			common.Metrics.DnsUpstreamUs.With1(label).Set(time.Since(start).Microseconds())
		}
	}
	dnsResp.isNew = leader
	dnsResp.upstreamFrom = upstream
	dnsResp.cacheEntry = cacheEntry
	dnsResp.respData = nil
	dnsResp.fromPool = false
	if respData != nil {
		if !shared {
			dnsResp.respData = respData
			dnsResp.fromPool = cap(respData) == dnsRespSmallCap
		} else {
			// Each dns handler goroutine should NOT share the same response data.
			dnsResp.respData = getDnsRespBuf(len(respData))
			copy(dnsResp.respData, respData)
			dnsResp.fromPool = true
		}
		dnsIdSet(dnsResp.respData, origId) // keep the same id with request
	}
	return err
}

// singleFlightKey returns the singleflight dedup key for one upstream
// exchange. Unlike the response cache key it includes both the upstream and
// dialer identities: race() members that resolve to the same outbound group
// must fly separately, and race_tag dialers sharing the same outbound,
// upstream, and dns_cache_tag (or no dns_cache_tag) must also fly separately,
// otherwise the singleflight would collapse them into one query instead of
// racing. Both pointers are mixed with distinct avalanche transforms so equal
// or low-bit-correlated addresses cannot cancel out (a nil dialer folds as 0).
// Note this makes ad-hoc asis upstreams (built per query) never merge -
// arguably more correct, since merging answers across different destinations
// was questionable to begin with.
func (c *DnsController) singleFlightKey(qi queryInfo, upstream *dns.Upstream, dialArgument *dialArgument) HashKey {
	const mix64 = 0x9e3779b97f4a7c15
	key := c.getHashKeyWithQHash(c.qhashForQuery(qi), qi.qtype, dialArgument.Outbound, dialArgument.Dialer)
	u := HashKey(uintptr(unsafe.Pointer(upstream)))
	d := HashKey(uintptr(unsafe.Pointer(dialArgument.Dialer)))
	return key ^ (u * mix64) ^ HashKey(bits.RotateLeft64(uint64(d*mix64), 32))
}

func (c *DnsController) singleFlightForwardDNS(
	qi queryInfo, data []byte, upstream *dns.Upstream, dialArgument *dialArgument, isBackground bool) (r []byte, cacheEntry *dnsCache, leader bool, shared bool, err error) {
	r, _, cacheEntry, leader, shared, err = c.singleFlightForwardDNSWithSaved(qi, data, upstream, dialArgument, isBackground)
	return r, cacheEntry, leader, shared, err
}

func (c *DnsController) singleFlightForwardDNSWithSaved(
	qi queryInfo, data []byte, upstream *dns.Upstream, dialArgument *dialArgument, isBackground bool) (r []byte, saved bool, cacheEntry *dnsCache, leader bool, shared bool, err error) {
	hashKey := c.singleFlightKey(qi, upstream, dialArgument)
	param := singleFlightParam{
		key: dnsForwarderKey{
			scheme:      upstream.Scheme,
			hostname:    upstream.Hostname,
			path:        upstream.Path,
			networkType: dialArgument.networkType,
			dialer:      dialArgument.Dialer,
			target:      dialArgument.Target,
		},
		upstream:     upstream,
		dialArg:      dialArgument,
		c:            c,
		data:         data,
		qi:           qi,
		isBackground: isBackground,
	}
	res, err, leader, shared := c.singleFlightGroup.Do(hashKey, param, func(p singleFlightParam) (singleFlightResult, error) {
		forwarderKey := p.key
		upstream := *p.upstream
		dialArgument := *p.dialArg
		c := p.c
		data := p.data
		qname := p.qi.qname
		qtype := p.qi.qtype
		isBackground := p.isBackground

		// get forwarder from cache
		var forwarder DnsForwarder
		cachedEntry, ok := c.dnsForwarderCache.Load(forwarderKey)
		if ok {
			if dialArgument.Dialer != nil && dialArgument.Dialer.Closed() {
				// The close listener normally evicts this entry; if this
				// load won the race with eviction, drop it now.
				c.evictForwarder(forwarderKey)
				return singleFlightResult{}, ErrDnsDialerClosed
			}
			forwarder = cachedEntry.forwarder
		} else {
			var err error
			forwarder, err = newDnsForwarder(&upstream, dialArgument)
			if err != nil {
				return singleFlightResult{}, err
			}
			unregister := func() {}
			if dialArgument.Dialer != nil {
				var dialerClosed bool
				unregister, dialerClosed = dialArgument.Dialer.AddCloseListener(func() {
					c.evictForwarder(forwarderKey)
				})
				if dialerClosed {
					// The forwarder is not in the cache yet, so evictForwarder
					// must not be used here: it would delete a concurrently
					// stored entry for the same key while leaving this local
					// forwarder open. Close it directly.
					if closer, ok := forwarder.(io.Closer); ok {
						_ = closer.Close()
					}
					return singleFlightResult{}, ErrDnsDialerClosed
				}
			}
			if c.dnsForwardersClosed.Load() {
				unregister()
				if closer, ok := forwarder.(io.Closer); ok {
					_ = closer.Close()
				}
				return singleFlightResult{}, ErrDnsForwardersClosed
			}
			// Try to store the new forwarder, but use LoadOrStore to handle concurrent creation
			entry := &dnsForwarderEntry{forwarder: forwarder, unregister: unregister}
			actualEntry, loaded := c.dnsForwarderCache.LoadOrStore(forwarderKey, entry)
			if loaded {
				// Another goroutine won; retire our listener/forwarder.
				unregister()
				if closer, ok := forwarder.(io.Closer); ok {
					_ = closer.Close()
				}
				forwarder = actualEntry.forwarder
			} else {
				forwarder = entry.forwarder
			}
			// Both gates must be re-checked after the store. Close()/the
			// dialer's close listener may have run between the checks above
			// and LoadOrStore: the controller sweep may already have passed
			// this key, and the close listener's eviction may have found no
			// entry to remove. Either way the entry would never be swept, so
			// evict it explicitly and report why.
			if c.dnsForwardersClosed.Load() {
				c.evictForwarder(forwarderKey)
				return singleFlightResult{}, ErrDnsForwardersClosed
			}
			if dialArgument.Dialer != nil && dialArgument.Dialer.Closed() {
				c.evictForwarder(forwarderKey)
				return singleFlightResult{}, ErrDnsDialerClosed
			}
		}

		r, err := forwarder.ForwardDNS(data)
		if err != nil {
			return singleFlightResult{}, err
		}
		if r == nil {
			return singleFlightResult{}, fmt.Errorf("empty DNS response from %v", upstream.String())
		}
		rcode := dnsRcode(r)
		if log.IsLevelEnabled(log.DebugLevel) {
			log.WithFields(log.Fields{
				"qname": qname,
				"qtype": qtype,
				"rcode": rcode,
				"ans":   FormatDnsRsc(r),
			}).Debugf("Got DNS response")
		}
		cacheSaved := false
		var savedEntry *dnsCache
		if !isDnsResponseValid(r) {
			if log.IsLevelEnabled(log.DebugLevel) {
				log.WithFields(log.Fields{
					"qname": qname,
					"qtype": qtype,
					"rcode": rcode,
					"ans":   FormatDnsRsc(r),
				}).Debugf("Not a valid DNS response")
			}
		} else if c.enableCache && shouldCacheDomainName(qname) {
			if log.IsLevelEnabled(log.DebugLevel) {
				log.WithFields(log.Fields{
					"qname":    qname,
					"qtype":    qtype,
					"rcode":    rcode,
					"ans":      FormatDnsRsc(r),
					"upstream": upstream,
					"dialer":   dialArgument.Dialer,
					"outbound": dialArgument.Outbound,
				}).Debugf("Update DNS record cache")
			}
			key := c.getHashKeyWithQHash(c.qhashForQuery(p.qi), qtype, dialArgument.Outbound, dialArgument.Dialer)
			savedEntry, cacheSaved = c.dnsCache.saveEntry(key, r, dnsCacheSaveOptions{
				FixedTtl:    c.fixedDomainTtl[qname],
				DirectSave:  isBackground,
				StaleWindow: c.staleWindowFor(qname),
				MinSaveTtl:  c.minSaveTtl,
			})
		}
		return singleFlightResult{data: r, saved: cacheSaved, cacheEntry: savedEntry}, nil
	})
	if err != nil {
		return nil, false, nil, leader, shared, err
	}
	if !dnsResponse(res.data) {
		return nil, false, nil, leader, shared, common.Errf("DNS message response flag is unset")
	}
	return res.data, res.saved, res.cacheEntry, leader, shared, err
}

func shouldCacheDomainName(qname string) bool {
	if len(qname) <= 24 {
		return true
	}
	subLen := strings.IndexByte(qname, '.')
	if subLen <= 0 {
		return false
	}
	if subLen < 10 {
		return true
	}

	var score int
	for i := range subLen {
		c := qname[i]
		if (c >= '0' && c <= '9') || c == '-' {
			score++
		}
	}

	if subLen <= 16 {
		return score*2 <= subLen
	}
	return score*3 <= subLen
}

// IpDomainLookupResult describes a single qname → IP mapping observed
// in the DNS response cache. The qtype is implicit from the queried IP's
// family (IPv4 only matches A records, IPv6 only matches AAAA), so it
// is not stored. TTL is the remaining seconds at the time of the
// lookup; 0 means the entry is logically expired (but still in the
// cache). Multiple entries with the same qname but different outbounds
// are reported individually — no dedupe.
type IpDomainLookupResult struct {
	QName string
	TTL   uint32
}

// LookupDomainsByIP returns every qname whose cached response contains
// an A or AAAA record equal to ip, along with the remaining TTL for
// that answer. Pure offline scan over the raw response cache.
func (c *DnsController) LookupDomainsByIP(ip netip.Addr) []IpDomainLookupResult {
	ip = ip.Unmap()
	var out []IpDomainLookupResult
	c.dnsCache.Range(func(_ HashKey, cache *dnsCache, _ time.Duration) bool {
		qname, _, ok := dnsQuestion(cache.Data)
		if !ok {
			return true
		}
		elapsed := cache.elapsedSec(time.Now())

		it, iterOK := newDNSRRIterator(cache.Data)
		if !iterOK {
			return true
		}
		// rrIdx tracks the i-th RR in the answer section; TTLOffsets[i] is that
		// RR's TTL byte offset. We rely on netip.Addr's documented invariant
		// that its zero value is invalid and never equals a valid Addr, so
		// non-A/AAAA records (and truncated rdata) leave rrIP as the zero
		// value and the rrIP == ip check below filters them out for free.
		rrIdx := -1
		for off, hasRR := it.Next(); hasRR; off, hasRR = it.Next() {
			rrIdx++
			// Defensive: TTLOffsets is built parallel to all answer RRs in
			// dnsCache.Save, so it should never be shorter than rrIdx. If it
			// is, the cache is corrupted — bail out of this entry rather than
			// doing more doomed iterations.
			if rrIdx >= len(cache.TTLOffsets) {
				break
			}
			rtype := binary.BigEndian.Uint16(cache.Data[off : off+2])
			rdLen := int(binary.BigEndian.Uint16(cache.Data[off+8 : off+10]))
			rdataOff := int(off) + 10
			var rrIP netip.Addr
			switch rtype {
			case 1: // A
				if rdLen == 4 && rdataOff+4 <= len(cache.Data) {
					rrIP = netip.AddrFrom4([4]byte(cache.Data[rdataOff : rdataOff+4]))
				}
			case 28: // AAAA
				if rdLen == 16 && rdataOff+16 <= len(cache.Data) {
					rrIP = netip.AddrFrom16([16]byte(cache.Data[rdataOff : rdataOff+16])).Unmap()
				}
			}
			if rrIP != ip {
				continue
			}
			ttlOff := cache.TTLOffsets[rrIdx]
			rawTtl := binary.BigEndian.Uint32(cache.Data[ttlOff : ttlOff+4])
			var remaining uint32
			if rawTtl > elapsed {
				remaining = rawTtl - elapsed
			}
			out = append(out, IpDomainLookupResult{
				QName: qname,
				TTL:   remaining,
			})
		}
		return true
	})
	return out
}

func (c *DnsController) GetStaticEntries() map[string]*config.DnsStaticEntry {
	return c.routing.GetStaticEntries()
}

func (c *DnsController) GetStaticEntry(name string) (*config.DnsStaticEntry, bool) {
	return c.routing.GetStaticEntry(name)
}

func (c *DnsController) UpdateStaticEntry(name string, entry *config.DnsStaticEntry) error {
	return c.routing.UpdateStaticEntry(name, entry)
}

// ReplayDomainBitmaps rebuilds the (ip, bitmap) state from the DNS response
// cache after a routing change. The coreIpDomainCache no longer stores the
// qname (it only keeps ip + bitmap), so instead of recomputing per-entry it
// clears the derived state and re-registers every domain found in the still
// intact commonDnsCache. matchBitmap must be backed by the new matcher.
//
// Note: commonDnsCache (1h) is shorter-lived than the bitmap state
// (min_sniffing_ttl, default up to 24h), so domains resolved longer ago than
// the DNS cache TTL are dropped here and re-register on their next resolution.
// ForEachResolvedUpstream visits every already-resolved non-race, non-static
// upstream in the controller's DNS configuration without issuing network queries.
func (c *DnsController) ForEachResolvedUpstream(fn func(*dns.Upstream)) {
	if c == nil || c.routing == nil || fn == nil {
		return
	}
	c.routing.ForEachResolvedUpstream(fn)
}

// ForEachUpstreamLabel visits the metric label of every configured upstream,
// including static and not-yet-resolved entries. The metrics janitor uses it
// to build the keep set after a DNS configuration update.
func (c *DnsController) ForEachUpstreamLabel(fn func(string)) {
	if c == nil || c.routing == nil || fn == nil {
		return
	}
	c.routing.ForEachUpstreamLabel(fn)
}

// CanSelectAsIs reports whether the current request routing can still select
// the dynamic AsIs upstream. Used by the metrics janitor to decide whether the
// "asis" metric series is live.
func (c *DnsController) CanSelectAsIs() bool {
	return c != nil && c.routing != nil && c.routing.CanSelectAsIs()
}

func (c *DnsController) ReplayDomainBitmaps(matchBitmap func(fqdn string, bitmap []uint32)) {
	// Clear the derived (ip, bitmap) state: the in-userspace cache, the per-IP
	// eBPF state, the metric, and the bitmap intern table (patterns are tied
	// to the routing rules, which just changed). Hold lookupCacheMu across
	// Clear + lookupOpClear so concurrent updateLookupCache cannot interleave
	// an add between the userspace clear and the eBPF clear.
	c.lookupCacheMu.Lock()
	c.coreIpDomainCache.Clear()
	common.Metrics.CoreIpDomainBitmap.Reset()
	common.Metrics.CoreBitmapCount.Reset()
	c.bitmapInternMu.Lock()
	c.bitmapIntern = make(map[[32]uint32]*[32]uint32)
	c.bitmapInternMu.Unlock()
	if c.clearLookupCache != nil {
		c.enqueueLookupOp(lookupCacheOp{kind: lookupOpClear})
	}
	c.lookupCacheMu.Unlock()

	// Rebuild by scanning the raw DNS responses.
	c.dnsCache.Range(func(_ HashKey, cache *dnsCache, ttl time.Duration) bool {
		qname, _, ok := dnsQuestion(cache.Data)
		if !ok {
			return true
		}
		ips, _ := dnsAnswers(cache.Data)
		if len(ips) == 0 {
			return true
		}
		bitmap := common.ObtainDomainBitmap()
		matchBitmap(qname, bitmap)
		if err := c.updateLookupCache(qname, bitmap, ips, ttl); err != nil {
			log.WithField("qname", qname).WithField("err", err).
				Warn("ReplayDomainBitmaps: failed to re-register domain")
		}
		common.RecycleDomainBitmap(bitmap)
		return true
	})
}

// TransferDomainState moves all domain cache entries from c to dst so
// that the BPF domain maps stay in sync with the surviving controller.
// Called from UpdateDns() before the old DnsController is closed.
//
// The source cache is closed (its time wheel stops) but deliberately NOT set to
// nil: in-flight DNS requests still hold this controller and call
// updateLookupCache, which would dereference nil and panic. A closed cache keeps
// serving Get/SaveWithTTL fine, and the whole controller is dropped shortly
// after, so nothing leaks that the GC would not reclaim anyway.
func (c *DnsController) TransferDomainState(dst *DnsController) {
	if c.coreIpDomainCache == nil {
		return
	}
	c.lookupCacheMu.Lock()
	defer c.lookupCacheMu.Unlock()
	c.domainStateTransferred.Store(true)
	// Stop the time wheel synchronously BEFORE snapshotting entries so no
	// concurrent tick can evict an entry that is also copied to dst (which
	// would trigger a double BatchRemoveDomain and underflow uint32 refcounts).
	c.coreIpDomainCache.Close()
	// Drain all queued BPF ops from this controller before the successor is
	// published so old adds/removes cannot execute out of order against dst.
	c.closeLookupWorker()
	// Migrate the bitmap intern table and hash seed so dst reuses existing
	// canonical bitmaps without duplicating allocations or inflating CoreBitmapCount.
	c.bitmapInternMu.Lock()
	dst.bitmapInternMu.Lock()
	for k, p := range c.bitmapIntern {
		if _, exists := dst.bitmapIntern[k]; !exists {
			dst.bitmapIntern[k] = p
		}
	}
	dst.bitmapInternMu.Unlock()
	c.bitmapInternMu.Unlock()
	dst.syncHashSeed(c.dnsCacheHashSeed)
	// Transfer all surviving coreIpDomainCache entries.
	c.coreIpDomainCache.Range(func(key HashKey, v coreIpDomainCacheValue, ttl time.Duration) bool {
		dst.coreIpDomainCache.SaveWithTTL(key, v, ttl)
		return true
	})
}

// ReconcileMetrics aligns global DNS cache and bitmap gauges with this
// controller's live state (used after full reload cutover once the previous
// ControlPlane has closed without invoking onRecycle).
func (c *DnsController) ReconcileMetrics() {
	if c == nil {
		return
	}
	common.Metrics.DnsCacheSize.With0().Set(int64(c.dnsCache.Len()))
	var ipDomLen int64
	if c.coreIpDomainCache != nil {
		ipDomLen = int64(c.coreIpDomainCache.Len())
	}
	common.Metrics.CoreIpDomainBitmap.With0().Set(ipDomLen)
	c.bitmapInternMu.Lock()
	bmCount := int64(len(c.bitmapIntern))
	c.bitmapInternMu.Unlock()
	common.Metrics.CoreBitmapCount.With0().Set(bmCount)
}

// TransferResponseCache hands the DNS response cache over to a successor
// controller, so an update-dns does not throw away every cached answer (the
// upstream set and routing rules are what changed, not the answers).
//
// The cache keys are mixed with a per-controller maphash seed, so the seed has to
// move with the cache: without it every transferred entry would be unreachable
// and the new controller would silently start from an empty cache anyway.
//
// The receiver keeps the pointer but marks it shared, so Close does not close a
// cache another controller still owns. In-flight background refreshes on the old
// controller keep working against the same cache until they finish.
func (c *DnsController) TransferResponseCache(dst *DnsController) {
	if c == nil || dst == nil || c.dnsCache == nil {
		return
	}
	if dst.dnsCache != nil && dst.dnsCache != c.dnsCache {
		dst.dnsCache.Close()
	}
	dst.dnsCache = c.dnsCache
	dst.syncHashSeed(c.dnsCacheHashSeed)
	c.verdictMu.Lock()
	c.dnsCacheShared.Store(true)
	c.dnsCache.ClearVerdicts()
	c.verdictMu.Unlock()
}

func (c *DnsController) Close() error {
	// Release interned domain-matcher structures shared with other matchers.
	if c.routing != nil {
		c.routing.Release()
	}

	if c.requestSelectCache != nil {
		c.requestSelectCache.Close()
	}
	if c.sniffDomainCache != nil {
		c.sniffDomainCache.Close()
	}
	if c.dnsCache != nil && !c.dnsCacheShared.Load() {
		c.dnsCache.Close()
	}

	// Clean up cache & deadline timers, then drain and stop the lookup worker.
	if c.coreIpDomainCache != nil {
		c.coreIpDomainCache.Close()
	}
	c.closeLookupWorker()

	// Close all DNS forwarders and unregister their dialer close listeners.
	c.dnsForwardersClosed.Store(true)
	for _, entry := range c.dnsForwarderCache.TakeAll() {
		if entry == nil {
			continue
		}
		if entry.unregister != nil {
			entry.unregister()
		}
		if closer, ok := entry.forwarder.(io.Closer); ok {
			closer.Close()
		}
	}
	return nil
}
