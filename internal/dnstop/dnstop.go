// SPDX-License-Identifier: AGPL-3.0-only

// Package dnstop keeps the DNS "top domains" table behind GET /api/dns.
//
// Every DNS query the daemon handles is folded into its registrable domain
// (eTLD+1) so a CDN's generated subdomains do not flood the list, and counted in
// the current one-hour slot. Reverse lookups (in-addr.arpa / ip6.arpa) are not
// ranked at all: they are infrastructure noise, and dae's own dns routing usually
// answers them locally. They are kept in a single "arpa" row so the volume stays
// visible.
//
// The counts live in memory and a background goroutine writes the whole table to
// one file every minute (temporary file, then rename). The query path only ever
// takes a short mutex to bump a counter: it never touches the disk, so a full or
// slow filesystem cannot add latency to DNS.
//
// On-disk format (one file, rewritten):
//
//	#dae-dns-top v1
//	#bucket 3600
//	#slots 24
//	#tracked 3
//	#truncated 0
//	#format kind<TAB>key<TAB>slot_start:queries:rejected[;...]
//	q	douyin.com	1796020800:1520:12
//	q	baidu.com	1796020800:900:0;1796017200:40:0
//	s	arpa	1796020800:321:0
//	z	(other)	1796020800:87:0
//
// Slot starts are absolute unix seconds, so a file survives the wall clock
// jumping and stays readable across restarts. Rows keep only the slots that are
// still inside the retention window; older ones are dropped on load and on slot
// rollover.
package dnstop

import (
	"bytes"
	"cmp"
	"fmt"
	"math"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	log "github.com/daeuniverse/dae/pkg/logger"
	"golang.org/x/net/publicsuffix"
)

const (
	// Bucket is the aggregation slot. Rankings are therefore hourly: a one-hour
	// window is the current, partially filled slot.
	Bucket = time.Hour
	// Slots is how many buckets are kept (24 = one day of history).
	Slots = 24
	// MaxDomains caps the ranked table. Above it the least queried domains are
	// folded into the "other" row, and truncated becomes true.
	MaxDomains = 500
	// maxDomainsHard bounds the map between prune passes: pruning is a full sort,
	// so it runs once per this many additions instead of once per new domain.
	maxDomainsHard = MaxDomains * 2
	// rollupCacheMax bounds the qname -> registrable-domain cache to a single
	// 512-slot Go SwissTable (512 * 7/8 = 448, ~18 KiB) so it never splits into
	// 40 KiB 1024-slot shards. Full resets use clear() to reuse the backing table.
	rollupCacheMax = 448
	// flushEvery is how often the background goroutine writes the table.
	flushEvery = time.Minute
	// doneBuffer / rejectBuffer are the queues between the DNS path and the
	// aggregator, one per outcome so the payload stays a bare name. The DNS side
	// never blocks: when a queue is full the name is dropped and counted, because
	// making a DNS answer wait for a dashboard table is not a trade one makes on
	// a router. Rejects are far rarer, so their queue is smaller.
	doneBuffer        = 1024
	doneShards        = 16
	doneShardBuffer   = doneBuffer / doneShards
	doneShardBufBytes = 1024
	rejectBuffer      = 256
	rejectBufBytes    = 8192
	// batchSize is how many queued names the aggregator folds before taking the
	// table lock: one lock per batch instead of one per query.
	batchSize = 256

	fileName   = "dns-top.tsv"
	filePerm   = 0o640
	dirPerm    = 0o750
	formatHead = "#dae-dns-top v1"

	// Rows that are not ranked.
	keyReverse = "arpa"
	keyOther   = "(other)"
)

// slotStart returns the start of the bucket containing t, in unix seconds.
func slotStart(t time.Time) int64 { return slotStartUnix(t.Unix()) }

func slotStartUnix(sec int64) int64 {
	bucket := int64(Bucket / time.Second)
	return sec - sec%bucket
}

// Count is a pair of counters kept per domain and per slot.
type Count struct {
	Queries  int64 `json:"queries"`
	Rejected int64 `json:"rejected"`
}

// Domain is one row of the ranking.
type Domain struct {
	Name     string  `json:"name"`
	Queries  int64   `json:"queries"`
	Rejected int64   `json:"rejected"`
	Share    float64 `json:"share"`
}

// Report is what GET /api/dns serves.
type Report struct {
	WindowSeconds int64    `json:"window_seconds"`
	BucketSeconds int64    `json:"bucket_seconds"`
	Slots         int      `json:"slots"`
	MaxDomains    int      `json:"max_domains"`
	Since         int64    `json:"since"`
	Until         int64    `json:"until"`
	Tracked       int      `json:"tracked"`
	Truncated     bool     `json:"truncated"`
	Dropped       int64    `json:"dropped"`
	Domains       []Domain `json:"domains"`
	Reverse       Count    `json:"reverse"`
	Evicted       Count    `json:"evicted"`

	// pool is where Domains came from; Release returns it. Unexported so it
	// stays out of the JSON.
	pool *[]Domain
}

// ReportPool recycles the Domains backing array: an API request would otherwise
// allocate one slice per call, and a panel polls this endpoint all day.
var ReportPool = sync.Pool{
	New: func() any {
		buf := make([]Domain, 0, 64)
		return &buf
	},
}

// Release hands the Domains slice back to the pool. The Report must not be used
// afterwards; calling it twice is harmless. Callers that keep the report (tests,
// embedders) simply never call it and let the garbage collector take the slice.
func (r *Report) Release() {
	if r == nil || r.pool == nil {
		return
	}
	clear(*r.pool)
	*r.pool = (*r.pool)[:0]
	ReportPool.Put(r.pool)
	r.pool = nil
	r.Domains = nil
}

// slotCount pairs a bucket start timestamp with its counters. It contains no
// pointers, so []slotCount is allocated as noscan (zero GC pointer scanning).
type slotCount struct {
	slot int64
	Count
}

type entry struct {
	slots []slotCount // kept sorted ascending by slot
}

func (e *entry) add(slot, queries, rejected int64) {
	n := len(e.slots)
	if n == 0 {
		e.slots = append(e.slots, slotCount{slot: slot, Count: Count{Queries: queries, Rejected: rejected}})
		return
	}
	last := &e.slots[n-1]
	if last.slot == slot {
		last.Queries += queries
		last.Rejected += rejected
		return
	}
	if slot > last.slot {
		e.slots = append(e.slots, slotCount{slot: slot, Count: Count{Queries: queries, Rejected: rejected}})
		return
	}
	idx := n - 2
	for idx >= 0 && e.slots[idx].slot > slot {
		idx--
	}
	if idx >= 0 && e.slots[idx].slot == slot {
		e.slots[idx].Queries += queries
		e.slots[idx].Rejected += rejected
		return
	}
	pos := idx + 1
	e.slots = append(e.slots, slotCount{})
	copy(e.slots[pos+1:], e.slots[pos:])
	e.slots[pos] = slotCount{slot: slot, Count: Count{Queries: queries, Rejected: rejected}}
}

func (e *entry) set(slot int64, c Count) {
	n := len(e.slots)
	if n == 0 || slot > e.slots[n-1].slot {
		e.slots = append(e.slots, slotCount{slot: slot, Count: c})
		return
	}
	idx := n - 1
	for idx >= 0 && e.slots[idx].slot > slot {
		idx--
	}
	if idx >= 0 && e.slots[idx].slot == slot {
		e.slots[idx].Count = c
		return
	}
	pos := idx + 1
	e.slots = append(e.slots, slotCount{})
	copy(e.slots[pos+1:], e.slots[pos:])
	e.slots[pos] = slotCount{slot: slot, Count: c}
}

// pruneRow is one candidate during a prune pass.
type pruneRow struct {
	key   string
	total int64
}

// entryPool recycles rows: a client that sprays new names creates and evicts
// entries constantly; recycling reuses the small []slotCount backing array.
var entryPool = sync.Pool{
	New: func() any { return &entry{} },
}

func newEntry() *entry { return entryPool.Get().(*entry) }

func releaseEntry(e *entry) {
	e.slots = e.slots[:0]
	entryPool.Put(e)
}

// nameQueue packs length-prefixed query names ([1B len][bytes]) into a byte
// slice under a short mutex so producers copy stack-backed qname strings with
// zero heap allocations and zero GC-scanned pointers.
type nameQueue struct {
	mu       sync.Mutex
	buf      []byte
	capBytes int
}

func (q *nameQueue) enqueue(qname string) bool {
	if len(qname) == 0 || len(qname) > 255 {
		return false
	}
	q.mu.Lock()
	if len(q.buf)+1+len(qname) > q.capBytes {
		q.mu.Unlock()
		return false
	}
	q.buf = append(q.buf, byte(len(qname)))
	q.buf = append(q.buf, qname...)
	q.mu.Unlock()
	return true
}

func (q *nameQueue) swapInto(dst []byte) []byte {
	q.mu.Lock()
	if len(q.buf) == 0 {
		q.mu.Unlock()
		return dst[:0]
	}
	out := q.buf
	q.buf = dst[:0]
	q.mu.Unlock()
	return out
}

// Recorder aggregates DNS queries into hourly buckets and persists them.
type Recorder struct {
	// path is the table and tmpPath the file it is built in: both are fixed at
	// construction so a flush only hands them to the writer.
	path    string
	tmpPath string

	// The queues are the only thing the DNS path touches: a non-blocking copy of
	// a bare name into a byte slice. doneQueues is sharded across doneShards
	// queues so high-QPS DNS workers do not contend on a single mutex.
	doneQueues        [doneShards]nameQueue
	doneWake          chan struct{}
	doneWakePending   atomic.Bool
	rejectQueue       nameQueue
	rejectWake        chan struct{}
	rejectWakePending atomic.Bool
	dropped           atomic.Int64
	drainCursor       int // owned exclusively by aggregator goroutine / drain()

	// The aggregator goroutine is the only writer of the table; readers of the
	// API take RLock. Nothing here is reached from the query path.
	mu        sync.RWMutex
	entries   map[string]*entry
	rollup    map[string]string // qname -> registrable domain (single SwissTable)
	slot      int64             // current slot start
	version   uint64            // bumped by every change to the table
	flushed   uint64            // version last written to disk
	truncated bool
	lastWarn  time.Time

	// Scratch owned by the writer goroutine: the encoder reuses them so a flush
	// does not allocate per row.
	enc  []byte
	keys []string
	rows []pruneRow

	running  bool // set by Start; tests use the synchronous recorder
	stop     chan struct{}
	done     chan struct{}
	stopOnce sync.Once
}

var current atomic.Pointer[Recorder]

// Default returns the process-wide recorder, or nil when collection is off.
func Default() *Recorder { return current.Load() }

// Start opens dir, loads the previous table and starts the writer goroutine.
// An empty dir disables collection and returns nil. The caller should Stop the
// previous recorder first; Start also closes one it finds installed.
func Start(dir string) (*Recorder, error) {
	// Stop and flush any installed recorder before loading dir so the new
	// recorder reads the latest flushed table and never races on dns-top.tsv.tmp.
	if prev := current.Swap(nil); prev != nil {
		prev.Close()
	}
	r, err := newRecorder(dir)
	if err != nil || r == nil {
		return r, err
	}
	r.running = true
	go r.run()
	if prev := current.Swap(r); prev != nil {
		prev.Close()
	}
	return r, nil
}

// newRecorder opens dir and loads the previous table without starting the
// aggregator goroutine; tests drive the queue themselves with drain().
func newRecorder(dir string) (*Recorder, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, nil
	}
	if err := os.MkdirAll(dir, dirPerm); err != nil {
		return nil, fmt.Errorf("dns top: create %s: %w", dir, err)
	}
	r := &Recorder{
		path:        filepath.Join(dir, fileName),
		tmpPath:     filepath.Join(dir, fileName+".tmp"),
		doneWake:    make(chan struct{}, 1),
		rejectWake:  make(chan struct{}, 1),
		rejectQueue: nameQueue{buf: make([]byte, 0, rejectBufBytes), capBytes: rejectBufBytes},
		entries:     make(map[string]*entry, MaxDomains),
		rollup:      make(map[string]string, rollupCacheMax),
		slot:        slotStart(time.Now()),
		stop:        make(chan struct{}),
		done:        make(chan struct{}),
	}
	for i := range r.doneQueues {
		r.doneQueues[i] = nameQueue{buf: make([]byte, 0, doneShardBufBytes), capBytes: doneShardBufBytes}
	}
	if err := r.load(); err != nil {
		log.Warnf("dns top: %v", err)
	}
	return r, nil
}

// Stop shuts the process-wide recorder down, flushing what it has.
func Stop() {
	if r := current.Swap(nil); r != nil {
		r.Close()
	}
}

// Close flushes and stops the writer goroutine. Safe to call twice.
func (r *Recorder) Close() {
	if r == nil {
		return
	}
	r.stopOnce.Do(func() {
		if !r.running {
			if err := r.flush(); err != nil {
				log.Warnf("dns top: %v", err)
			}
			return
		}
		close(r.stop)
		<-r.done
	})
}

// ObserveDone records one DNS query that was answered (resolved, served from
// cache or failed upstream). Call it once per client query, after the outcome is
// known.
//
// The call only enqueues the name; grouping (publicsuffix), counting and any
// locking happen in the aggregator goroutine, so concurrent DNS handlers never
// contend on the table. A full queue drops the name and counts it instead of
// blocking the answer.
func ObserveDone(qname string) {
	if r := current.Load(); r != nil {
		r.enqueueDone(qname)
	}
}

// ObserveReject records one DNS query that a policy blocked. It counts as a
// query too: the ranking is by names asked for, and rejected is the subset of
// those that were blocked.
func ObserveReject(qname string) {
	if r := current.Load(); r != nil {
		r.enqueueReject(qname)
	}
}

func (r *Recorder) enqueueDone(qname string) {
	// math/rand/v2 uses per-M thread-local state (no shared atomics or locks),
	// spreading 128+ DNS workers evenly across doneShards queues even when
	// all workers query the exact same domain.
	shard := rand.Uint64() & (doneShards - 1)
	if r.doneQueues[shard].enqueue(qname) {
		if !r.doneWakePending.Load() && r.doneWakePending.CompareAndSwap(false, true) {
			select {
			case r.doneWake <- struct{}{}:
			default:
			}
		}
		return
	}
	r.dropped.Add(1)
}

func (r *Recorder) enqueueReject(qname string) {
	if r.rejectQueue.enqueue(qname) {
		if !r.rejectWakePending.Load() && r.rejectWakePending.CompareAndSwap(false, true) {
			select {
			case r.rejectWake <- struct{}{}:
			default:
			}
		}
		return
	}
	r.dropped.Add(1)
}

// applyBytes folds one length-prefixed byte buffer of names into the table.
func (r *Recorder) applyBytes(raw []byte, rejected bool, at time.Time) {
	if len(raw) == 0 {
		return
	}
	slot := slotStart(at)
	r.mu.Lock()
	defer r.mu.Unlock()
	if slot != r.slot {
		r.advanceLocked(slot)
	}
	var rej int64
	if rejected {
		rej = 1
	}
	for off := 0; off < len(raw); {
		n := int(raw[off])
		off++
		if off+n > len(raw) {
			break
		}
		qname := unsafe.String(&raw[off], n)
		off += n
		r.countLocked(r.keyLocked(qname), slot, 1, rej)
	}
	r.version++
}

// apply folds one batch of names into the table. Only the aggregator goroutine
// calls it, so the rollup cache needs no lock of its own; the table lock is held
// for the whole batch rather than per name.
func (r *Recorder) apply(names []string, rejected bool, at time.Time) {
	if len(names) == 0 {
		return
	}
	slot := slotStart(at)
	r.mu.Lock()
	defer r.mu.Unlock()
	if slot != r.slot {
		r.advanceLocked(slot)
	}
	var rej int64
	if rejected {
		rej = 1
	}
	for _, qname := range names {
		r.countLocked(r.keyLocked(qname), slot, 1, rej)
	}
	r.version++
}

// countLocked adds to one row's counters, creating the row when needed and
// pruning the table when it grew past the hard limit.
func (r *Recorder) countLocked(key string, slot int64, queries, rejected int64) {
	e := r.entries[key]
	if e == nil {
		if len(r.entries) >= maxDomainsHard {
			r.pruneLocked()
		}
		e = newEntry()
		r.entries[strings.Clone(key)] = e
	}
	e.add(slot, queries, rejected)
}

// advanceLocked moves to a new slot and drops what fell out of the window.
func (r *Recorder) advanceLocked(slot int64) {
	if slot <= r.slot {
		return
	}
	r.slot = slot
	oldest := slot - int64(Slots-1)*int64(Bucket/time.Second)
	for key, e := range r.entries {
		drop := 0
		for drop < len(e.slots) && e.slots[drop].slot < oldest {
			drop++
		}
		if drop > 0 {
			if drop == len(e.slots) {
				e.slots = e.slots[:0]
			} else {
				n := copy(e.slots, e.slots[drop:])
				e.slots = e.slots[:n]
			}
		}
		if len(e.slots) == 0 {
			delete(r.entries, key)
			releaseEntry(e)
		}
	}
	r.version++
}

// pruneLocked keeps the MaxDomains most queried domains and folds the rest into
// the "other" row, so the totals still add up.
func (r *Recorder) pruneLocked() {
	rows := r.rows[:0]
	for key, e := range r.entries {
		if key == keyReverse || key == keyOther {
			continue
		}
		var total int64
		for _, sc := range e.slots {
			// Queries already includes rejected queries (see apply).
			total += sc.Queries
		}
		rows = append(rows, pruneRow{key: key, total: total})
	}
	if len(rows) <= MaxDomains {
		clear(rows)
		r.rows = rows[:0]
		return
	}
	// slices.SortFunc instead of sort.Slice: the latter goes through reflection
	// and allocates twice per call, which a prune pass per entry would repeat.
	slices.SortFunc(rows, func(a, b pruneRow) int {
		if a.total != b.total {
			return cmp.Compare(b.total, a.total)
		}
		return strings.Compare(a.key, b.key)
	})
	other := r.entries[keyOther]
	if other == nil {
		other = newEntry()
		r.entries[keyOther] = other
	}
	for _, item := range rows[MaxDomains:] {
		e := r.entries[item.key]
		for _, sc := range e.slots {
			other.add(sc.slot, sc.Queries, sc.Rejected)
		}
		delete(r.entries, item.key)
		releaseEntry(e)
	}
	clear(rows)
	r.rows = rows[:0]
	r.truncated = true
	r.version++
}

// keyLocked maps a query name to its table row: eTLD+1, or one of the special
// rows. The mapping is cached because publicsuffix.PublicSuffix calls
// netip.ParseAddr (allocating an error on every non-IP name). Only the
// aggregator goroutine calls it, so the cache needs no lock of its own.
func (r *Recorder) keyLocked(qname string) string {
	if key, ok := r.rollup[qname]; ok {
		return key
	}
	key := rollupOf(qname)
	// Reverse lookups (in-addr.arpa / ip6.arpa) are cheap suffix checks and
	// often arrive as thousands of distinct PTR names; never pollute the cache.
	if key == keyReverse || key == keyOther {
		return key
	}
	if len(r.rollup) >= rollupCacheMax {
		clear(r.rollup)
	}
	r.rollup[strings.Clone(qname)] = strings.Clone(key)
	return key
}

// rollupOf folds a query name into its registrable domain. Names that cannot be
// rolled up (single labels, IP-like names, public suffixes themselves) are kept
// as they are, which is still bounded: they are real names, not random suffixes.
func rollupOf(qname string) string {
	q := strings.TrimSuffix(qname, ".")
	if q == "" {
		return keyOther
	}
	q = strings.ToLower(q)
	if isReverseName(q) {
		return keyReverse
	}
	if dom := effectiveTLDPlusOne(q); dom != "" {
		return dom
	}
	return q
}

// effectiveTLDPlusOne mirrors publicsuffix.EffectiveTLDPlusOne but returns ""
// instead of allocating a fmt.Errorf on names without an eTLD+1.
func effectiveTLDPlusOne(domain string) string {
	if strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") || strings.Contains(domain, "..") {
		return ""
	}
	suffix, _ := publicsuffix.PublicSuffix(domain)
	if len(domain) <= len(suffix) {
		return ""
	}
	i := len(domain) - len(suffix) - 1
	if domain[i] != '.' {
		return ""
	}
	return domain[1+strings.LastIndexByte(domain[:i], '.'):]
}

func isReverseName(q string) bool {
	return q == "in-addr.arpa" || q == "ip6.arpa" ||
		strings.HasSuffix(q, ".in-addr.arpa") || strings.HasSuffix(q, ".ip6.arpa")
}

// Snapshot builds the ranking for the last window. Only whole hours are
// meaningful; a shorter window is rounded up to the current slot.
func (r *Recorder) Snapshot(window time.Duration, top int) Report {
	bucketSec := int64(Bucket / time.Second)
	n := int(window / Bucket)
	if n < 1 {
		n = 1
	}
	if n > Slots {
		n = Slots
	}
	if top <= 0 {
		top = 20
	}
	if top > MaxDomains {
		top = MaxDomains
	}

	r.mu.RLock()
	defer r.mu.RUnlock()

	cur := r.slot
	from := cur - int64(n-1)*bucketSec
	report := Report{
		WindowSeconds: int64(n) * bucketSec,
		BucketSeconds: bucketSec,
		Slots:         Slots,
		MaxDomains:    MaxDomains,
		Since:         from,
		Until:         cur + bucketSec,
		Tracked:       len(r.entries),
		Truncated:     r.truncated,
		Dropped:       r.dropped.Load(),
		Reverse:       r.sumLocked(keyReverse, from, cur),
		Evicted:       r.sumLocked(keyOther, from, cur),
	}

	bufp := ReportPool.Get().(*[]Domain)
	domains := (*bufp)[:0]
	report.pool = bufp
	var total int64
	for key, e := range r.entries {
		if key == keyReverse || key == keyOther {
			continue
		}
		var c Count
		for _, sc := range e.slots {
			if sc.slot >= from && sc.slot <= cur {
				c.Queries += sc.Queries
				c.Rejected += sc.Rejected
			}
		}
		if c.Queries == 0 && c.Rejected == 0 {
			continue
		}
		total += c.Queries
		domains = append(domains, Domain{
			Name: key, Queries: c.Queries, Rejected: c.Rejected,
		})
	}
	*bufp = domains
	report.Domains = domains
	// Shares are of everything counted in the window, including the evicted
	// bucket, so a truncated table still shows the right proportions.
	denom := total + report.Evicted.Queries
	for i := range report.Domains {
		if denom > 0 {
			// Three decimals is plenty for a pie legend and keeps the JSON from
			// carrying float noise like 0.0047169811320754715.
			share := float64(report.Domains[i].Queries) / float64(denom)
			report.Domains[i].Share = math.Round(share*1000) / 1000
		}
	}
	slices.SortFunc(report.Domains, func(a, b Domain) int {
		if a.Queries != b.Queries {
			return cmp.Compare(b.Queries, a.Queries)
		}
		if a.Rejected != b.Rejected {
			return cmp.Compare(b.Rejected, a.Rejected)
		}
		return strings.Compare(a.Name, b.Name)
	})
	if len(report.Domains) > top {
		report.Domains = report.Domains[:top]
	}
	return report
}

func (r *Recorder) sumLocked(key string, from, cur int64) Count {
	e := r.entries[key]
	if e == nil {
		return Count{}
	}
	var c Count
	for _, sc := range e.slots {
		if sc.slot >= from && sc.slot <= cur {
			c.Queries += sc.Queries
			c.Rejected += sc.Rejected
		}
	}
	return c
}

// --- persistence ---

func (r *Recorder) swapNextDoneShard(dst []byte) []byte {
	for range len(r.doneQueues) {
		idx := r.drainCursor
		r.drainCursor = (r.drainCursor + 1) & (doneShards - 1)
		out := r.doneQueues[idx].swapInto(dst)
		if len(out) > 0 {
			return out
		}
	}
	return dst[:0]
}

func (r *Recorder) run() {
	defer close(r.done)
	ticker := time.NewTicker(flushEvery)
	defer ticker.Stop()
	doneBuf := make([]byte, 0, doneShardBufBytes)
	rejBuf := make([]byte, 0, rejectBufBytes)
	for {
		select {
		case <-r.stop:
			// Fold what the DNS path already queued before the last write.
			for {
				doneBuf = r.swapNextDoneShard(doneBuf)
				rejBuf = r.rejectQueue.swapInto(rejBuf)
				if len(doneBuf) == 0 && len(rejBuf) == 0 {
					break
				}
				now := time.Now()
				r.applyBytes(doneBuf, false, now)
				r.applyBytes(rejBuf, true, now)
			}
			if err := r.flush(); err != nil {
				log.Warnf("dns top: %v", err)
			}
			return
		case <-ticker.C:
			if err := r.flush(); err != nil {
				r.warn(err)
			}
		case <-r.doneWake:
			// Cap the work per turn so sustained DNS QPS cannot starve
			// rejectQueue, the periodic flush ticker, or shutdown.
			const maxDoneShardsPerTurn = 4
			r.doneWakePending.Store(false)
			more := false
			for range maxDoneShardsPerTurn {
				doneBuf = r.swapNextDoneShard(doneBuf)
				if len(doneBuf) == 0 {
					more = false
					break
				}
				more = true
				r.applyBytes(doneBuf, false, time.Now())
			}
			if more && r.doneWakePending.CompareAndSwap(false, true) {
				select {
				case r.doneWake <- struct{}{}:
				default:
				}
			}
		case <-r.rejectWake:
			r.rejectWakePending.Store(false)
			rejBuf = r.rejectQueue.swapInto(rejBuf)
			if len(rejBuf) > 0 {
				r.applyBytes(rejBuf, true, time.Now())
			}
		}
	}
}

// drain folds everything currently queued. Tests use it instead of waiting for
// the aggregator goroutine; the goroutine keeps running.
func (r *Recorder) drain() {
	doneBuf := make([]byte, 0, doneShardBufBytes)
	rejBuf := make([]byte, 0, rejectBufBytes)
	for {
		doneBuf = r.swapNextDoneShard(doneBuf)
		rejBuf = r.rejectQueue.swapInto(rejBuf)
		if len(doneBuf) == 0 && len(rejBuf) == 0 {
			return
		}
		now := time.Now()
		r.applyBytes(doneBuf, false, now)
		r.applyBytes(rejBuf, true, now)
	}
}

// warn rate-limits flush warnings to at most once per minute. Only called on
// the single aggregator goroutine (run).
func (r *Recorder) warn(err error) {
	now := time.Now()
	if now.Sub(r.lastWarn) < time.Minute {
		return
	}
	r.lastWarn = now
	log.Warnf("dns top: %v", err)
}

func (r *Recorder) flush() error {
	if r.path == "" {
		return nil
	}
	r.mu.RLock()
	version := r.version
	if version == r.flushed {
		r.mu.RUnlock()
		return nil
	}
	// Encode under the read lock (a few microseconds) and write outside it: the
	// table is not copied, and the aggregator only waits for the encoding.
	r.enc = r.encodeLocked(r.enc[:0])
	r.mu.RUnlock()

	if err := writeFileAtomic(r.path, r.tmpPath, r.enc); err != nil {
		return err
	}
	r.mu.Lock()
	if version > r.flushed {
		r.flushed = version
	}
	r.mu.Unlock()
	return nil
}

// encodeLocked writes the table into buf in the on-disk format. The caller holds
// at least the read lock; buf, r.keys and r.starts are reused between flushes.
func (r *Recorder) encodeLocked(buf []byte) []byte {
	keys := r.keys[:0]
	for key := range r.entries {
		keys = append(keys, key)
	}
	slices.Sort(keys)

	buf = append(buf, formatHead...)
	buf = append(buf, "\n#bucket "...)
	buf = strconv.AppendInt(buf, int64(Bucket/time.Second), 10)
	buf = append(buf, "\n#slots "...)
	buf = strconv.AppendInt(buf, Slots, 10)
	buf = append(buf, "\n#tracked "...)
	buf = strconv.AppendInt(buf, int64(len(keys)), 10)
	if r.truncated {
		buf = append(buf, "\n#truncated 1"...)
	} else {
		buf = append(buf, "\n#truncated 0"...)
	}
	buf = append(buf, "\n#format kind<TAB>key<TAB>slot_start:queries:rejected[;...]\n"...)

	for _, key := range keys {
		e := r.entries[key]
		if len(e.slots) == 0 {
			continue
		}
		buf = append(buf, kindOf(key)...)
		buf = append(buf, '\t')
		buf = append(buf, key...)
		for _, sc := range e.slots {
			buf = append(buf, '\t')
			buf = strconv.AppendInt(buf, sc.slot, 10)
			buf = append(buf, ':')
			buf = strconv.AppendInt(buf, sc.Queries, 10)
			buf = append(buf, ':')
			buf = strconv.AppendInt(buf, sc.Rejected, 10)
		}
		buf = append(buf, '\n')
	}
	clear(keys)
	r.keys = keys[:0]
	return buf
}

func kindOf(key string) string {
	switch key {
	case keyReverse:
		return "s"
	case keyOther:
		return "z"
	default:
		return "q"
	}
}

// writeFileAtomic replaces path with data through a fixed temporary name: no
// os.CreateTemp (which allocates a name and a random suffix per call), and a
// crash mid-write leaves only a stale .tmp that the next flush truncates. The
// loader never reads the temporary file.
func writeFileAtomic(path, tmpPath string, data []byte) error {
	f, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, filePerm)
	if err != nil {
		return fmt.Errorf("write %s: %w", tmpPath, err)
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("write %s: %w", tmpPath, err)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("sync %s: %w", tmpPath, err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("close %s: %w", tmpPath, err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("replace %s: %w", path, err)
	}
	return nil
}

// maxLoadBytes bounds what load will read: the table is a few hundred rows of
// text, so anything larger is a damaged or foreign file, not a reason to grow.
const maxLoadBytes = 4 << 20

func (r *Recorder) load() error {
	path := r.path
	info, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("read %s: %w", path, err)
	}
	if info.Size() > maxLoadBytes {
		return fmt.Errorf("%s is %d bytes, over the %d byte limit; starting empty",
			path, info.Size(), maxLoadBytes)
	}
	// One read into a buffer the size of the file, then line/tab scanning by
	// index: no scanner buffer, no per-field strings, only the key of each row.
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}

	nowSlot := slotStart(time.Now())
	oldest := nowSlot - int64(Slots-1)*int64(Bucket/time.Second)
	truncated := false
	bad := 0
	for len(data) > 0 {
		var line []byte
		line, data = nextLine(data)
		if len(line) == 0 {
			continue
		}
		if line[0] == '#' {
			if bytes.HasPrefix(line, []byte("#truncated ")) &&
				bytes.Equal(bytes.TrimSpace(line[len("#truncated "):]), []byte("1")) {
				truncated = true
			}
			continue
		}
		_, rest, ok := cut(line, '\t')
		key, rest, okKey := cut(rest, '\t')
		if !ok || !okKey || len(key) == 0 {
			bad++
			continue
		}
		e := newEntry()
		if len(rest) > 0 {
			if need := min(bytes.Count(rest, tab)+1, Slots); cap(e.slots) < need {
				e.slots = make([]slotCount, 0, need)
			}
		}
		for len(rest) > 0 {
			var field []byte
			field, rest, _ = cut(rest, '\t')
			slot, counts, ok := parseSlot(field)
			if !ok || slot < oldest || slot > nowSlot {
				continue
			}
			e.set(slot, counts)
		}
		if len(e.slots) > 0 {
			r.entries[string(key)] = e
		} else {
			releaseEntry(e)
		}
	}
	r.slot = nowSlot
	r.truncated = truncated
	if bad > 0 {
		log.Warnf("dns top: skipped %d malformed entries in %s", bad, path)
	}
	return nil
}

// nextLine splits off one line, dropping a trailing CR.
func nextLine(data []byte) (line, rest []byte) {
	if i := bytes.IndexByte(data, '\n'); i >= 0 {
		line, rest = data[:i], data[i+1:]
	} else {
		line, rest = data, nil
	}
	return bytes.TrimSuffix(line, crlf), rest
}

var crlf = []byte("\r")
var tab = []byte("\t")

// cut splits b at the first sep; ok is false when there is none.
func cut(b []byte, sep byte) (before, after []byte, ok bool) {
	i := bytes.IndexByte(b, sep)
	if i < 0 {
		return b, nil, false
	}
	return b[:i], b[i+1:], true
}

// parseSlot parses "slot:queries:rejected" without allocating.
func parseSlot(b []byte) (int64, Count, bool) {
	slotField, rest, ok := cut(b, ':')
	if !ok {
		return 0, Count{}, false
	}
	queriesField, rejectedField, ok := cut(rest, ':')
	if !ok {
		return 0, Count{}, false
	}
	slot, ok1 := parseInt(slotField)
	queries, ok2 := parseInt(queriesField)
	rejected, ok3 := parseInt(rejectedField)
	if !ok1 || !ok2 || !ok3 {
		return 0, Count{}, false
	}
	return slot, Count{Queries: queries, Rejected: rejected}, true
}

// parseInt is strconv.ParseInt for the small non-negative numbers in the file,
// without building a string.
func parseInt(b []byte) (int64, bool) {
	if len(b) == 0 || len(b) > 18 {
		return 0, false
	}
	var n int64
	for _, c := range b {
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int64(c-'0')
	}
	return n, true
}
