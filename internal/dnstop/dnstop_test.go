// SPDX-License-Identifier: AGPL-3.0-only

package dnstop

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/net/publicsuffix"
)

// nowSlot is half past the current bucket: far enough from a boundary that a
// test run cannot roll over mid-way, and the slot the recorder is on.
func nowSlot() time.Time {
	return time.Unix(slotStart(time.Now())+int64(Bucket/time.Second)/2, 0)
}

func newTestRecorder(t *testing.T) *Recorder {
	t.Helper()
	r, err := newRecorder(t.TempDir())
	if err != nil {
		t.Fatalf("newRecorder: %v", err)
	}
	t.Cleanup(r.Close)
	return r
}

// TestRollup pins the grouping: generated subdomains collapse to their
// registrable domain, reverse lookups get their own row, and names that cannot
// be rolled up stay as they are.
func TestRollup(t *testing.T) {
	cases := []struct{ qname, want string }{
		{"www.example.com.", "example.com"},
		{"a1b2c3.douyin.com", "douyin.com"},
		{"x.y.z.douyin.com.", "douyin.com"},
		{"EXAMPLE.COM", "example.com"},
		{"foo.github.io", "foo.github.io"}, // github.io is a public suffix
		{"localhost", "localhost"},
		{"1.0.0.127.in-addr.arpa", keyReverse},
		{"in-addr.arpa", keyReverse},
		{"b.a.9.8.ip6.arpa", keyReverse},
		{"", keyOther},
	}
	for _, tc := range cases {
		if got := rollupOf(tc.qname); got != tc.want {
			t.Errorf("rollupOf(%q) = %q, want %q", tc.qname, got, tc.want)
		}
	}
}

// TestEffectiveTLDPlusOneMatchesPublicSuffix checks that our zero-alloc helper
// matches publicsuffix.EffectiveTLDPlusOne exactly across normal, suffix, IP,
// single-label, malformed, and .lan inputs.
func TestEffectiveTLDPlusOneMatchesPublicSuffix(t *testing.T) {
	cases := []string{
		"www.example.com",
		"example.com",
		"a.b.co.uk",
		"foo.github.io",
		"com",
		"github.io",
		"localhost",
		"127.0.0.1",
		"::1",
		".example.com",
		"example.com.",
		"a..b.com",
		"v3.gdt.qq.com.lan",
	}
	for _, domain := range cases {
		got := effectiveTLDPlusOne(domain)
		want, err := publicsuffix.EffectiveTLDPlusOne(domain)
		if err != nil {
			if got != "" {
				t.Errorf("effectiveTLDPlusOne(%q) = %q, want \"\" (publicsuffix err: %v)", domain, got, err)
			}
			continue
		}
		if got != want {
			t.Errorf("effectiveTLDPlusOne(%q) = %q, want %q", domain, got, want)
		}
	}
}

// TestRollupBypassAndBounds ensures reverse/empty names never enter r.rollup
// (and stay zero-alloc without caching), and that filling r.rollup triggers
// clear() rather than exceeding rollupCacheMax.
func TestRollupBypassAndBounds(t *testing.T) {
	r := newTestRecorder(t)
	for _, tc := range []struct{ qname, want string }{
		{"1.0.0.127.in-addr.arpa.", keyReverse},
		{"b.a.9.8.ip6.arpa.", keyReverse},
		{"", keyOther},
	} {
		if got := r.keyLocked(tc.qname); got != tc.want {
			t.Fatalf("keyLocked(%q) = %q, want %q", tc.qname, got, tc.want)
		}
	}
	if len(r.rollup) != 0 {
		t.Fatalf("len(r.rollup) = %d after reverse/empty names, want 0", len(r.rollup))
	}
	for _, qname := range []string{"1.0.0.127.in-addr.arpa.", ""} {
		if got := testing.AllocsPerRun(50, func() { _ = r.keyLocked(qname) }); got != 0 {
			t.Fatalf("keyLocked(%q) allocs = %v, want 0", qname, got)
		}
	}

	const extra = 10
	for i := 0; i < rollupCacheMax+extra; i++ {
		_ = r.keyLocked("sub" + itoa(i) + ".example.com.")
	}
	if len(r.rollup) != extra {
		t.Fatalf("len(r.rollup) = %d after %d inserts, want %d", len(r.rollup), rollupCacheMax+extra, extra)
	}
}

// TestRollupMapClearNoGrow pins that rollupCacheMax fits inside a single
// non-growing SwissTable across repeated clear() cycles.
func TestRollupMapClearNoGrow(t *testing.T) {
	keysA := make([]string, rollupCacheMax)
	keysB := make([]string, rollupCacheMax)
	for i := range rollupCacheMax {
		keysA[i] = "a" + itoa(i) + ".example.com."
		keysB[i] = "b" + itoa(i) + ".example.com."
	}
	m := make(map[string]string, rollupCacheMax)
	got := testing.AllocsPerRun(10, func() {
		clear(m)
		for _, k := range keysA {
			m[k] = "example.com"
		}
		clear(m)
		for _, k := range keysB {
			m[k] = "example.com"
		}
	})
	if got != 0 {
		t.Fatalf("rollup map clear/refill allocs = %v, want 0", got)
	}
}

// queueDone / queueReject enqueue one outcome. Tests call drain() (or rely on the
// aggregator) before reading a snapshot.
func (r *Recorder) queueDone(qname string) { r.enqueueDone(qname) }

func (r *Recorder) queueReject(qname string) { r.enqueue(r.rejectQueue, qname) }

// TestObserveGroupsSubdomains checks the end-to-end path: two generated
// subdomains of the same site add up under one row.
func TestObserveGroupsSubdomains(t *testing.T) {
	r := newTestRecorder(t)
	r.queueDone("a1.douyin.com.")
	r.queueDone("b2.douyin.com.")
	r.queueDone("www.example.com.")
	r.drain()

	rep := r.Snapshot(Bucket, 10)
	if len(rep.Domains) != 2 {
		t.Fatalf("domains = %+v, want 2 rows", rep.Domains)
	}
	if rep.Domains[0].Name != "douyin.com" || rep.Domains[0].Queries != 2 {
		t.Fatalf("first row = %+v, want douyin.com with 2 queries", rep.Domains[0])
	}
	if rep.Domains[0].Share < 0.66 || rep.Domains[0].Share > 0.67 {
		t.Fatalf("share = %v, want ~0.667", rep.Domains[0].Share)
	}
}

// TestReverseExcludedFromRanking pins that arpa traffic is counted separately
// and never competes for a row in the ranking.
func TestReverseExcludedFromRanking(t *testing.T) {
	r := newTestRecorder(t)
	for i := 0; i < 5; i++ {
		r.queueDone("1.0.0.127.in-addr.arpa.")
	}
	r.queueDone("example.com.")
	r.drain()

	rep := r.Snapshot(Bucket, 10)
	if len(rep.Domains) != 1 || rep.Domains[0].Name != "example.com" {
		t.Fatalf("domains = %+v, want only example.com", rep.Domains)
	}
	if rep.Reverse.Queries != 5 {
		t.Fatalf("reverse = %+v, want 5", rep.Reverse)
	}
}

// TestWindowSumsSlots covers the hourly window: a query from three hours ago is
// in the 6h report but not in the 1h one, and dropped beyond retention.
func TestWindowSumsSlots(t *testing.T) {
	r := newTestRecorder(t)
	// Slots are aligned to the hour; put one query in each of three slots.
	now := nowSlot().Add(30 * time.Minute)
	// Counts differ per slot so the windows can be told apart: 1 now, 10 one
	// hour ago, 100 two hours ago. apply() takes the time explicitly, which is
	// exactly what the queue cannot do.
	r.apply(repeat("example.com.", 1), false, now)
	r.apply(repeat("example.com.", 10), false, now.Add(-1*time.Hour))
	r.apply(repeat("example.com.", 100), false, now.Add(-2*time.Hour))

	if got := r.Snapshot(time.Hour, 10).Domains[0].Queries; got != 1 {
		t.Fatalf("1h window = %d, want 1", got)
	}
	if got := r.Snapshot(2*time.Hour, 10).Domains[0].Queries; got != 11 {
		t.Fatalf("2h window = %d, want 11", got)
	}
	if got := r.Snapshot(24*time.Hour, 10).Domains[0].Queries; got != 111 {
		t.Fatalf("24h window = %d, want 111", got)
	}

	// Beyond the retention the old slots are gone.
	later := now.Add(25 * time.Hour)
	r.apply([]string{"other.example.net."}, false, later)
	if got := r.Snapshot(24*time.Hour, 10).Domains; len(got) != 1 || got[0].Name != "example.net" {
		t.Fatalf("after 25h = %+v, want only the new name", got)
	}
}

// TestRejectedCountedApart pins that a rejected query is both a query and a
// rejected hit on the domain.
func TestRejectedCountedApart(t *testing.T) {
	r := newTestRecorder(t)
	// One rejected query: it is counted as a query and as a rejected one.
	r.queueReject("ads.example.com.")
	r.drain()

	row := r.Snapshot(Bucket, 10).Domains[0]
	if row.Queries != 1 || row.Rejected != 1 {
		t.Fatalf("row = %+v, want queries=1 rejected=1", row)
	}
}

// TestCapFoldsIntoOther fills the table beyond the limit and checks that the
// least queried domains are folded into the "other" row instead of growing the
// file without bound.
func TestCapFoldsIntoOther(t *testing.T) {
	r := newTestRecorder(t)
	// Enough domains to cross the prune threshold (2x MaxDomains), each as often
	// as its index: the first ones are the ones that must be evicted.
	for i := 0; i < maxDomainsHard+50; i++ {
		// Distinct registrable domains: "d1.com", "d2.com", ... (adding labels
		// under one domain would roll them all into a single row).
		name := "d" + itoa(i) + ".com."
		for n := 0; n <= i; n++ {
			r.queueDone(name)
			// Keep the queue from overflowing while the table is filled.
			if n%256 == 255 {
				r.drain()
			}
		}
		r.drain()
	}
	rep := r.Snapshot(Bucket, MaxDomains)
	if !rep.Truncated {
		t.Fatal("truncated = false, want true")
	}
	if len(rep.Domains) != MaxDomains {
		t.Fatalf("rows = %d, want %d", len(rep.Domains), MaxDomains)
	}
	if rep.Evicted.Queries == 0 {
		t.Fatal("evicted = 0, want the folded counts")
	}
	// The most queried domain survives; the least queried one is gone.
	if rep.Domains[0].Name != "d1049.com" {
		t.Fatalf("top row = %q, want d1049.com", rep.Domains[0].Name)
	}
	for _, d := range rep.Domains {
		if d.Name == "d0.com" {
			t.Fatal("least queried domain should have been folded")
		}
	}
}

// TestFileRoundTrip flushes the table, starts a fresh recorder on the same
// directory and expects the same ranking back.
func TestFileRoundTrip(t *testing.T) {
	dir := t.TempDir()
	r, err := newRecorder(dir)
	if err != nil {
		t.Fatalf("newRecorder: %v", err)
	}
	for i := 0; i < 3; i++ {
		r.queueDone("a.douyin.com.")
	}
	r.queueReject("a.douyin.com.")
	for i := 0; i < 2; i++ {
		r.queueDone("www.example.com.")
	}
	for i := 0; i < 4; i++ {
		r.queueDone("1.0.0.127.in-addr.arpa.")
	}
	r.drain()
	if err := r.flush(); err != nil {
		t.Fatalf("flush: %v", err)
	}
	r.Close()

	data, err := os.ReadFile(filepath.Join(dir, fileName))
	if err != nil {
		t.Fatalf("read file: %v", err)
	}
	for _, want := range []string{formatHead, "q\tdouyin.com\t", "s\tarpa\t"} {
		if !strings.Contains(string(data), want) {
			t.Fatalf("file is missing %q:\n%s", want, data)
		}
	}

	r2, err := newRecorder(dir)
	if err != nil {
		t.Fatalf("newRecorder: %v", err)
	}
	t.Cleanup(r2.Close)
	rep := r2.Snapshot(Bucket, 10)
	if len(rep.Domains) != 2 {
		t.Fatalf("domains = %+v, want 2", rep.Domains)
	}
	// 3 answered + 1 rejected: a rejected name is still a query (4), one of
	// which was blocked.
	if rep.Domains[0].Name != "douyin.com" || rep.Domains[0].Queries != 4 || rep.Domains[0].Rejected != 1 {
		t.Fatalf("top row after reload = %+v", rep.Domains[0])
	}
	if rep.Reverse.Queries != 4 {
		t.Fatalf("reverse after reload = %+v", rep.Reverse)
	}
}

// TestCorruptFileDoesNotBlockStart pins the failure mode: a damaged table is
// skipped (with a warning) instead of keeping the daemon from starting.
func TestCorruptFileDoesNotBlockStart(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, fileName),
		[]byte("garbage\nq\texample.com\tnot-a-slot\nq\tok.com\t"+itoa64(slotStart(nowSlot()))+":2:0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := newRecorder(dir)
	if err != nil {
		t.Fatalf("newRecorder: %v", err)
	}
	t.Cleanup(r.Close)
	rep := r.Snapshot(Bucket, 10)
	if len(rep.Domains) != 1 || rep.Domains[0].Name != "ok.com" {
		t.Fatalf("domains = %+v, want only the valid row", rep.Domains)
	}
}

func itoa(i int) string { return strconv.Itoa(i) }

func itoa64(i int64) string { return strconv.FormatInt(i, 10) }

// TestAggregatorConsumesQueue covers the goroutine path: Start installs the
// recorder, the DNS side only enqueues, and the table catches up on its own.
func TestAggregatorConsumesQueue(t *testing.T) {
	dir := t.TempDir()
	prev := Default()
	r, err := Start(dir)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() {
		r.Close()
		current.Store(prev)
	})

	const n = 50
	for i := 0; i < n; i++ {
		ObserveDone("a1.douyin.com.")
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		rep := r.Snapshot(Bucket, 10)
		if len(rep.Domains) == 1 && rep.Domains[0].Queries == n {
			if rep.Dropped != 0 {
				t.Fatalf("dropped = %d, want 0", rep.Dropped)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("aggregator did not catch up: %+v", rep)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestQueueOverflowIsCounted pins the failure mode: a full queue drops events
// and counts them instead of blocking the caller.
func TestQueueOverflowIsCounted(t *testing.T) {
	r, err := newRecorder(t.TempDir())
	if err != nil {
		t.Fatalf("newRecorder: %v", err)
	}
	t.Cleanup(r.Close)
	for i := 0; i < doneBuffer+10; i++ {
		r.queueDone("spam.example.com.")
	}
	rep := r.Snapshot(Bucket, 10)
	if rep.Dropped < 10 {
		t.Fatalf("dropped = %d, want >= 10", rep.Dropped)
	}
}

func repeat(name string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = name
	}
	return out
}

// TestHotPathsDoNotAllocate pins the allocation budget of the two paths that run
// repeatedly: folding a batch into the table and serializing it for the disk.
// The disk call itself (os.CreateTemp/rename) still allocates a handful of
// objects, but once a minute that is irrelevant.
func TestHotPathsDoNotAllocate(t *testing.T) {
	r := newTestRecorder(t)
	base := nowSlot()
	names := make([]string, batchSize)
	for i := range names {
		names[i] = "d" + itoa(i) + ".com."
	}
	r.apply(names, false, base) // warm: rows exist, maps sized

	if got := testing.AllocsPerRun(50, func() { r.apply(names, false, base) }); got != 0 {
		t.Fatalf("apply allocs = %v, want 0", got)
	}

	r.mu.RLock()
	r.enc = r.encodeLocked(r.enc[:0]) // warm: buffer and scratch sized
	r.mu.RUnlock()
	if got := testing.AllocsPerRun(50, func() {
		r.mu.RLock()
		r.enc = r.encodeLocked(r.enc[:0])
		r.mu.RUnlock()
	}); got != 0 {
		t.Fatalf("encode allocs = %v, want 0", got)
	}

	special := []string{"1.0.0.127.in-addr.arpa.", "localhost."}
	r.apply(special, false, base)
	if got := testing.AllocsPerRun(50, func() { r.apply(special, false, base) }); got != 0 {
		t.Fatalf("apply(special) allocs = %v, want 0", got)
	}
}

// TestCountLockedClonesKey ensures inserting a new row clones the map key so
// short eTLD+1 keys do not pin longer subdomain backing buffers.
func TestCountLockedClonesKey(t *testing.T) {
	r := newTestRecorder(t)
	full := strings.Repeat("sub.", 16) + "example.com"
	key := rollupOf(full)
	r.countLocked(key, slotStart(nowSlot()), 1, 0)

	var stored string
	for k := range r.entries {
		stored = k
	}
	if stored != "example.com" {
		t.Fatalf("stored key = %q, want example.com", stored)
	}
	fullStart := uintptr(unsafe.Pointer(unsafe.StringData(full)))
	fullEnd := fullStart + uintptr(len(full))
	storedPtr := uintptr(unsafe.Pointer(unsafe.StringData(stored)))
	if storedPtr >= fullStart && storedPtr < fullEnd {
		t.Fatalf("stored key shares backing buffer with qname")
	}
}

// TestLoadPreSizesSlots checks that loading a full Slots-bucket row does not
// over-allocate past Slots.
func TestLoadPreSizesSlots(t *testing.T) {
	dir := t.TempDir()
	now := slotStart(nowSlot())
	bucketSec := int64(Bucket / time.Second)
	var b strings.Builder
	b.WriteString(formatHead + "\n")
	b.WriteString("q\texample.com")
	for i := Slots - 1; i >= 0; i-- {
		b.WriteByte('\t')
		b.WriteString(itoa64(now - int64(i)*bucketSec))
		b.WriteString(":1:0")
	}
	b.WriteByte('\n')
	if err := os.WriteFile(filepath.Join(dir, fileName), []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := newRecorder(dir)
	if err != nil {
		t.Fatalf("newRecorder: %v", err)
	}
	t.Cleanup(r.Close)
	e := r.entries["example.com"]
	if e == nil {
		t.Fatal("example.com not loaded")
	}
	if len(e.slots) != Slots || cap(e.slots) != Slots {
		t.Fatalf("loaded slots len=%d cap=%d, want len=%d cap=%d", len(e.slots), cap(e.slots), Slots, Slots)
	}
}

// TestSnapshotRecyclesDomains pins the pooled ranking slice: one request in and
// out must not allocate once the pool is warm, and Release must leave nothing
// behind.
func TestSnapshotRecyclesDomains(t *testing.T) {
	r := newTestRecorder(t)
	base := nowSlot()
	for i := 0; i < 100; i++ {
		r.apply([]string{"d" + itoa(i) + ".com."}, false, base)
	}
	// Warm the pool.
	warm := r.Snapshot(Bucket, 20)
	warm.Release()

	if got := testing.AllocsPerRun(20, func() {
		rep := r.Snapshot(Bucket, 20)
		rep.Release()
	}); got != 0 {
		t.Fatalf("Snapshot+Release allocs = %v, want 0", got)
	}

	rep := r.Snapshot(Bucket, 5)
	if len(rep.Domains) != 5 {
		t.Fatalf("rows = %d, want 5", len(rep.Domains))
	}
	rep.Release()
	if rep.Domains != nil {
		t.Fatalf("Release left %d rows behind", len(rep.Domains))
	}
	rep.Release() // must be harmless
}
