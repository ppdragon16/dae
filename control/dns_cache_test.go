/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"hash/maphash"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/component/dns"
	"github.com/daeuniverse/outbound/pool"
	dnsmessage "github.com/miekg/dns"
)

// buildCacheableResponse packs a minimal DNS response with one A record so
// Save accepts it (anCount > 0, TTL >= minSaveTtl).
func buildCacheableResponse(t *testing.T) []byte {
	t.Helper()
	msg := &dnsmessage.Msg{}
	msg.SetQuestion("backoff.example.com.", dnsmessage.TypeA)
	rr, err := dnsmessage.NewRR("backoff.example.com. 300 IN A 203.0.113.1")
	if err != nil {
		t.Fatalf("NewRR: %v", err)
	}
	msg.Answer = []dnsmessage.RR{rr}
	data, err := msg.Pack()
	if err != nil {
		t.Fatalf("Pack: %v", err)
	}
	return data
}

func TestDnsCacheRefreshBackoff(t *testing.T) {
	common.InitMetrics()
	c := NewCommonDnsCache()
	defer func() { _ = c.Close() }()

	key := HashKey(1)
	c.Save(key, buildCacheableResponse(t), dnsCacheSaveOptions{})

	t0 := time.Now()

	// First failure: backoff window is exactly dnsRefreshBackoffInitial.
	c.PostponeRefresh(key, t0)
	if !c.RefreshDelayed(key, t0.Add(dnsRefreshBackoffInitial-time.Second)) {
		t.Fatalf("entry should be delayed just after the first failure")
	}
	if c.RefreshDelayed(key, t0.Add(dnsRefreshBackoffInitial+time.Second)) {
		t.Fatalf("entry should be refreshable again after the initial window")
	}

	// Second failure doubles the window.
	t1 := t0.Add(dnsRefreshBackoffInitial + time.Second)
	c.PostponeRefresh(key, t1)
	if !c.RefreshDelayed(key, t1.Add(dnsRefreshBackoffInitial*2-time.Second)) {
		t.Fatalf("entry should be delayed for the doubled window")
	}
	if c.RefreshDelayed(key, t1.Add(dnsRefreshBackoffInitial*2+time.Second)) {
		t.Fatalf("entry should be refreshable again after the doubled window")
	}

	// Repeated failures cap at dnsRefreshBackoffMax.
	last := t1
	for range 20 {
		last = last.Add(time.Minute)
		c.PostponeRefresh(key, last)
	}
	if !c.RefreshDelayed(key, last.Add(dnsRefreshBackoffMax-time.Second)) {
		t.Fatalf("entry should be delayed up to the cap")
	}
	if c.RefreshDelayed(key, last.Add(dnsRefreshBackoffMax+time.Second)) {
		t.Fatalf("entry should be refreshable again after the cap")
	}

	// A successful Save replaces the entry and clears the backoff with it.
	c.Save(key, buildCacheableResponse(t), dnsCacheSaveOptions{})
	if c.RefreshDelayed(key, last.Add(time.Second)) {
		t.Fatalf("a freshly saved entry must not be delayed")
	}

	// Unknown keys are never delayed.
	if c.RefreshDelayed(HashKey(999), time.Now()) {
		t.Fatalf("unknown key must not be delayed")
	}
}

func TestDnsCacheRefreshInFlight(t *testing.T) {
	e := &dnsCache{}
	upA := &dns.Upstream{}
	upB := &dns.Upstream{}
	now := time.Now()
	stateA, ok := e.tryStartRefresh(upA, now)
	if !ok {
		t.Fatal("first refresh should start")
	}
	if _, ok := e.tryStartRefresh(upA, now); ok {
		t.Fatal("a concurrent refresh for the same upstream must be suppressed")
	}
	e.postponeRefresh(upA, stateA, now)
	e.finishRefresh(upA, stateA, false)
	if _, ok := e.tryStartRefresh(upA, now); ok {
		t.Fatal("a backoff window must suppress a new refresh for that upstream")
	}
	// A shared cache entry can be refreshed by a different race-group member;
	// A's in-flight/backoff state must not suppress B.
	stateB, ok := e.tryStartRefresh(upB, now)
	if !ok {
		t.Fatal("a different upstream must not be blocked by A's backoff")
	}
	e.finishRefresh(upB, stateB, true)
	if _, ok := e.tryStartRefresh(upB, now); !ok {
		t.Fatal("B must be able to refresh again independently of A's backoff")
	}
}

func TestDnsCacheRefreshAsIsStableIdentity(t *testing.T) {
	e := &dnsCache{}
	now := time.Now()
	mk := func(ip string) *dns.Upstream {
		u := &dns.Upstream{IsAsIs: true, Port: 53}
		u.Ip4 = netip.MustParseAddr(ip)
		return u
	}
	a1 := mk("8.8.8.8")
	a2 := mk("8.8.8.8") // distinct pointer, same client-chosen resolver
	b := mk("1.1.1.1")
	stateA, ok := e.tryStartRefresh(a1, now)
	if !ok {
		t.Fatal("first AsIs refresh should start")
	}
	if _, ok := e.tryStartRefresh(a2, now); ok {
		t.Fatal("same AsIs address/port must share in-flight dedup across queries")
	}
	stateB, ok := e.tryStartRefresh(b, now)
	if !ok {
		t.Fatal("a different AsIs address must have its own refresh state")
	}
	e.postponeRefresh(a1, stateA, now)
	e.finishRefresh(a1, stateA, false)
	e.finishRefresh(b, stateB, true)
	if _, ok := e.tryStartRefresh(a2, now); ok {
		t.Fatal("same AsIs address/port must share failure backoff")
	}
	if _, ok := e.tryStartRefresh(b, now); !ok {
		t.Fatal("a different AsIs address must not inherit another's backoff")
	}
}

// TestTransferResponseCacheKeepsAnswers pins what update-dns relies on: the
// response cache (and the hash seed its keys are built with) moves to the new
// controller, and closing the old controller must not close the shared cache.
func TestTransferResponseCacheKeepsAnswers(t *testing.T) {
	common.InitMetrics()

	oldC := &DnsController{
		dnsCache:         NewCommonDnsCache(),
		optimisticCache:  true,
		cacheStaleWindow: time.Hour,
		minSaveTtl:       15 * time.Second,
		dnsCacheHashSeed: maphash.MakeSeed(),
	}
	next := &DnsController{
		dnsCache:         NewCommonDnsCache(),
		optimisticCache:  true,
		cacheStaleWindow: time.Hour,
		minSaveTtl:       15 * time.Second,
		dnsCacheHashSeed: maphash.MakeSeed(),
	}
	key := HashKey(42)
	oldC.dnsCache.Save(key, buildCacheableResponse(t), dnsCacheSaveOptions{})
	entry, ok := oldC.dnsCache.cache.Get(key)
	if !ok {
		t.Fatal("cache entry missing")
	}
	oldRouting := &dns.Dns{}
	oldUpstream := &dns.Upstream{}
	entry.respVerdict.Store(&cachedRespVerdict{routing: oldRouting, fromUpstream: oldUpstream})
	entry.storeClientVerdict(respVerdictClientKey{fromUpstream: oldUpstream}, &cachedRespVerdict{routing: oldRouting, fromUpstream: oldUpstream})
	oldState, ok := entry.tryStartRefresh(oldUpstream, time.Now())
	if !ok {
		t.Fatal("test refresh state should start")
	}
	oldSeed := oldC.dnsCacheHashSeed

	oldC.TransferResponseCache(next)
	if entry.respVerdict.Load() != nil || entry.clientVerdicts.Load() != nil {
		t.Fatal("routing verdicts must be cleared when the response cache is transferred")
	}
	if entry.refreshStates != nil {
		t.Fatal("refresh states must be cleared when the response cache is transferred")
	}
	// A late failure from the retired controller must not recreate an entry
	// that would pin the old upstream pointer.
	entry.postponeRefresh(oldUpstream, oldState, time.Now())
	if entry.refreshStates != nil {
		t.Fatal("late refresh failure recreated handed-off refresh state")
	}

	if next.dnsCache != oldC.dnsCache {
		t.Fatal("cache object was not handed over")
	}
	if next.dnsCacheHashSeed != oldSeed {
		t.Fatal("hash seed must move with the cache, otherwise every key misses")
	}
	if !oldC.dnsCacheShared.Load() {
		t.Fatal("source controller should mark the cache as shared")
	}

	// Closing the source must leave the shared cache usable for the successor.
	if err := oldC.Close(); err != nil {
		t.Fatalf("close source: %v", err)
	}
	resp, _, _ := next.dnsCache.Get(key)
	if resp == nil {
		t.Fatal("entry disappeared after the old controller closed")
	}

	// And the successor closes it for real.
	next.dnsCacheShared.Store(false)
	if err := next.Close(); err != nil {
		t.Fatalf("close successor: %v", err)
	}
}

// TestTransferResponseCacheNilIsSafe pins the no-cache cases (a controller that
// never had one, and a nil receiver) rather than panicking on update-dns.
func TestTransferResponseCacheNilIsSafe(t *testing.T) {
	var nilC *DnsController
	src := &DnsController{}
	dst := &DnsController{}
	nilC.TransferResponseCache(dst)
	src.TransferResponseCache(dst)
	src.TransferResponseCache(nil)
	if dst.dnsCache != nil {
		t.Fatal("nothing to transfer, nothing should be set")
	}
}

// TestCacheStoresSVCBOnlyAnswer pins that answers without A/AAAA records
// (HTTPS/SVCB, TXT, MX, ...) are cached now that the entry lifetime comes from
// every answer RR: previously maxTTL was taken from A/AAAA alone, so such
// answers were never stored and every query went upstream.
func TestCacheStoresSVCBOnlyAnswer(t *testing.T) {
	c := NewCommonDnsCache()
	key := HashKey(0x5ecb)
	data := packSVCBAnswer(t, "www.example.com", dnsmessage.TypeHTTPS, 300,
		[]string{"10.1.2.3"}, nil)
	c.Save(key, data, dnsCacheSaveOptions{})

	got, expired, _ := c.Get(key)
	if got == nil {
		t.Fatalf("HTTPS answer was not cached")
	}
	if expired {
		t.Fatalf("fresh entry reported expired")
	}
	if !c.Fresh(key, time.Now()) {
		t.Fatalf("Fresh() = false for a fresh HTTPS entry")
	}
	ips, _ := dnsAnswers(got)
	if len(ips) != 1 || ips[0] != netip.MustParseAddr("10.1.2.3") {
		t.Fatalf("cached answer lost its hint: %v", ips)
	}

	// Still bounded below by minSaveTtl: an answer with a tiny TTL is skipped.
	short := packSVCBAnswer(t, "www.example.com", dnsmessage.TypeHTTPS, 5, nil, nil)
	shortKey := HashKey(0x5ecc)
	c.Save(shortKey, short, dnsCacheSaveOptions{})
	if got, _, _ := c.Get(shortKey); got != nil {
		t.Fatalf("answer with a sub-minimum TTL was cached")
	}
}

// TestCacheAgesEveryRecordInACNAMEChain pins what a CDN answer such as
// captive.apple.com goes through: the chain is stored whole, every record's TTL
// (CNAMEs included) is aged independently on serve, retention follows the
// longest TTL while freshness follows the shortest.
func TestCacheAgesEveryRecordInACNAMEChain(t *testing.T) {
	common.InitMetrics()
	c := NewCommonDnsCache()
	t.Cleanup(func() { _ = c.Close() })

	msg := &dnsmessage.Msg{MsgHdr: dnsmessage.MsgHdr{Response: true, Rcode: dnsmessage.RcodeSuccess, RecursionDesired: true}}
	msg.SetQuestion("captive.apple.com.", dnsmessage.TypeA)
	hdr := func(name string, rtype uint16, ttl uint32) dnsmessage.RR_Header {
		return dnsmessage.RR_Header{Name: name, Rrtype: rtype, Class: dnsmessage.ClassINET, Ttl: ttl}
	}
	addCNAME := func(name, target string, ttl uint32) {
		msg.Answer = append(msg.Answer, &dnsmessage.CNAME{
			Hdr:    hdr(name, dnsmessage.TypeCNAME, ttl),
			Target: target,
		})
	}
	addA := func(name, ip string, ttl uint32) {
		msg.Answer = append(msg.Answer, &dnsmessage.A{
			Hdr: hdr(name, dnsmessage.TypeA, ttl),
			A:   net.ParseIP(ip).To4(),
		})
	}
	addCNAME("captive.apple.com.", "captive.g.aaplimg.com.", 566)
	addCNAME("captive.g.aaplimg.com.", "captive.apple.com.download.ks-cdn.com.", 52)
	addCNAME("captive.apple.com.download.ks-cdn.com.", "k128-mzstatic.gslb.ksyuncdn.com.", 53)
	addCNAME("k128-mzstatic.gslb.ksyuncdn.com.", "k128-mzstatic-yebinnet.gslb.yebinnet.com.", 17)
	for _, ip := range []string{
		"125.39.194.41", "125.39.194.63", "125.39.194.10", "125.39.113.129", "125.39.194.65",
	} {
		addA("k128-mzstatic-yebinnet.gslb.yebinnet.com.", ip, 113)
	}
	data, err := msg.Pack()
	if err != nil {
		t.Fatalf("pack: %v", err)
	}

	key := HashKey(0xc0ffee)
	c.Save(key, data, dnsCacheSaveOptions{StaleWindow: time.Hour, MinSaveTtl: 15 * time.Second})
	entry, ok := c.cache.Get(key)
	if !ok {
		t.Fatal("the CNAME chain was not cached")
	}
	if got := len(entry.TTLOffsets); got != 9 {
		t.Fatalf("%d ttl offsets, want 9 (4 CNAMEs + 5 A)", got)
	}
	// Retention follows the longest TTL (566s), not the shortest.
	if got := cacheEntryRemainingTtl(t, c, key); got < 566*time.Second+time.Hour || got > 566*time.Second+time.Hour+5*time.Second {
		t.Fatalf("retention = %v, want ~566s+1h", got)
	}

	// Age the entry by 100s: each record loses its own elapsed seconds, and the
	// ones whose remaining TTL would go negative are clamped to 5s.
	entry.FetchedAt = time.Now().Add(-100 * time.Second)
	resp, expired, _ := c.Get(key)
	if resp == nil {
		t.Fatal("no answer from the cache")
	}
	defer pool.PutBuffer(resp)
	if !expired {
		t.Fatal("entry should be expired after ageing past the shortest TTL")
	}
	if c.Fresh(key, time.Now()) {
		t.Fatal("Fresh must be false once the shortest record TTL is used up")
	}
	var got dnsmessage.Msg
	if err := got.Unpack(resp); err != nil {
		t.Fatalf("unpack: %v", err)
	}
	want := []uint32{466, 5, 5, 5, 13, 13, 13, 13, 13}
	if len(got.Answer) != len(want) {
		t.Fatalf("%d answers, want %d", len(got.Answer), len(want))
	}
	for i, rr := range got.Answer {
		if ttl := rr.Header().Ttl; ttl != want[i] {
			t.Errorf("answer %d (%v) ttl = %d, want %d", i, rr.Header().Name, ttl, want[i])
		}
	}
}

func TestClientVerdictKeyIncludesFromUpstream(t *testing.T) {
	entry := &dnsCache{}
	routing := &dns.Dns{}
	upA := &dns.Upstream{}
	upB := &dns.Upstream{}
	keyA := respVerdictClientKey{srcIP: netip.MustParseAddr("192.0.2.1"), fromUpstream: upA}
	keyB := respVerdictClientKey{srcIP: netip.MustParseAddr("192.0.2.1"), fromUpstream: upB}
	verdictA := &cachedRespVerdict{routing: routing, fromUpstream: upA}
	verdictB := &cachedRespVerdict{routing: routing, fromUpstream: upB}
	entry.storeClientVerdict(keyA, verdictA)
	entry.storeClientVerdict(keyB, verdictB)
	if got := entry.loadClientVerdict(keyA); got != verdictA {
		t.Fatalf("verdict for upstream A was overwritten: %+v", got)
	}
	if got := entry.loadClientVerdict(keyB); got != verdictB {
		t.Fatalf("verdict for upstream B missing: %+v", got)
	}
}

func TestClientVerdictPrunesStaleRoutingEntries(t *testing.T) {
	entry := &dnsCache{}
	oldRouting := &dns.Dns{}
	upstream := &dns.Upstream{}
	for i := range maxClientVerdicts {
		key := respVerdictClientKey{mac: [6]byte{byte(i)}, fromUpstream: upstream}
		entry.storeClientVerdict(key, &cachedRespVerdict{routing: oldRouting, fromUpstream: upstream})
	}
	if got := len(*entry.clientVerdicts.Load()); got != maxClientVerdicts {
		t.Fatalf("filled client verdicts = %d, want %d", got, maxClientVerdicts)
	}
	newRouting := &dns.Dns{}
	newKey := respVerdictClientKey{mac: [6]byte{0xff}, fromUpstream: upstream}
	entry.storeClientVerdict(newKey, &cachedRespVerdict{routing: newRouting, fromUpstream: upstream})
	m := entry.clientVerdicts.Load()
	if m == nil || len(*m) != 1 {
		t.Fatalf("stale routing entries were not pruned: %v", m)
	}
	if (*m)[newKey] == nil {
		t.Fatal("new-routing verdict was not stored after pruning")
	}
}

func TestDnsCacheRefreshStaleTokenIgnored(t *testing.T) {
	e := &dnsCache{}
	up := &dns.Upstream{}
	now := time.Now()
	oldState, ok := e.tryStartRefresh(up, now)
	if !ok {
		t.Fatal("old refresh should start")
	}
	e.clearRefreshStates()
	newState, ok := e.tryStartRefresh(up, now)
	if !ok {
		t.Fatal("new refresh should start after handoff clear")
	}
	// Old success must not release or delete the new generation's state.
	e.finishRefresh(up, oldState, true)
	key := refreshKeyForUpstream(up)
	if got := e.refreshStates[key]; got != newState || !newState.inFlight {
		t.Fatalf("old finish touched new refresh state: got=%+v new=%+v", got, newState)
	}
	// Old failure must not apply its backoff to the new generation.
	e.postponeRefresh(up, oldState, now)
	if newState.delay != 0 || newState.notBefore != 0 {
		t.Fatalf("old failure polluted new refresh state: %+v", newState)
	}
	// New generation's own failure is still recorded normally.
	e.postponeRefresh(up, newState, now)
	e.finishRefresh(up, newState, false)
	if newState.delay == 0 || e.refreshStates[key] != newState {
		t.Fatalf("new refresh failure not retained: %+v", newState)
	}
}
