/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"hash/maphash"
	"net/netip"
	"testing"
	"time"

	"github.com/daeuniverse/dae/common"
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
	oldSeed := oldC.dnsCacheHashSeed

	oldC.TransferResponseCache(next)

	if next.dnsCache != oldC.dnsCache {
		t.Fatal("cache object was not handed over")
	}
	if next.dnsCacheHashSeed != oldSeed {
		t.Fatal("hash seed must move with the cache, otherwise every key misses")
	}
	if !oldC.dnsCacheShared {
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
	next.dnsCacheShared = false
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
