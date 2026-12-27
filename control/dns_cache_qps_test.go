/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"hash/maphash"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/dns"
	"github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/dae/config"
	"github.com/daeuniverse/dae/pkg/config_parser"
	D "github.com/daeuniverse/outbound/dialer"
	dnsmessage "github.com/miekg/dns"
)

func buildTestDnsRouter(t *testing.T, rawCfg string) *dns.Dns {
	t.Helper()
	sections, err := config_parser.Parse(rawCfg)
	if err != nil {
		t.Fatalf("parse config: %v", err)
	}
	conf, err := config.New(sections)
	if err != nil {
		t.Fatalf("config.New: %v", err)
	}
	r, err := dns.New(&conf.Dns, &dns.NewOption{
		UpstreamReadyCallback: func(*dns.Upstream) {},
	}, map[string]uint8{"direct": 0, "block": 1})
	if err != nil {
		t.Fatalf("dns.New: %v", err)
	}
	t.Cleanup(func() { r.Release() })
	return r
}

// TestResponseSelectVerdictCacheAndInvalidation verifies:
//  1. Client-independent ResponseSelect verdicts are cached on *dnsCache.
//  2. TransferResponseCache into a new DnsController (update-dns) invalidates
//     the cached verdict because it is tagged with (routing, fromUpstream).
//  3. When response rules reference client identity (sip/mac), verdict caching
//     is bypassed so different clients receive their own distinct verdicts.
func TestResponseSelectVerdictCacheAndInvalidation(t *testing.T) {
	common.InitMetrics()
	option := &dialer.GlobalOption{CheckOptionsProvider: dialer.NewStaticCheckOptionsProvider(dialer.CheckOptions{UdpCheckDns: []string{"1.1.1.1:53"}, CheckInterval: time.Hour})}
	proxy := &raceStubProxy{}
	d := dialer.NewDialer(proxy, option, &dialer.Property{Property: D.Property{Name: "a"}}, false)
	group := outbound.NewDialerGroup(option, "grp-a", []*dialer.Dialer{d}, []*dialer.Annotation{{}},
		dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed, FixedIndex: 0},
		func(alive bool, networkType *common.NetworkType) {})
	t.Cleanup(func() { group.Close() })

	cfgAccept := `
global {}
routing { fallback: direct }
dns {
  upstream {
    cn_dns: 'udp://223.5.5.5:53'
  }
  routing {
    request { fallback: cn_dns }
    response {
      ip(198.51.100.0/24) -> accept
      fallback: reject
    }
  }
}
`
	cfgReject := `
global {}
routing { fallback: direct }
dns {
  upstream {
    cn_dns: 'udp://223.5.5.5:53'
  }
  routing {
    request { fallback: cn_dns }
    response {
      ip(198.51.100.0/24) -> reject
      fallback: accept
    }
  }
}
`
	router1 := buildTestDnsRouter(t, cfgAccept)
	router2 := buildTestDnsRouter(t, cfgReject)

	newCtrl := func(r *dns.Dns) *DnsController {
		c := &DnsController{
			enableCache:        true,
			dnsCache:           NewCommonDnsCache(),
			requestSelectCache: common.NewShardedTimeWheelCache[HashKey, consts.DnsRequestOutboundIndex](time.Hour, 5*time.Second, hashKeyU64, nil),
			optimisticCache:    true,
			cacheStaleWindow:   time.Hour,
			minSaveTtl:         15 * time.Second,
			dnsCacheHashSeed:   maphash.MakeSeed(),
			routing:            r,
			matchBitmap:        func(string, []uint32) {},
			bestDialerChooser: func(req *dnsRequest, upstream *dns.Upstream, outArg *dialArgument) error {
				outArg.Outbound, outArg.Dialer = group, d
				outArg.networkType = common.NETWORK_UDP4
				return nil
			},
		}
		t.Cleanup(func() {
			if !c.dnsCacheShared.Load() {
				_ = c.dnsCache.Close()
			}
			c.requestSelectCache.Close()
		})
		return c
	}

	c1 := newCtrl(router1)
	const qname = "verdict.example.com"
	key := c1.GetHashKey(qname, uint16(dnsmessage.TypeA), group, d)
	c1.dnsCache.Save(key, raceTestAnswer(t, qname, netip.MustParseAddr("198.51.100.1")), dnsCacheSaveOptions{FixedTtl: 600})
	// Burn IsNew so subsequent hits test the steady-state cached-verdict path.
	if buf, _, _ := c1.dnsCache.Get(key); buf != nil {
		putDnsRespBuf(buf)
	}

	data := raceTestAnswer(t, qname, netip.IPv4Unspecified())
	qi := queryInfo{qname: qname, qtype: uint16(dnsmessage.TypeA)}
	req := ObtainDnsRequest(
		netip.MustParseAddrPort("192.168.1.10:50000"),
		netip.MustParseAddrPort("8.8.8.8:53"),
		&bpfRoutingResult{}, false)
	defer RecycleDnsRequest(req)

	// 1) First query on c1 populates cachedRespVerdict = Accept.
	resp := &dnsResponseData{}
	if err := c1.handleDNSRequest(data, req, qi, resp); err != nil {
		t.Fatalf("c1 first handleDNSRequest: %v", err)
	}
	if resp.rejected {
		t.Fatalf("c1 first query unexpectedly rejected")
	}
	if resp.respData != nil && resp.fromPool {
		putDnsRespBuf(resp.respData)
	}

	entry, ok := c1.dnsCache.cache.Get(key)
	if !ok {
		t.Fatalf("cache entry missing")
	}
	v1 := entry.respVerdict.Load()
	if v1 == nil || v1.routing != router1 || v1.index != consts.DnsResponseOutboundIndex_Accept {
		t.Fatalf("expected cached Accept verdict for router1, got %+v", v1)
	}

	// 2) Second query on c1 hits the cached verdict.
	resp = &dnsResponseData{}
	if err := c1.handleDNSRequest(data, req, qi, resp); err != nil {
		t.Fatalf("c1 second handleDNSRequest: %v", err)
	}
	if resp.rejected {
		t.Fatalf("c1 second query unexpectedly rejected")
	}
	if resp.respData != nil && resp.fromPool {
		putDnsRespBuf(resp.respData)
	}

	// 3) TransferResponseCache into c2 (whose routing rejects 198.51.100.0/24).
	c2 := newCtrl(router2)
	c1.TransferResponseCache(c2)

	resp = &dnsResponseData{}
	if err := c2.handleDNSRequest(data, req, qi, resp); err != nil {
		t.Fatalf("c2 handleDNSRequest after transfer: %v", err)
	}
	if !resp.rejected {
		t.Fatalf("expected c2 to reject after TransferResponseCache, but stale Accept verdict was served")
	}
	if resp.respData != nil && resp.fromPool {
		putDnsRespBuf(resp.respData)
	}
	v2 := entry.respVerdict.Load()
	if v2 == nil || v2.routing != router2 || v2.index != consts.DnsResponseOutboundIndex_Reject {
		t.Fatalf("expected updated Reject verdict for router2, got %+v", v2)
	}

	// 4) Client-dependent response rules (sip) must bypass verdict caching so
	// different clients get distinct verdicts from the same cached answer.
	cfgClientResp := `
global {}
routing { fallback: direct }
dns {
  upstream {
    cn_dns: 'udp://223.5.5.5:53'
  }
  routing {
    request { fallback: cn_dns }
    response {
      sip(192.168.1.99) -> reject
      fallback: accept
    }
  }
}
`
	routerClient := buildTestDnsRouter(t, cfgClientResp)
	if !routerClient.HasClientResponseRules() {
		t.Fatalf("expected HasClientResponseRules() == true for sip() response rule")
	}
	cClient := newCtrl(routerClient)
	keyClient := cClient.GetHashKey(qname, uint16(dnsmessage.TypeA), group, d)
	cClient.dnsCache.Save(keyClient, raceTestAnswer(t, qname, netip.MustParseAddr("198.51.100.1")), dnsCacheSaveOptions{FixedTtl: 600})
	if buf, _, _ := cClient.dnsCache.Get(keyClient); buf != nil {
		putDnsRespBuf(buf)
	}

	reqAllowed := ObtainDnsRequest(netip.MustParseAddrPort("192.168.1.10:50000"), netip.MustParseAddrPort("8.8.8.8:53"), &bpfRoutingResult{}, false)
	defer RecycleDnsRequest(reqAllowed)
	reqBlocked := ObtainDnsRequest(netip.MustParseAddrPort("192.168.1.99:50000"), netip.MustParseAddrPort("8.8.8.8:53"), &bpfRoutingResult{}, false)
	defer RecycleDnsRequest(reqBlocked)

	resp = &dnsResponseData{}
	if err := cClient.handleDNSRequest(data, reqAllowed, qi, resp); err != nil {
		t.Fatalf("cClient allowed: %v", err)
	}
	if resp.rejected {
		t.Fatalf("expected 192.168.1.10 to be accepted")
	}
	if resp.respData != nil && resp.fromPool {
		putDnsRespBuf(resp.respData)
	}

	resp = &dnsResponseData{}
	if err := cClient.handleDNSRequest(data, reqBlocked, qi, resp); err != nil {
		t.Fatalf("cClient blocked: %v", err)
	}
	if !resp.rejected {
		t.Fatalf("expected 192.168.1.99 to be rejected (must not reuse 192.168.1.10 verdict)")
	}
	if resp.respData != nil && resp.fromPool {
		putDnsRespBuf(resp.respData)
	}

	entryClient, ok := cClient.dnsCache.cache.Get(keyClient)
	if !ok {
		t.Fatalf("client cache entry missing")
	}
	if v := entryClient.respVerdict.Load(); v != nil {
		t.Fatalf("expected client-independent verdict to stay empty when HasClientResponseRules() is true, got %+v", v)
	}
	clientVerdicts := entryClient.clientVerdicts.Load()
	if clientVerdicts == nil || len(*clientVerdicts) != 2 {
		t.Fatalf("expected two cached client verdicts, got %v", clientVerdicts)
	}
	var allowedKey, blockedKey respVerdictClientKey
	for key := range *clientVerdicts {
		switch key.srcIP {
		case netip.MustParseAddr("192.168.1.10"):
			allowedKey = key
		case netip.MustParseAddr("192.168.1.99"):
			blockedKey = key
		}
	}
	if allowedKey.fromUpstream == nil || blockedKey.fromUpstream == nil {
		t.Fatalf("client verdict keys must include fromUpstream: allowed=%+v blocked=%+v", allowedKey, blockedKey)
	}
	if v := entryClient.loadClientVerdict(allowedKey); v == nil || v.index != consts.DnsResponseOutboundIndex_Accept {
		t.Fatalf("expected cached Accept verdict for allowed client, got %+v", v)
	}
	if v := entryClient.loadClientVerdict(blockedKey); v == nil || v.index != consts.DnsResponseOutboundIndex_Reject {
		t.Fatalf("expected cached Reject verdict for blocked client, got %+v", v)
	}
}

// TestRaceGroupCacheHitZeroCopyAndOrder verifies that Race Group cache probing
// picks the first fresh entry in config order without consuming IsNew on
// non-winning members, and prefers a later fresh entry over an earlier stale one.
func TestRaceGroupCacheHitZeroCopyAndOrder(t *testing.T) {
	common.InitMetrics()
	option := &dialer.GlobalOption{CheckOptionsProvider: dialer.NewStaticCheckOptionsProvider(dialer.CheckOptions{UdpCheckDns: []string{"1.1.1.1:53"}, CheckInterval: time.Hour})}
	proxy := &raceStubProxy{}
	dA := dialer.NewDialer(proxy, option, &dialer.Property{Property: D.Property{Name: "a"}}, false)
	dB := dialer.NewDialer(proxy, option, &dialer.Property{Property: D.Property{Name: "b"}}, false)
	grpA := outbound.NewDialerGroup(option, "grp-a", []*dialer.Dialer{dA}, []*dialer.Annotation{{}},
		dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed, FixedIndex: 0},
		func(alive bool, networkType *common.NetworkType) {})
	grpB := outbound.NewDialerGroup(option, "grp-b", []*dialer.Dialer{dB}, []*dialer.Annotation{{}},
		dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed, FixedIndex: 0},
		func(alive bool, networkType *common.NetworkType) {})
	t.Cleanup(func() {
		grpA.Close()
		grpB.Close()
	})

	upA := &dns.Upstream{Scheme: "udp", Hostname: "1.1.1.1", Port: 53, Label: "udp://1.1.1.1:53"}
	upB := &dns.Upstream{Scheme: "udp", Hostname: "8.8.8.8", Port: 53, Label: "udp://8.8.8.8:53"}
	groupUp := &dns.Upstream{
		Scheme:    dns.UpstreamScheme_Race,
		Hostname:  "r",
		Label:     "race:r",
		RaceGroup: &dns.RaceGroup{Members: []*dns.Upstream{upA, upB}},
	}

	c := &DnsController{
		enableCache:      true,
		dnsCache:         NewCommonDnsCache(),
		optimisticCache:  true,
		cacheStaleWindow: time.Hour,
		minSaveTtl:       15 * time.Second,
		dnsCacheHashSeed: maphash.MakeSeed(),
		bestDialerChooser: func(req *dnsRequest, upstream *dns.Upstream, outArg *dialArgument) error {
			if upstream == upA {
				outArg.Outbound, outArg.Dialer = grpA, dA
			} else {
				outArg.Outbound, outArg.Dialer = grpB, dB
			}
			outArg.networkType = common.NETWORK_UDP4
			return nil
		},
	}
	t.Cleanup(func() { _ = c.dnsCache.Close() })

	const qname = "race-zero-copy.example.com"
	keyA := c.GetHashKey(qname, uint16(dnsmessage.TypeA), grpA, dA)
	keyB := c.GetHashKey(qname, uint16(dnsmessage.TypeA), grpB, dB)
	c.dnsCache.Save(keyA, raceTestAnswer(t, qname, netip.MustParseAddr("198.51.100.1")), dnsCacheSaveOptions{FixedTtl: 600})
	c.dnsCache.Save(keyB, raceTestAnswer(t, qname, netip.MustParseAddr("198.51.100.2")), dnsCacheSaveOptions{FixedTtl: 600})

	data := raceTestAnswer(t, qname, netip.IPv4Unspecified())
	qi := queryInfo{qname: qname, qtype: uint16(dnsmessage.TypeA)}
	req := &dnsRequest{}
	out := &dialArgument{}
	dnsResp := &dnsResponseData{}

	winner, err := c.forwardDNSRequest(data, req, qi, groupUp, dnsResp, out)
	if err != nil {
		t.Fatalf("forwardDNSRequest(both fresh): %v", err)
	}
	if winner != upA {
		t.Fatalf("winner = %v, want %v", winner, upA)
	}
	if !dnsResp.isNew {
		t.Fatalf("expected winning entry A to report isNew=true on first serve")
	}
	if dnsResp.respData != nil && dnsResp.fromPool {
		putDnsRespBuf(dnsResp.respData)
	}

	// Non-winning member B must NOT have had its IsNew cleared by PeekEntry.
	entryB, ok := c.dnsCache.cache.Get(keyB)
	if !ok {
		t.Fatalf("entryB missing")
	}
	if atomic.LoadInt32(&entryB.IsNew) != 1 {
		t.Fatalf("non-winning member B had IsNew cleared unexpectedly")
	}

	// Expire A (and postpone its refresh so no real dial is spawned); B is still
	// fresh and must supersede stale A.
	entryA, ok := c.dnsCache.cache.Get(keyA)
	if !ok {
		t.Fatalf("entryA missing")
	}
	entryA.FetchedAt = time.Now().Add(-time.Hour)
	now := time.Now()
	stateA, ok := entryA.tryStartRefresh(upA, now)
	if !ok {
		t.Fatal("entryA refresh state should start")
	}
	entryA.postponeRefresh(upA, stateA, now)
	entryA.finishRefresh(upA, stateA, false)

	dnsResp = &dnsResponseData{}
	winner, err = c.forwardDNSRequest(data, req, qi, groupUp, dnsResp, out)
	if err != nil {
		t.Fatalf("forwardDNSRequest(A stale, B fresh): %v", err)
	}
	if winner != upB {
		t.Fatalf("winner = %v, want fresh member %v", winner, upB)
	}
	if !dnsResp.isNew {
		t.Fatalf("expected newly winning member B to report isNew=true")
	}
	if dnsResp.respData != nil && dnsResp.fromPool {
		putDnsRespBuf(dnsResp.respData)
	}
}

// TestAnyfromPoolFastPathAndLazyExpiry verifies that AnyfromPool's lock-free
// fast path and lazy expiry timer:
//  1. Keep an actively Obtain/Recycled entry alive past its TTL.
//  2. Close and evict the entry from both pool and fastPool once idle past TTL.
//  3. Never return a closed Anyfrom under concurrent Obtain/Recycle racing with expiry.
func TestAnyfromPoolFastPathAndLazyExpiry(t *testing.T) {
	const ttl = 60 * time.Millisecond
	addr := netip.MustParseAddrPort("127.0.0.1:5353")

	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	p := NewAnyfromPool()
	af := &Anyfrom{
		UDPConn:  udpConn,
		ttl:      ttl,
		refCount: 0,
	}
	af.sawActivity.Store(true)
	sh := p.shardFor(addr)
	sh.pool[addr] = af
	sh.publishSnapLocked()

	// Keep the entry busy across >2x TTL: lazy timer must re-arm rather than close it.
	deadline := time.Now().Add(ttl * 3)
	for time.Now().Before(deadline) {
		got, err := p.Obtain(addr, ttl)
		if err != nil {
			t.Fatalf("Obtain while active: %v", err)
		}
		if got != af {
			t.Fatalf("expected same Anyfrom instance while active")
		}
		if got.closed.Load() {
			t.Fatalf("Obtain returned closed Anyfrom while active")
		}
		p.Recycle(addr, got)
		time.Sleep(ttl / 4)
	}

	// Now let it sit idle past TTL: lazy timer must evict and close it.
	waitDeadline := time.Now().Add(2 * time.Second)
	for !af.closed.Load() && time.Now().Before(waitDeadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if !af.closed.Load() {
		t.Fatalf("expected Anyfrom to be closed after idle TTL")
	}
	if snap := sh.fastSnap.Load(); snap != nil {
		if _, ok := (*snap)[addr]; ok {
			t.Fatalf("expected expired Anyfrom to be removed from fastSnap")
		}
	}
	sh.mu.RLock()
	_, inPool := sh.pool[addr]
	sh.mu.RUnlock()
	if inPool {
		t.Fatalf("expected expired Anyfrom to be removed from pool")
	}

	// Concurrency/race stress: workers hammer Obtain/Recycle while short-TTL
	// expiry races to close the entry. No worker may ever observe a closed af.
	udpConn2, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP2: %v", err)
	}
	p2 := NewAnyfromPool()
	close(p2.done) // slow-path createAnyfrom returns net.ErrClosed cleanly once expired
	af2 := &Anyfrom{
		UDPConn:  udpConn2,
		ttl:      20 * time.Millisecond,
		refCount: 0,
	}
	af2.sawActivity.Store(true)
	sh2 := p2.shardFor(addr)
	sh2.pool[addr] = af2
	sh2.publishSnapLocked()

	var wg sync.WaitGroup
	var errCount atomic.Int64
	stopAt := time.Now().Add(150 * time.Millisecond)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for time.Now().Before(stopAt) {
				got, err := p2.Obtain(addr, 20*time.Millisecond)
				if err != nil {
					errCount.Add(1)
					return
				}
				if got.closed.Load() {
					t.Errorf("Obtain returned already-closed Anyfrom")
				}
				p2.Recycle(addr, got)
			}
		}()
	}
	wg.Wait()
	// Wait for af2 to expire cleanly so no timer goroutine outlives the test.
	waitDeadline = time.Now().Add(2 * time.Second)
	for !af2.closed.Load() && time.Now().Before(waitDeadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !af2.closed.Load() {
		t.Fatalf("expected af2 to expire after stress workers stopped")
	}
}

func TestDnsRespBufPoolSmallAndLarge(t *testing.T) {
	small := getDnsRespBuf(64)
	if len(small) != 64 || cap(small) != dnsRespSmallCap {
		t.Fatalf("small buf len=%d cap=%d, want len=64 cap=%d", len(small), cap(small), dnsRespSmallCap)
	}
	putDnsRespBuf(small)

	large := getDnsRespBuf(dnsRespSmallCap + 100)
	if len(large) != dnsRespSmallCap+100 || cap(large) == dnsRespSmallCap {
		t.Fatalf("large buf len=%d cap=%d unexpected", len(large), cap(large))
	}
	putDnsRespBuf(large)

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 200 {
				n := 48 + (i % 500)
				b := getDnsRespBuf(n)
				b[0] = byte(i)
				b[n-1] = byte(i)
				putDnsRespBuf(b)
			}
		}()
	}
	wg.Wait()
}

func TestOutboundRedirectTableLockFree(t *testing.T) {
	c := &ControlPlane{
		outboundRedirects: map[consts.OutboundIndex]consts.OutboundIndex{
			3: 5,
		},
	}
	// Fallback before snapshot is published.
	if to, ok := c.lookupOutboundRedirect(3); !ok || to != 5 {
		t.Fatalf("fallback lookup(3) = (%d, %v), want (5, true)", to, ok)
	}
	if _, ok := c.lookupOutboundRedirect(4); ok {
		t.Fatalf("fallback lookup(4) unexpectedly matched")
	}

	// Publish snapshot and verify lock-free reads & updates.
	c.muOutboundRedirects.Lock()
	c.publishOutboundRedirectsLocked()
	c.muOutboundRedirects.Unlock()

	if to, ok := c.lookupOutboundRedirect(3); !ok || to != 5 {
		t.Fatalf("snap lookup(3) = (%d, %v), want (5, true)", to, ok)
	}
	if _, ok := c.lookupOutboundRedirect(4); ok {
		t.Fatalf("snap lookup(4) unexpectedly matched")
	}

	c.muOutboundRedirects.Lock()
	delete(c.outboundRedirects, 3)
	c.outboundRedirects[4] = 2
	c.publishOutboundRedirectsLocked()
	c.muOutboundRedirects.Unlock()

	if _, ok := c.lookupOutboundRedirect(3); ok {
		t.Fatalf("snap lookup(3) still matched after delete")
	}
	if to, ok := c.lookupOutboundRedirect(4); !ok || to != 2 {
		t.Fatalf("snap lookup(4) = (%d, %v), want (2, true)", to, ok)
	}
}
