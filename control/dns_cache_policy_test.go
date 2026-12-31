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
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/common/dnswire"
	"github.com/daeuniverse/dae/common/dnswire/dnstest"
	"github.com/daeuniverse/dae/component/dns"
	"github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/dae/config"
	D "github.com/daeuniverse/outbound/dialer"
)

// cacheEntryRemainingTtl reports how long the time wheel will keep key.
func cacheEntryRemainingTtl(t *testing.T, c *commonDnsCache, key HashKey) time.Duration {
	t.Helper()
	var remaining time.Duration
	found := false
	c.cache.Range(func(k HashKey, _ *dnsCache, ttl time.Duration) bool {
		if k == key {
			remaining, found = ttl, true
			return false
		}
		return true
	})
	if !found {
		t.Fatal("entry not found in the cache")
	}
	return remaining
}

// TestCacheRetentionFollowsRecordTtl pins that an entry is retained for its
// records' lifetime plus the stale window: a still-valid record is never
// evicted early, and a strict entry (no stale window) is dropped at expiry.
func TestCacheRetentionFollowsRecordTtl(t *testing.T) {
	common.InitMetrics()
	c := NewCommonDnsCache()
	t.Cleanup(func() { _ = c.Close() })

	// buildCacheableResponse carries one A record with TTL 300.
	key := HashKey(0xfeed)
	c.Save(key, buildCacheableResponse(t), dnsCacheSaveOptions{StaleWindow: time.Hour})
	// 300s + 1h, rounded up to the wheel's 5s tick.
	if got := cacheEntryRemainingTtl(t, c, key); got < 300*time.Second+time.Hour || got > 300*time.Second+time.Hour+5*time.Second {
		t.Fatalf("retention = %v, want ~1h5m", got)
	}

	strictKey := HashKey(0xfeec)
	c.Save(strictKey, buildCacheableResponse(t), dnsCacheSaveOptions{})
	if got := cacheEntryRemainingTtl(t, c, strictKey); got < 300*time.Second || got > 300*time.Second+5*time.Second {
		t.Fatalf("retention without a stale window = %v, want ~5m", got)
	}

	// min_save_ttl still bounds what is stored.
	shortKey := HashKey(0xfeeb)
	c.Save(shortKey, buildCacheableResponse(t), dnsCacheSaveOptions{MinSaveTtl: time.Hour})
	if _, ok := c.cache.Get(shortKey); ok {
		t.Fatal("answer below min_save_ttl was stored")
	}
}

// TestNoOptimisticCacheSkipsStaleServing pins the strict path: for a name in
// dns.no_optimistic_cache an expired entry is treated as a miss - the query is
// forwarded and no stale answer is served - while other names keep the
// optimistic behaviour.
func TestNoOptimisticCacheSkipsStaleServing(t *testing.T) {
	common.InitMetrics()
	option := &dialer.GlobalOption{CheckOptionsProvider: dialer.NewStaticCheckOptionsProvider(dialer.CheckOptions{UdpCheckDns: []string{"1.1.1.1:53"}, CheckInterval: time.Hour})}
	proxy := &countingStubProxy{}
	d := dialer.NewDialer(proxy, option, &dialer.Property{Property: D.Property{Name: "a"}}, false)
	group := outbound.NewDialerGroup(option, "grp-a", []*dialer.Dialer{d}, []*dialer.Annotation{{}},
		dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed, FixedIndex: 0},
		func(alive bool, networkType *common.NetworkType) {})

	routing, err := dns.New(&config.Dns{
		Upstream:          []config.KeyableString{"up:udp://1.1.1.1:53"},
		NoOptimisticCache: []string{"full:strict.example.com"},
		Routing: config.DnsRouting{
			Request:  config.DnsRequestRouting{Fallback: "asis"},
			Response: config.DnsResponseRouting{Fallback: "accept"},
		},
	}, &dns.NewOption{UpstreamReadyCallback: func(*dns.Upstream) {}}, map[string]uint8{})
	if err != nil {
		t.Fatalf("dns.New: %v", err)
	}

	up := raceTestUpstream("1.1.1.1")
	c := &DnsController{
		enableCache:      true,
		dnsCache:         NewCommonDnsCache(),
		dnsCacheHashSeed: maphash.MakeSeed(),
		routing:          routing,
		optimisticCache:  true,
		cacheStaleWindow: time.Hour,
		minSaveTtl:       15 * time.Second,
		matchBitmap:      func(string, []uint32) {},
		bestDialerChooser: func(req *dnsRequest, upstream *dns.Upstream, outArg *dialArgument) error {
			outArg.Outbound, outArg.Dialer = group, d
			outArg.networkType = common.NETWORK_UDP4
			return nil
		},
	}
	t.Cleanup(func() { _ = c.dnsCache.Close() })

	const strictQ = "strict.example.com."
	if c.allowOptimisticCache(strictQ) {
		t.Fatal("a no_optimistic_cache name must not be optimistic")
	}
	if !c.allowOptimisticCache("other.example.com.") {
		t.Fatal("other names keep the optimistic cache")
	}
	if got := c.staleWindowFor(strictQ); got != 0 {
		t.Fatalf("staleWindowFor(strict) = %v, want 0", got)
	}
	if got := c.staleWindowFor("other.example.com."); got != time.Hour {
		t.Fatalf("staleWindowFor(other) = %v, want 1h", got)
	}

	key := c.GetHashKey(strictQ, dnswire.TypeA, group, d)
	c.dnsCache.Save(key, raceTestAnswer(t, "strict.example.com", netip.MustParseAddr("203.0.113.9")),
		dnsCacheSaveOptions{StaleWindow: time.Hour, MinSaveTtl: 15 * time.Second})
	entry, ok := c.dnsCache.cache.Get(key)
	if !ok {
		t.Fatal("entry missing right after Save")
	}
	// Age the entry past its record TTL.
	entry.setFetchedAt(time.Now().Add(-time.Hour))

	msg := new(dnstest.Msg)
	msg.SetQuestion(strictQ, dnswire.TypeA)
	query, err := msg.Pack()
	if err != nil {
		t.Fatalf("pack: %v", err)
	}
	req := ObtainDnsRequest(
		netip.MustParseAddrPort("192.168.16.129:44081"),
		netip.MustParseAddrPort("8.8.8.8:53"),
		&bpfRoutingResult{}, false)
	defer RecycleDnsRequest(req)

	staleBefore := queriedSeries(t, "dae_dns_cache_lookups_total", "stale")
	qi := queryInfo{qname: strictQ, qtype: dnswire.TypeA}
	if _, err := c.forwardDNSSingle(query, req, qi, up, &dnsResponseData{}, &dialArgument{}); err == nil {
		t.Fatal("expected the forward to fail against the stub dialer")
	}
	if got := proxy.calls.Load(); got == 0 {
		t.Fatal("the strict domain was not forwarded to the upstream")
	}
	if got := queriedSeries(t, "dae_dns_cache_lookups_total", "stale") - staleBefore; got != 0 {
		t.Fatalf("stale answers served for a strict domain: %d", got)
	}
}
