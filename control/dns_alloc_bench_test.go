/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.us>
 */

package control

import (
	"hash/maphash"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/daeuniverse/dae/common/dnswire"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/dns"
	"github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/dae/config"
	"github.com/daeuniverse/dae/pkg/config_parser"
	D "github.com/daeuniverse/outbound/dialer"
)

// BenchmarkDNSRequestSingleCacheHit pins the per-query cost of the steady state
// most deployments are in: one upstream (no race group) serving a fresh cache
// entry. Nothing here dials, so the numbers are the request phase plus the
// cache-read copy.
func BenchmarkDNSRequestSingleCacheHit(b *testing.B) {
	common.InitMetrics()
	option := &dialer.GlobalOption{CheckOptionsProvider: dialer.NewStaticCheckOptionsProvider(dialer.CheckOptions{UdpCheckDns: []string{"1.1.1.1:53"}, CheckInterval: time.Hour})}
	proxy := &raceStubProxy{}
	d := dialer.NewDialer(proxy, option, &dialer.Property{Property: D.Property{Name: "a"}}, false)
	group := outbound.NewDialerGroup(option, "grp-a", []*dialer.Dialer{d}, []*dialer.Annotation{{}},
		dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed, FixedIndex: 0},
		func(alive bool, networkType *common.NetworkType) {})
	up := raceTestUpstream("1.1.1.1")
	c := &DnsController{
		enableCache:      true,
		dnsCache:         NewCommonDnsCache(),
		optimisticCache:  true,
		cacheStaleWindow: time.Hour,
		minSaveTtl:       15 * time.Second,
		dnsCacheHashSeed: maphash.MakeSeed(),
		routing:          &dns.Dns{},
		matchBitmap:      func(string, []uint32) {},
		bestDialerChooser: func(req *dnsRequest, upstream *dns.Upstream, outArg *dialArgument) error {
			outArg.Outbound, outArg.Dialer = group, d
			outArg.networkType = common.NETWORK_UDP4
			return nil
		},
	}
	const qname = "bench.example.com"
	key := c.GetHashKey(qname, uint16(dnswire.TypeA), group, d)
	c.dnsCache.Save(key, raceTestAnswer(b, qname, netip.MustParseAddr("198.51.100.1")), dnsCacheSaveOptions{FixedTtl: 600})
	// Consume IsNew so the eBPF epilogue stays out of the measurement.
	c.dnsCache.Get(key)

	req := ObtainDnsRequest(
		netip.MustParseAddrPort("192.168.16.129:44081"),
		netip.MustParseAddrPort("8.8.8.8:53"),
		&bpfRoutingResult{}, false)
	defer RecycleDnsRequest(req)
	data := raceTestAnswer(b, qname, netip.IPv4Unspecified())
	qi := queryInfo{qname: qname, qtype: uint16(dnswire.TypeA)}

	dnsResp := &dnsResponseData{}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := c.handleDNSRequestByUpstream(data, req, qi, up, dnsResp); err != nil {
			b.Fatal(err)
		}
		// Handle recycles the response buffer once it has written it back to
		// the client; without that the pool drains and every iteration pays a
		// buffer allocation that production does not.
		if dnsResp.respData != nil && dnsResp.fromPool {
			putDnsRespBuf(dnsResp.respData)
		}
		*dnsResp = dnsResponseData{}
	}
}

// BenchmarkDNSRequestRaceGroupCacheHit pins the per-query cost of a race group
// whose first member holds a fresh cache entry: no dialing and no goroutines,
// just the candidate setup and the probe.
func BenchmarkDNSRequestRaceGroupCacheHit(b *testing.B) {
	common.InitMetrics()
	option := &dialer.GlobalOption{CheckOptionsProvider: dialer.NewStaticCheckOptionsProvider(dialer.CheckOptions{UdpCheckDns: []string{"1.1.1.1:53"}, CheckInterval: time.Hour})}
	proxy := &raceStubProxy{}
	dA := dialer.NewDialer(proxy, option, &dialer.Property{Property: D.Property{Name: "a"}}, false)
	dB := dialer.NewDialer(proxy, option, &dialer.Property{Property: D.Property{Name: "b"}}, false)
	newGroup := func(name string, d *dialer.Dialer) *outbound.DialerGroup {
		return outbound.NewDialerGroup(option, name, []*dialer.Dialer{d}, []*dialer.Annotation{{}},
			dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed, FixedIndex: 0},
			func(alive bool, networkType *common.NetworkType) {})
	}
	groupA := newGroup("grp-a", dA)
	groupB := newGroup("grp-b", dB)
	upA := raceTestUpstream("1.1.1.1")
	upB := raceTestUpstream("8.8.8.8")
	c := &DnsController{
		enableCache:      true,
		dnsCache:         NewCommonDnsCache(),
		optimisticCache:  true,
		cacheStaleWindow: time.Hour,
		minSaveTtl:       15 * time.Second,
		dnsCacheHashSeed: maphash.MakeSeed(),
		routing:          &dns.Dns{},
		matchBitmap:      func(string, []uint32) {},
		bestDialerChooser: func(req *dnsRequest, upstream *dns.Upstream, outArg *dialArgument) error {
			if upstream == upA {
				outArg.Outbound, outArg.Dialer = groupA, dA
			} else {
				outArg.Outbound, outArg.Dialer = groupB, dB
			}
			outArg.networkType = common.NETWORK_UDP4
			return nil
		},
	}
	const qname = "bench-race.example.com"
	keyA := c.GetHashKey(qname, uint16(dnswire.TypeA), groupA, dA)
	c.dnsCache.Save(keyA, raceTestAnswer(b, qname, netip.MustParseAddr("198.51.100.1")), dnsCacheSaveOptions{FixedTtl: 600})
	c.dnsCache.Get(keyA) // consume IsNew

	req := ObtainDnsRequest(
		netip.MustParseAddrPort("192.168.16.129:44081"),
		netip.MustParseAddrPort("8.8.8.8:53"),
		&bpfRoutingResult{}, false)
	defer RecycleDnsRequest(req)
	data := raceTestAnswer(b, qname, netip.IPv4Unspecified())
	qi := queryInfo{qname: qname, qtype: uint16(dnswire.TypeA)}
	groupUpstream := &dns.Upstream{
		Scheme:    dns.UpstreamScheme_Race,
		Hostname:  "race_dns",
		RaceGroup: &dns.RaceGroup{Tag: "race_dns", Members: []*dns.Upstream{upA, upB}},
	}

	dnsResp := &dnsResponseData{}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := c.handleDNSRequestByUpstream(data, req, qi, groupUpstream, dnsResp); err != nil {
			b.Fatal(err)
		}
		if dnsResp.respData != nil && dnsResp.fromPool {
			putDnsRespBuf(dnsResp.respData)
		}
		*dnsResp = dnsResponseData{}
	}
}

// BenchmarkDNSRequestCacheHitWithResponseRules measures the realistic production
// cache-hit path where dns.routing.response rules are configured (serial & parallel).
func BenchmarkDNSRequestCacheHitWithResponseRules(b *testing.B) {
	common.InitMetrics()
	option := &dialer.GlobalOption{CheckOptionsProvider: dialer.NewStaticCheckOptionsProvider(dialer.CheckOptions{UdpCheckDns: []string{"1.1.1.1:53"}, CheckInterval: time.Hour})}
	proxy := &raceStubProxy{}
	d := dialer.NewDialer(proxy, option, &dialer.Property{Property: D.Property{Name: "a"}}, false)
	group := outbound.NewDialerGroup(option, "grp-a", []*dialer.Dialer{d}, []*dialer.Annotation{{}},
		dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed, FixedIndex: 0},
		func(alive bool, networkType *common.NetworkType) {})
	defer group.Close()

	rawCfg := `
global {}
routing { fallback: direct }
dns {
  upstream {
    cn_dns: 'udp://223.5.5.5:53'
    global_dns: 'udp://1.1.1.1:53'
  }
  routing {
    request {
      fallback: cn_dns
    }
    response {
      upstream(global_dns) -> accept
      ip(198.51.100.0/24) -> accept
      fallback: global_dns
    }
  }
}
`
	sections, err := config_parser.Parse(rawCfg)
	if err != nil {
		b.Fatalf("parse: %v", err)
	}
	conf, err := config.New(sections)
	if err != nil {
		b.Fatalf("config.New: %v", err)
	}
	dnsRouter, err := dns.New(&conf.Dns, &dns.NewOption{
		UpstreamReadyCallback: func(*dns.Upstream) {},
	}, map[string]uint8{"direct": 0, "block": 1})
	if err != nil {
		b.Fatalf("dns.New: %v", err)
	}
	defer dnsRouter.Release()

	reqIdx, err := dnsRouter.RequestSelect("bench-resp.example.com", uint16(dnswire.TypeA), [6]byte{}, netip.MustParseAddr("192.168.16.129"))
	if err != nil {
		b.Fatalf("RequestSelect: %v", err)
	}
	up, err := dnsRouter.GetUpstream(reqIdx)
	if err != nil {
		b.Fatalf("GetUpstream: %v", err)
	}

	c := &DnsController{
		enableCache:        true,
		dnsCache:           NewCommonDnsCache(),
		requestSelectCache: common.NewShardedTimeWheelCache[HashKey, consts.DnsRequestOutboundIndex](time.Hour, 5*time.Second, hashKeyU64, nil),
		optimisticCache:    true,
		cacheStaleWindow:   time.Hour,
		minSaveTtl:         15 * time.Second,
		dnsCacheHashSeed:   maphash.MakeSeed(),
		routing:            dnsRouter,
		matchBitmap:        func(string, []uint32) {},
		bestDialerChooser: func(req *dnsRequest, upstream *dns.Upstream, outArg *dialArgument) error {
			outArg.Outbound, outArg.Dialer = group, d
			outArg.networkType = common.NETWORK_UDP4
			return nil
		},
	}
	defer c.dnsCache.Close()
	defer c.requestSelectCache.Close()

	const qname = "bench-resp.example.com"
	key := c.GetHashKey(qname, uint16(dnswire.TypeA), group, d)
	c.dnsCache.Save(key, raceTestAnswer(b, qname, netip.MustParseAddr("198.51.100.1")), dnsCacheSaveOptions{FixedTtl: 600})
	if buf, _, _ := c.dnsCache.Get(key); buf != nil {
		putDnsRespBuf(buf)
	}

	data := raceTestAnswer(b, qname, netip.IPv4Unspecified())
	qi := queryInfo{qname: qname, qtype: uint16(dnswire.TypeA)}

	b.Run("serial", func(b *testing.B) {
		req := ObtainDnsRequest(
			netip.MustParseAddrPort("192.168.16.129:44081"),
			netip.MustParseAddrPort("8.8.8.8:53"),
			&bpfRoutingResult{}, false)
		defer RecycleDnsRequest(req)
		dnsResp := &dnsResponseData{}
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if err := c.handleDNSRequestByUpstream(data, req, qi, up, dnsResp); err != nil {
				b.Fatal(err)
			}
			if dnsResp.respData != nil && dnsResp.fromPool {
				putDnsRespBuf(dnsResp.respData)
			}
			*dnsResp = dnsResponseData{}
		}
	})

	b.Run("parallel", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		b.RunParallel(func(pb *testing.PB) {
			req := ObtainDnsRequest(
				netip.MustParseAddrPort("192.168.16.129:44081"),
				netip.MustParseAddrPort("8.8.8.8:53"),
				&bpfRoutingResult{}, false)
			defer RecycleDnsRequest(req)
			dnsResp := &dnsResponseData{}
			for pb.Next() {
				if err := c.handleDNSRequestByUpstream(data, req, qi, up, dnsResp); err != nil {
					b.Error(err)
					return
				}
				if dnsResp.respData != nil && dnsResp.fromPool {
					putDnsRespBuf(dnsResp.respData)
				}
				*dnsResp = dnsResponseData{}
			}
		})
	})
}

func BenchmarkAnyfromPoolObtainRecycleParallel(b *testing.B) {
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		b.Fatal(err)
	}
	defer pc.Close()
	addr := pc.LocalAddr().(*net.UDPAddr).AddrPort()
	af := &Anyfrom{
		UDPConn:  pc,
		ttl:      5 * time.Second,
		refCount: 0,
	}
	p := NewAnyfromPool()
	s := p.shardFor(addr)
	s.pool[addr] = af
	s.publishSnapLocked()
	defer func() {
		af.Close()
	}()

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			got, err := p.Obtain(addr, 5*time.Second)
			if err != nil {
				b.Error(err)
				return
			}
			p.Recycle(addr, got)
		}
	})
}

func BenchmarkDNSRequestStatic(b *testing.B) {
	c, _, _, _, staticUp, _ := newTestStaticController(b, config.DnsStaticEntry{
		A:   []string{"192.0.2.55"},
		TTL: 60,
	})
	const qname = "static.example.com"
	data := buildRaceDNSQuery(b, qname, dnswire.TypeA)
	qi := queryInfo{qname: qname, qtype: dnswire.TypeA}
	req := ObtainDnsRequest(
		netip.MustParseAddrPort("192.168.16.129:44081"),
		netip.MustParseAddrPort("8.8.8.8:53"),
		&bpfRoutingResult{}, false)
	defer RecycleDnsRequest(req)

	out := &dialArgument{}
	dnsResp := &dnsResponseData{}
	// Warm up response buffer pool and metric series.
	if _, err := c.forwardDNSSingle(data, req, qi, staticUp, dnsResp, out); err != nil {
		b.Fatal(err)
	}
	if dnsResp.fromPool {
		putDnsRespBuf(dnsResp.respData)
	}
	*dnsResp = dnsResponseData{}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := c.forwardDNSSingle(data, req, qi, staticUp, dnsResp, out); err != nil {
			b.Fatal(err)
		}
		if dnsResp.fromPool {
			putDnsRespBuf(dnsResp.respData)
		}
		*dnsResp = dnsResponseData{}
	}
}

func BenchmarkDNSRequestStaticEndToEnd(b *testing.B) {
	c, _, _, _, staticUp, _ := newTestStaticController(b, config.DnsStaticEntry{
		A:   []string{"192.0.2.55"},
		TTL: 60,
	})
	c.matchBitmap = func(string, []uint32) {}
	c.newLookupCache = func(netip.Addr, *[32]uint32) error { return nil }
	c.lookupCacheTimeout = func(netip.Addr, *[32]uint32) error { return nil }
	const qname = "static.example.com"
	data := buildRaceDNSQuery(b, qname, dnswire.TypeA)
	qi := queryInfo{qname: qname, qtype: dnswire.TypeA}
	req := ObtainDnsRequest(
		netip.MustParseAddrPort("192.168.16.129:44081"),
		netip.MustParseAddrPort("8.8.8.8:53"),
		&bpfRoutingResult{}, false)
	defer RecycleDnsRequest(req)

	dnsResp := &dnsResponseData{}
	if err := c.handleDNSRequestByUpstream(data, req, qi, staticUp, dnsResp); err != nil {
		b.Fatal(err)
	}
	if dnsResp.fromPool {
		putDnsRespBuf(dnsResp.respData)
	}
	*dnsResp = dnsResponseData{}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := c.handleDNSRequestByUpstream(data, req, qi, staticUp, dnsResp); err != nil {
			b.Fatal(err)
		}
		if dnsResp.fromPool {
			putDnsRespBuf(dnsResp.respData)
		}
		*dnsResp = dnsResponseData{}
	}
}
