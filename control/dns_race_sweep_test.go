/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"context"
	"hash/maphash"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	dnsmessage "github.com/miekg/dns"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/dns"
	"github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	D "github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/pool"
)

type raceStubProxy struct{ netproxy.Dialer }

func (s *raceStubProxy) Alive() bool                                    { return true }
func (s *raceStubProxy) Name() string                                   { return "race-stub" }
func (s *raceStubProxy) Dial(network, address string) (net.Conn, error) { return nil, nil }
func (s *raceStubProxy) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return nil, nil
}
func (s *raceStubProxy) ListenPacket(ctx context.Context, address string) (net.PacketConn, error) {
	return nil, nil
}

// raceTestAnswer builds a NOERROR response whose single A record answers ip.
func raceTestAnswer(t testing.TB, name string, ip netip.Addr) []byte {
	t.Helper()
	msg := &dnsmessage.Msg{}
	msg.SetQuestion(name+".", dnsmessage.TypeA)
	msg.Response = true
	msg.RecursionAvailable = true
	msg.Answer = append(msg.Answer, &dnsmessage.A{
		Hdr: dnsmessage.RR_Header{
			Name:   name + ".",
			Rrtype: dnsmessage.TypeA,
			Class:  dnsmessage.ClassINET,
			Ttl:    300,
		},
		A: ip.AsSlice(),
	})
	b, err := msg.Pack()
	if err != nil {
		t.Fatalf("pack: %v", err)
	}
	return b
}

func raceTestUpstream(ip string) *dns.Upstream {
	return &dns.Upstream{Scheme: "udp", Hostname: ip, Port: 53}
}

// TestRaceCacheSweepServesFirstMemberInConfigOrder pins the deterministic
// cache sweep: when every race member already holds a cached answer, the query
// is served from the member the config lists FIRST on every single query —
// not from whichever cache read happens to win a goroutine race. Under the
// sweep the answer is deterministic; without it the winner is random and this
// test fails within the 30 iterations.
func TestRaceCacheSweepServesFirstMemberInConfigOrder(t *testing.T) {
	common.InitMetrics()
	option := &dialer.GlobalOption{CheckOptionsProvider: dialer.NewStaticCheckOptionsProvider(dialer.CheckOptions{UdpCheckDns: []string{"1.1.1.1:53"}, CheckInterval: time.Hour})}

	dialerA := dialer.NewDialer(&raceStubProxy{}, option, &dialer.Property{Property: D.Property{Name: "a"}}, false)
	dialerB := dialer.NewDialer(&raceStubProxy{}, option, &dialer.Property{Property: D.Property{Name: "b"}}, false)
	newGroup := func(name string, d *dialer.Dialer) *outbound.DialerGroup {
		return outbound.NewDialerGroup(option, name, []*dialer.Dialer{d}, []*dialer.Annotation{{}},
			dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed, FixedIndex: 0},
			func(alive bool, networkType *common.NetworkType) {})
	}
	groupA := newGroup("grp-a", dialerA)
	groupB := newGroup("grp-b", dialerB)

	upA := raceTestUpstream("1.1.1.1")
	upB := raceTestUpstream("8.8.8.8")
	c := &DnsController{
		enableCache:      true,
		dnsCache:         NewCommonDnsCache(),
		optimisticCache:  true,
		cacheStaleWindow: time.Hour,
		minSaveTtl:       15 * time.Second,
		dnsCacheHashSeed: maphash.MakeSeed(),
		routing:          &dns.Dns{}, // HasResponseRules() == false
		matchBitmap:      func(string, []uint32) {},
		bestDialerChooser: func(req *dnsRequest, upstream *dns.Upstream, outArg *dialArgument) error {
			if upstream == upA {
				outArg.Outbound, outArg.Dialer = groupA, dialerA
			} else {
				outArg.Outbound, outArg.Dialer = groupB, dialerB
			}
			outArg.networkType = common.NETWORK_UDP4
			return nil
		},
	}

	const qname = "raced.example.com"
	keyA := c.GetHashKey(qname, uint16(dnsmessage.TypeA), groupA, dialerA)
	keyB := c.GetHashKey(qname, uint16(dnsmessage.TypeA), groupB, dialerB)
	ipA := netip.MustParseAddr("198.51.100.10")
	ipB := netip.MustParseAddr("203.0.113.20")
	c.dnsCache.Save(keyA, raceTestAnswer(t, qname, ipA), dnsCacheSaveOptions{FixedTtl: 600})
	c.dnsCache.Save(keyB, raceTestAnswer(t, qname, ipB), dnsCacheSaveOptions{FixedTtl: 600})
	// Consume the IsNew flag of both entries: the "new answer" epilogue in
	// handleDNSRequestByUpstream updates the eBPF lookup cache, which this
	// test has no core for.
	c.dnsCache.Get(keyA)
	c.dnsCache.Get(keyB)

	req := ObtainDnsRequest(
		netip.MustParseAddrPort("192.168.16.129:44081"),
		netip.MustParseAddrPort("8.8.8.8:53"),
		&bpfRoutingResult{}, false)
	defer RecycleDnsRequest(req)
	members := []*dns.Upstream{upA, upB}

	answerIP := func() netip.Addr {
		t.Helper()
		dnsResp := &dnsResponseData{}
		qi := queryInfo{qname: qname, qtype: uint16(dnsmessage.TypeA)}
		groupUpstream := &dns.Upstream{Scheme: dns.UpstreamScheme_Race, Hostname: "race_dns", RaceGroup: &dns.RaceGroup{Tag: "race_dns", Members: members}}
		if err := c.handleDNSRequestByUpstream(raceTestAnswer(t, qname, netip.IPv4Unspecified()), req, qi, groupUpstream, dnsResp); err != nil {
			t.Fatalf("handleDNSRequestByUpstream: %v", err)
		}
		ips, _ := dnsAnswers(dnsResp.respData)
		if len(ips) != 1 {
			t.Fatalf("expected exactly one answer IP, got %v", ips)
		}
		return ips[0]
	}

	// First query: member A is listed first, so its cached answer wins.
	if got := answerIP(); got != ipA {
		t.Fatalf("first query answered %v, want %v (member A first)", got, ipA)
	}
	// Determinism: every subsequent query must serve member A's cache too —
	// the sweep never falls into racing the two cache reads randomly.
	for i := 0; i < 30; i++ {
		if got := answerIP(); got != ipA {
			t.Fatalf("iteration %d answered %v, want stable %v", i, got, ipA)
		}
	}
}

// countingStubProxy counts dials and hands back a pre-closed pipe so writes
// fail fast without any network.
type countingStubProxy struct {
	netproxy.Dialer
	calls atomic.Int32
}

func (s *countingStubProxy) Alive() bool  { return true }
func (s *countingStubProxy) Name() string { return "counting-stub" }

func (s *countingStubProxy) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	s.calls.Add(1)
	client, peer := net.Pipe()
	_ = peer.Close() // pre-closed peer: writes fail immediately
	return client, nil
}

func (s *countingStubProxy) ListenPacket(ctx context.Context, address string) (net.PacketConn, error) {
	return nil, nil
}

// TestRaceExpiredEntriesFallThroughToRacingRefresh pins the optimistic-cache
// behaviour for a race group: when every member's cache entry is expired, the
// sweep must NOT serve the stale answer and stop there. Instead the members
// must all be dialed — the stale answer is served once, while every member's
// background refresh flies on its own (upstream is part of the flight key), so
// the refresh itself races the whole group and the first success repopulates
// the cache.
func TestRaceExpiredEntriesFallThroughToRacingRefresh(t *testing.T) {
	common.InitMetrics()
	option := &dialer.GlobalOption{CheckOptionsProvider: dialer.NewStaticCheckOptionsProvider(dialer.CheckOptions{UdpCheckDns: []string{"1.1.1.1:53"}, CheckInterval: time.Hour})}
	proxyA := &countingStubProxy{}
	proxyB := &countingStubProxy{}
	dialerA := dialer.NewDialer(proxyA, option, &dialer.Property{Property: D.Property{Name: "a"}}, false)
	dialerB := dialer.NewDialer(proxyB, option, &dialer.Property{Property: D.Property{Name: "b"}}, false)
	newGroup := func(name string, d *dialer.Dialer) *outbound.DialerGroup {
		return outbound.NewDialerGroup(option, name, []*dialer.Dialer{d}, []*dialer.Annotation{{}},
			dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed, FixedIndex: 0},
			func(alive bool, networkType *common.NetworkType) {})
	}
	groupA := newGroup("grp-a", dialerA)
	groupB := newGroup("grp-b", dialerB)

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
				outArg.Outbound, outArg.Dialer = groupA, dialerA
			} else {
				outArg.Outbound, outArg.Dialer = groupB, dialerB
			}
			outArg.networkType = common.NETWORK_UDP4
			return nil
		},
	}

	const qname = "stale.example.com"
	keyA := c.GetHashKey(qname, uint16(dnsmessage.TypeA), groupA, dialerA)
	keyB := c.GetHashKey(qname, uint16(dnsmessage.TypeA), groupB, dialerB)
	ipA := netip.MustParseAddr("198.51.100.10")
	ipB := netip.MustParseAddr("203.0.113.20")
	c.dnsCache.Save(keyA, raceTestAnswer(t, qname, ipA), dnsCacheSaveOptions{FixedTtl: 600})
	c.dnsCache.Save(keyB, raceTestAnswer(t, qname, ipB), dnsCacheSaveOptions{FixedTtl: 600})
	// Age both entries past their TTL so the sweep sees them as expired.
	for _, key := range []HashKey{keyA, keyB} {
		if e, ok := c.dnsCache.cache.Get(key); ok {
			e.FetchedAt = time.Now().Add(-2 * time.Hour)
		}
	}
	// Consume the IsNew flag of both entries: the "new answer" epilogue in
	// handleDNSRequestByUpstream updates the eBPF lookup cache, which this
	// minimal controller has no core for (same trick as the sweep test).
	c.dnsCache.Get(keyA)
	c.dnsCache.Get(keyB)

	req := ObtainDnsRequest(
		netip.MustParseAddrPort("192.168.16.129:44081"),
		netip.MustParseAddrPort("8.8.8.8:53"),
		&bpfRoutingResult{}, false)
	defer RecycleDnsRequest(req)
	members := []*dns.Upstream{upA, upB}

	dnsResp := &dnsResponseData{}
	qi := queryInfo{qname: qname, qtype: uint16(dnsmessage.TypeA)}
	groupUpstream := &dns.Upstream{Scheme: dns.UpstreamScheme_Race, Hostname: "race_dns", RaceGroup: &dns.RaceGroup{Tag: "race_dns", Members: members}}
	if err := c.handleDNSRequestByUpstream(raceTestAnswer(t, qname, netip.IPv4Unspecified()), req, qi, groupUpstream, dnsResp); err != nil {
		t.Fatalf("handleDNSRequestByUpstream: %v", err)
	}
	served, _ := dnsAnswers(dnsResp.respData)
	if len(served) != 1 {
		t.Fatalf("expected the stale answer to be served, got %v", served)
	}
	// The first member in config order is the one whose expired entry answers,
	// exactly as a fresh entry would: a stale answer must not depend on which
	// member happened to be probed first at runtime.
	if served[0] != ipA {
		t.Fatalf("stale answer served from %v, want member A's %v", served[0], ipA)
	}

	// Both members must have been dialed: the stale serve must not have
	// stopped the group-wide background refresh.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if proxyA.calls.Load() >= 1 && proxyB.calls.Load() >= 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if a, b := proxyA.calls.Load(), proxyB.calls.Load(); a < 1 || b < 1 {
		t.Fatalf("refresh did not race the group: dialer a calls=%d, dialer b calls=%d", a, b)
	}
}

// TestRaceMissForwardsOnEveryMember pins the flat request phase on a cache
// miss: every member of the group is sent concurrently (none is skipped as
// "not first"), and when all of them fail the round reports an aggregated error
// rather than silently answering nothing.
func TestRaceMissForwardsOnEveryMember(t *testing.T) {
	common.InitMetrics()
	option := &dialer.GlobalOption{CheckOptionsProvider: dialer.NewStaticCheckOptionsProvider(dialer.CheckOptions{UdpCheckDns: []string{"1.1.1.1:53"}, CheckInterval: time.Hour})}
	proxyA := &countingStubProxy{}
	proxyB := &countingStubProxy{}
	dialerA := dialer.NewDialer(proxyA, option, &dialer.Property{Property: D.Property{Name: "a"}}, false)
	dialerB := dialer.NewDialer(proxyB, option, &dialer.Property{Property: D.Property{Name: "b"}}, false)
	newGroup := func(name string, d *dialer.Dialer) *outbound.DialerGroup {
		return outbound.NewDialerGroup(option, name, []*dialer.Dialer{d}, []*dialer.Annotation{{}},
			dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed, FixedIndex: 0},
			func(alive bool, networkType *common.NetworkType) {})
	}
	groupA := newGroup("grp-a", dialerA)
	groupB := newGroup("grp-b", dialerB)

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
				outArg.Outbound, outArg.Dialer = groupA, dialerA
			} else {
				outArg.Outbound, outArg.Dialer = groupB, dialerB
			}
			outArg.networkType = common.NETWORK_UDP4
			return nil
		},
	}
	req := ObtainDnsRequest(
		netip.MustParseAddrPort("192.168.16.129:44081"),
		netip.MustParseAddrPort("8.8.8.8:53"),
		&bpfRoutingResult{}, false)
	defer RecycleDnsRequest(req)
	members := []*dns.Upstream{upA, upB}
	groupUpstream := &dns.Upstream{Scheme: dns.UpstreamScheme_Race, Hostname: "race_dns", RaceGroup: &dns.RaceGroup{Tag: "race_dns", Members: members}}

	const qname = "miss.example.com"
	dnsResp := &dnsResponseData{}
	qi := queryInfo{qname: qname, qtype: uint16(dnsmessage.TypeA)}
	// The stub dialers hand back pre-closed pipes, so every member fails; the
	// round must still have tried all of them and report the failure.
	if err := c.handleDNSRequestByUpstream(raceTestAnswer(t, qname, netip.IPv4Unspecified()), req, qi, groupUpstream, dnsResp); err == nil {
		t.Fatalf("expected an aggregated failure, got nil")
	}
	if a, b := proxyA.calls.Load(), proxyB.calls.Load(); a < 1 || b < 1 {
		t.Fatalf("race miss did not forward on every member: dialer a calls=%d, dialer b calls=%d", a, b)
	}
}

// TestSingleMemberRaceGroupBehavesLikeSingleUpstream pins that the race path's
// degenerate branch - a group whose members filter down to one - answers like a
// plain upstream. Configs cannot produce a one-member group any more (dns.New
// normalizes it into that upstream), so this guards the hand-built case.
func TestSingleMemberRaceGroupBehavesLikeSingleUpstream(t *testing.T) {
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
	const qname = "solo.example.com"
	key := c.GetHashKey(qname, uint16(dnsmessage.TypeA), group, d)
	ip := netip.MustParseAddr("198.51.100.7")
	c.dnsCache.Save(key, raceTestAnswer(t, qname, ip), dnsCacheSaveOptions{FixedTtl: 600})
	c.dnsCache.Get(key) // consume IsNew

	req := ObtainDnsRequest(
		netip.MustParseAddrPort("192.168.16.129:44081"),
		netip.MustParseAddrPort("8.8.8.8:53"),
		&bpfRoutingResult{}, false)
	defer RecycleDnsRequest(req)
	solo := &dns.Upstream{
		Scheme:    dns.UpstreamScheme_Race,
		Hostname:  "race_solo",
		RaceGroup: &dns.RaceGroup{Tag: "race_solo", Members: []*dns.Upstream{up}},
	}
	dnsResp := &dnsResponseData{}
	qi := queryInfo{qname: qname, qtype: uint16(dnsmessage.TypeA)}
	if err := c.handleDNSRequestByUpstream(raceTestAnswer(t, qname, netip.IPv4Unspecified()), req, qi, solo, dnsResp); err != nil {
		t.Fatalf("handleDNSRequestByUpstream: %v", err)
	}
	served, _ := dnsAnswers(dnsResp.respData)
	if len(served) != 1 || served[0] != ip {
		t.Fatalf("solo group answered %v, want the cached %v", served, ip)
	}
}

// TestRaceCacheProbeRecyclesUnusedCopies pins the ownership rule of the
// multi-member cache probe: every member lookup copies its cached response out
// of the buffer pool, and only the copy that answers may be handed on. The
// unused copies (a fresh hit already answers, a stale entry was already kept,
// a fresh entry supersedes an earlier stale one) must go back to the pool, or
// every such query leaks one class-sized buffer per extra member.
func TestRaceCacheProbeRecyclesUnusedCopies(t *testing.T) {
	common.InitMetrics()
	option := &dialer.GlobalOption{CheckOptionsProvider: dialer.NewStaticCheckOptionsProvider(dialer.CheckOptions{UdpCheckDns: []string{"1.1.1.1:53"}, CheckInterval: time.Hour})}
	dialerA := dialer.NewDialer(&raceStubProxy{}, option, &dialer.Property{Property: D.Property{Name: "a"}}, false)
	dialerB := dialer.NewDialer(&raceStubProxy{}, option, &dialer.Property{Property: D.Property{Name: "b"}}, false)
	newGroup := func(name string, d *dialer.Dialer) *outbound.DialerGroup {
		return outbound.NewDialerGroup(option, name, []*dialer.Dialer{d}, []*dialer.Annotation{{}},
			dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed, FixedIndex: 0},
			func(alive bool, networkType *common.NetworkType) {})
	}
	groupA, groupB := newGroup("grp-a", dialerA), newGroup("grp-b", dialerB)
	upA, upB := raceTestUpstream("1.1.1.1"), raceTestUpstream("8.8.8.8")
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
				outArg.Outbound, outArg.Dialer = groupA, dialerA
			} else {
				outArg.Outbound, outArg.Dialer = groupB, dialerB
			}
			outArg.networkType = common.NETWORK_UDP4
			return nil
		},
	}

	const qname = "recycle.example.com"
	keyA := c.GetHashKey(qname, uint16(dnsmessage.TypeA), groupA, dialerA)
	keyB := c.GetHashKey(qname, uint16(dnsmessage.TypeA), groupB, dialerB)
	c.dnsCache.Save(keyA, raceTestAnswer(t, qname, netip.MustParseAddr("198.51.100.10")), dnsCacheSaveOptions{FixedTtl: 600})
	c.dnsCache.Save(keyB, raceTestAnswer(t, qname, netip.MustParseAddr("203.0.113.20")), dnsCacheSaveOptions{FixedTtl: 600})
	// Clear both IsNew flags: the "new answer" epilogue needs an eBPF core.
	c.dnsCache.Get(keyA)
	c.dnsCache.Get(keyB)

	req := ObtainDnsRequest(
		netip.MustParseAddrPort("192.168.16.129:44081"),
		netip.MustParseAddrPort("8.8.8.8:53"),
		&bpfRoutingResult{}, false)
	defer RecycleDnsRequest(req)
	members := []*dns.Upstream{upA, upB}
	groupUpstream := &dns.Upstream{Scheme: dns.UpstreamScheme_Race, Hostname: "race_dns",
		RaceGroup: &dns.RaceGroup{Tag: "race_dns", Members: members}}
	qi := queryInfo{qname: qname, qtype: uint16(dnsmessage.TypeA)}

	query := func() {
		t.Helper()
		dnsResp := &dnsResponseData{}
		if err := c.handleDNSRequestByUpstream(raceTestAnswer(t, qname, netip.IPv4Unspecified()), req, qi, groupUpstream, dnsResp); err != nil {
			t.Fatalf("handleDNSRequestByUpstream: %v", err)
		}
		// Production recycles the answer through the dnsResponseData owner;
		// do the same here so the test's own answer does not count as a leak.
		if dnsResp.respData != nil && dnsResp.fromPool {
			pool.PutBuffer(dnsResp.respData)
		}
	}

	// Warm up so steady-state allocations are being compared.
	query()
	var before, after pool.StatsSnapshot
	pool.PoolStats(&before)
	const queries = 50
	for i := 0; i < queries; i++ {
		query()
	}
	pool.PoolStats(&after)

	for i := range before {
		dg := after[i].Gets - before[i].Gets
		dp := after[i].Puts - before[i].Puts
		if dg-dp > 2 { // tolerate scheduling/GC noise, not a per-query leak
			t.Fatalf("class %dB: %d gets vs %d puts over %d queries (%d leaked)",
				1<<i, dg, dp, queries, dg-dp)
		}
	}
}
