/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"context"
	"encoding/binary"
	"errors"
	"hash/maphash"
	"net"
	"net/netip"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/common/dnswire"
	"github.com/daeuniverse/dae/common/dnswire/dnstest"
	"github.com/daeuniverse/dae/component/dns"
	"github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/dae/config"
	D "github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
)

type dnsMockProxy struct {
	netproxy.Dialer
	name        string
	delay       time.Duration
	dialErr     error
	ip          netip.Addr
	calls       atomic.Int32
	startTime   time.Time
	firstDialNs atomic.Int64
	done        chan struct{}
	once        sync.Once
}

func newDNSMockProxy(name string, delay time.Duration, ip netip.Addr, dialErr error) *dnsMockProxy {
	return &dnsMockProxy{
		name:    name,
		delay:   delay,
		ip:      ip,
		dialErr: dialErr,
		done:    make(chan struct{}),
	}
}

func (p *dnsMockProxy) close() {
	p.once.Do(func() { close(p.done) })
}

func (p *dnsMockProxy) Alive() bool       { return true }
func (p *dnsMockProxy) Name() string      { return p.name }
func (p *dnsMockProxy) Disconnect() error { return nil }

func (p *dnsMockProxy) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	p.calls.Add(1)
	if !p.startTime.IsZero() {
		p.firstDialNs.CompareAndSwap(0, time.Since(p.startTime).Nanoseconds()+1)
	}
	if p.dialErr != nil {
		if p.delay > 0 {
			timer := time.NewTimer(p.delay)
			select {
			case <-timer.C:
			case <-p.done:
				timer.Stop()
			case <-ctx.Done():
				timer.Stop()
			}
		}
		return nil, p.dialErr
	}
	client, peer := net.Pipe()
	go func() {
		defer peer.Close()
		buf := make([]byte, 1500)
		for {
			n, err := peer.Read(buf)
			if err != nil {
				return
			}
			if n < 12 {
				continue
			}
			query := append([]byte(nil), buf[:n]...)
			if p.delay > 0 {
				timer := time.NewTimer(p.delay)
				select {
				case <-timer.C:
				case <-p.done:
					timer.Stop()
					return
				case <-ctx.Done():
					timer.Stop()
					return
				}
			}
			resp := buildMockDNSResponse(query, p.ip)
			if len(resp) == 0 {
				continue
			}
			_ = peer.SetWriteDeadline(time.Now().Add(2 * time.Second))
			if _, err := peer.Write(resp); err != nil {
				return
			}
		}
	}()
	return client, nil
}

func (p *dnsMockProxy) ListenPacket(ctx context.Context, address string) (net.PacketConn, error) {
	return nil, errors.New("not implemented")
}

func buildMockDNSResponse(query []byte, ip netip.Addr) []byte {
	qname, qtype, ok := dnsQuestion(query)
	if !ok {
		return nil
	}
	txID := binary.BigEndian.Uint16(query[:2])
	fqdn := strings.TrimSuffix(qname, ".") + "."
	msg := &dnstest.Msg{}
	msg.SetQuestion(fqdn, qtype)
	msg.Response = true
	msg.RecursionAvailable = true
	if ip.IsValid() {
		switch qtype {
		case dnswire.TypeA:
			if ip.Is4() {
				msg.Answer = append(msg.Answer, dnstest.A(fqdn, 300, ip.String()))
			}
		case dnswire.TypeAAAA:
			if ip.Is6() {
				msg.Answer = append(msg.Answer, dnstest.AAAA(fqdn, 300, ip.String()))
			}
		}
	}
	b, err := msg.Pack()
	if err != nil {
		return nil
	}
	binary.BigEndian.PutUint16(b[:2], txID)
	return b
}

func buildRaceDNSQuery(t testing.TB, qname string, qtype uint16) []byte {
	t.Helper()
	msg := &dnstest.Msg{}
	msg.SetQuestion(qname+".", qtype)
	b, err := msg.Pack()
	if err != nil {
		t.Fatalf("pack query: %v", err)
	}
	return b
}

func setTestDialerNoIpv6(t *testing.T, d *dialer.Dialer, noIpv6 bool) {
	t.Helper()
	f := reflect.ValueOf(d).Elem().FieldByName("noIpv6")
	if !f.IsValid() {
		t.Fatal("noIpv6 field not found")
	}
	(*atomic.Bool)(unsafe.Pointer(f.UnsafeAddr())).Store(noIpv6)
}

func newDNSDialerRaceFixture(
	t *testing.T,
	proxies []*dnsMockProxy,
	annos []*dialer.Annotation,
) (*DnsController, *outbound.DialerGroup, []*dialer.Dialer, *dns.Upstream) {
	t.Helper()
	common.InitMetrics()
	opt := &dialer.GlobalOption{
		CheckOptionsProvider: dialer.NewStaticCheckOptionsProvider(dialer.CheckOptions{
			UdpCheckDns:   []string{"1.1.1.1:53"},
			CheckInterval: time.Hour,
		}),
	}
	dialers := make([]*dialer.Dialer, len(proxies))
	for i, p := range proxies {
		dialers[i] = dialer.NewDialer(p, opt, &dialer.Property{Property: D.Property{Name: p.name}}, false)
	}
	grp := outbound.NewDialerGroup(
		opt,
		"race-grp",
		dialers,
		annos,
		dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed, FixedIndex: 0},
		func(bool, *common.NetworkType) {},
	)
	up := &dns.Upstream{
		Scheme:   dns.UpstreamScheme_UDP,
		Hostname: "8.8.8.8",
		Port:     53,
		Ip4:      netip.MustParseAddr("8.8.8.8"),
	}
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
			outArg.Outbound = grp
			outArg.Dialer = dialers[0]
			outArg.networkType = common.NETWORK_UDP4
			outArg.Target = netip.AddrPortFrom(upstream.Ip4, upstream.Port)
			return nil
		},
	}
	t.Cleanup(func() {
		for _, p := range proxies {
			p.close()
		}
		_ = c.Close()
		for _, d := range dialers {
			_ = d.Close()
		}
	})
	return c, grp, dialers, up
}

func waitForCondition(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out after %v waiting for %s", timeout, desc)
}

func TestDNSDialerRaceCacheTagIsolation(t *testing.T) {
	ipSG := netip.MustParseAddr("198.51.100.1")
	ipJP := netip.MustParseAddr("203.0.113.2")
	proxyA := newDNSMockProxy("sg-slow", 350*time.Millisecond, ipSG, nil)
	proxyB := newDNSMockProxy("jp-fast", 10*time.Millisecond, ipJP, nil)

	c, grp, dialers, up := newDNSDialerRaceFixture(t,
		[]*dnsMockProxy{proxyA, proxyB},
		[]*dialer.Annotation{
			{DnsCacheTag: "sg", RaceTag: "mix", RaceDelay: 25 * time.Millisecond, HasRaceDelay: true},
			{DnsCacheTag: "jp", RaceTag: "mix", RaceDelay: 25 * time.Millisecond, HasRaceDelay: true},
		},
	)

	const qname = "iso.example.com"
	data := buildRaceDNSQuery(t, qname, dnswire.TypeA)
	qi := queryInfo{qname: qname, qtype: dnswire.TypeA}
	req := ObtainDnsRequest(netip.MustParseAddrPort("192.168.1.10:50000"), netip.MustParseAddrPort("8.8.8.8:53"), &bpfRoutingResult{}, false)
	defer RecycleDnsRequest(req)

	out := &dialArgument{
		Outbound:    grp,
		Dialer:      dialers[0],
		networkType: common.NETWORK_UDP4,
		Target:      netip.MustParseAddrPort("8.8.8.8:53"),
	}
	dnsResp := &dnsResponseData{}
	if _, err := c.forwardDNSSingle(data, req, qi, up, dnsResp, out); err != nil {
		t.Fatalf("forwardDNSSingle: %v", err)
	}
	defer func() {
		if dnsResp.respData != nil && dnsResp.fromPool {
			putDnsRespBuf(dnsResp.respData)
		}
	}()

	if out.Dialer != dialers[1] {
		t.Fatalf("expected backup jp dialer to win, got %v", out.Dialer.Name)
	}
	ips, _ := dnsAnswers(dnsResp.respData)
	if len(ips) != 1 || ips[0] != ipJP {
		t.Fatalf("got answer IPs %v, want [%v]", ips, ipJP)
	}

	keySG := c.GetHashKey(qname, dnswire.TypeA, grp, dialers[0])
	keyJP := c.GetHashKey(qname, dnswire.TypeA, grp, dialers[1])
	if keySG == keyJP {
		t.Fatal("sg and jp cache keys must differ")
	}

	entryJP, expiredJP, okJP := c.dnsCache.PeekEntry(keyJP, time.Now())
	if !okJP || expiredJP {
		t.Fatalf("expected fresh jp cache entry, got ok=%v expired=%v", okJP, expiredJP)
	}
	jpData, _ := copyResponseFromCacheAt(entryJP, time.Now())
	jpIPs, _ := dnsAnswers(jpData)
	putDnsRespBuf(jpData)
	if len(jpIPs) != 1 || jpIPs[0] != ipJP {
		t.Fatalf("jp cache stored %v, want [%v]", jpIPs, ipJP)
	}

	// Wait for the slower sg dialer to finish too: it must populate its own sg
	// cache domain with ipSG and never pollute jp or vice versa.
	waitForCondition(t, 2*time.Second, "sg loser finishes and caches ipSG", func() bool {
		entrySG, _, okSG := c.dnsCache.PeekEntry(keySG, time.Now())
		return okSG && entrySG != nil
	})
	entrySG, _, okSG := c.dnsCache.PeekEntry(keySG, time.Now())
	if !okSG {
		t.Fatal("expected sg cache entry once sg-slow finished")
	}
	sgData, _ := copyResponseFromCacheAt(entrySG, time.Now())
	sgIPs, _ := dnsAnswers(sgData)
	putDnsRespBuf(sgData)
	if len(sgIPs) != 1 || sgIPs[0] != ipSG {
		t.Fatalf("sg cache stored %v, want [%v]", sgIPs, ipSG)
	}
	entryJP, expiredJP, okJP = c.dnsCache.PeekEntry(keyJP, time.Now())
	if !okJP || expiredJP {
		t.Fatalf("expected jp cache entry to remain fresh, got ok=%v expired=%v", okJP, expiredJP)
	}
	jpData, _ = copyResponseFromCacheAt(entryJP, time.Now())
	jpIPs, _ = dnsAnswers(jpData)
	putDnsRespBuf(jpData)
	if len(jpIPs) != 1 || jpIPs[0] != ipJP {
		t.Fatalf("jp cache was altered to %v, want [%v]", jpIPs, ipJP)
	}

	// A subsequent query selecting dialerB must hit jp's cache with 0 extra dials.
	callsBefore := proxyB.calls.Load()
	c.bestDialerChooser = func(req *dnsRequest, upstream *dns.Upstream, outArg *dialArgument) error {
		outArg.Outbound = grp
		outArg.Dialer = dialers[1]
		outArg.networkType = common.NETWORK_UDP4
		outArg.Target = netip.AddrPortFrom(upstream.Ip4, upstream.Port)
		return nil
	}
	hitResp := &dnsResponseData{}
	hitOut := &dialArgument{}
	if _, err := c.forwardDNSSingle(data, req, qi, up, hitResp, hitOut); err != nil {
		t.Fatalf("second forwardDNSSingle (cache hit): %v", err)
	}
	hitIPs, _ := dnsAnswers(hitResp.respData)
	if hitResp.respData != nil && hitResp.fromPool {
		putDnsRespBuf(hitResp.respData)
	}
	if len(hitIPs) != 1 || hitIPs[0] != ipJP {
		t.Fatalf("cache hit returned %v, want [%v]", hitIPs, ipJP)
	}
	if got := proxyB.calls.Load(); got != callsBefore {
		t.Fatalf("expected cache hit with 0 extra dials on jp, got calls %d -> %d", callsBefore, got)
	}
}

func TestDNSDialerRaceSameCacheTagDoesNotCollapseSingleFlight(t *testing.T) {
	ipA := netip.MustParseAddr("198.51.100.10")
	ipB := netip.MustParseAddr("203.0.113.20")
	proxyA := newDNSMockProxy("sg-a", 300*time.Millisecond, ipA, nil)
	proxyB := newDNSMockProxy("sg-b", 10*time.Millisecond, ipB, nil)

	c, grp, dialers, up := newDNSDialerRaceFixture(t,
		[]*dnsMockProxy{proxyA, proxyB},
		[]*dialer.Annotation{
			{DnsCacheTag: "sg", RaceTag: "sg", RaceDelay: 0, HasRaceDelay: true},
			{DnsCacheTag: "sg", RaceTag: "sg", RaceDelay: 0, HasRaceDelay: true},
		},
	)

	const qname = "same-tag.example.com"
	data := buildRaceDNSQuery(t, qname, dnswire.TypeA)
	qi := queryInfo{qname: qname, qtype: dnswire.TypeA}
	req := ObtainDnsRequest(netip.MustParseAddrPort("192.168.1.10:50000"), netip.MustParseAddrPort("8.8.8.8:53"), &bpfRoutingResult{}, false)
	defer RecycleDnsRequest(req)

	out := &dialArgument{}
	dnsResp := &dnsResponseData{}
	if _, err := c.forwardDNSSingle(data, req, qi, up, dnsResp, out); err != nil {
		t.Fatalf("forwardDNSSingle: %v", err)
	}
	defer func() {
		if dnsResp.respData != nil && dnsResp.fromPool {
			putDnsRespBuf(dnsResp.respData)
		}
	}()

	if out.Dialer != dialers[1] {
		t.Fatalf("expected faster sg-b to win, got %v", out.Dialer.Name)
	}
	ips, _ := dnsAnswers(dnsResp.respData)
	if len(ips) != 1 || ips[0] != ipB {
		t.Fatalf("got answer IPs %v, want [%v]", ips, ipB)
	}
	waitForCondition(t, time.Second, "both sg-a and sg-b dialed", func() bool {
		return proxyA.calls.Load() == 1 && proxyB.calls.Load() == 1
	})

	keySG := c.GetHashKey(qname, dnswire.TypeA, grp, dialers[0])
	if _, expired, ok := c.dnsCache.PeekEntry(keySG, time.Now()); !ok || expired {
		t.Fatalf("expected fresh shared sg cache entry, got ok=%v expired=%v", ok, expired)
	}
}

func TestDNSDialerRaceDelayPrimaryFastSkipsBackup(t *testing.T) {
	ipA := netip.MustParseAddr("198.51.100.3")
	ipB := netip.MustParseAddr("203.0.113.4")
	proxyA := newDNSMockProxy("primary-fast", 10*time.Millisecond, ipA, nil)
	proxyB := newDNSMockProxy("backup-unused", 0, ipB, nil)

	c, _, dialers, up := newDNSDialerRaceFixture(t,
		[]*dnsMockProxy{proxyA, proxyB},
		[]*dialer.Annotation{
			{RaceTag: "hk", RaceDelay: 250 * time.Millisecond, HasRaceDelay: true},
			{RaceTag: "hk", RaceDelay: 250 * time.Millisecond, HasRaceDelay: true},
		},
	)

	const qname = "primary-fast.example.com"
	data := buildRaceDNSQuery(t, qname, dnswire.TypeA)
	qi := queryInfo{qname: qname, qtype: dnswire.TypeA}
	req := ObtainDnsRequest(netip.MustParseAddrPort("192.168.1.10:50000"), netip.MustParseAddrPort("8.8.8.8:53"), &bpfRoutingResult{}, false)
	defer RecycleDnsRequest(req)

	out := &dialArgument{}
	dnsResp := &dnsResponseData{}
	if _, err := c.forwardDNSSingle(data, req, qi, up, dnsResp, out); err != nil {
		t.Fatalf("forwardDNSSingle: %v", err)
	}
	if dnsResp.respData != nil && dnsResp.fromPool {
		putDnsRespBuf(dnsResp.respData)
	}
	if out.Dialer != dialers[0] {
		t.Fatalf("expected primary to win, got %v", out.Dialer.Name)
	}
	time.Sleep(50 * time.Millisecond)
	if got := proxyB.calls.Load(); got != 0 {
		t.Fatalf("backup must not be dialed when primary answered before race_delay, got %d calls", got)
	}
}

func TestDNSDialerRaceDelayPrimaryStillWinsAfterHedge(t *testing.T) {
	ipA := netip.MustParseAddr("198.51.100.5")
	ipB := netip.MustParseAddr("203.0.113.6")
	proxyA := newDNSMockProxy("primary-mid", 70*time.Millisecond, ipA, nil)
	proxyB := newDNSMockProxy("backup-slower", 250*time.Millisecond, ipB, nil)

	c, _, dialers, up := newDNSDialerRaceFixture(t,
		[]*dnsMockProxy{proxyA, proxyB},
		[]*dialer.Annotation{
			{RaceTag: "hk", RaceDelay: 25 * time.Millisecond, HasRaceDelay: true},
			{RaceTag: "hk", RaceDelay: 25 * time.Millisecond, HasRaceDelay: true},
		},
	)

	const qname = "primary-after-hedge.example.com"
	data := buildRaceDNSQuery(t, qname, dnswire.TypeA)
	qi := queryInfo{qname: qname, qtype: dnswire.TypeA}
	req := ObtainDnsRequest(netip.MustParseAddrPort("192.168.1.10:50000"), netip.MustParseAddrPort("8.8.8.8:53"), &bpfRoutingResult{}, false)
	defer RecycleDnsRequest(req)

	out := &dialArgument{}
	dnsResp := &dnsResponseData{}
	if _, err := c.forwardDNSSingle(data, req, qi, up, dnsResp, out); err != nil {
		t.Fatalf("forwardDNSSingle: %v", err)
	}
	ips, _ := dnsAnswers(dnsResp.respData)
	if dnsResp.respData != nil && dnsResp.fromPool {
		putDnsRespBuf(dnsResp.respData)
	}
	if out.Dialer != dialers[0] || len(ips) != 1 || ips[0] != ipA {
		t.Fatalf("expected primary to still win after hedge fired, got dialer=%v ips=%v", out.Dialer.Name, ips)
	}
	waitForCondition(t, time.Second, "backup launched after race_delay", func() bool {
		return proxyB.calls.Load() == 1
	})
}

func TestDNSDialerRaceEarlyPrimaryFailureFastFailover(t *testing.T) {
	ipB := netip.MustParseAddr("203.0.113.8")
	proxyA := newDNSMockProxy("primary-fail", 0, netip.Addr{}, errors.New("dial boom"))
	proxyB := newDNSMockProxy("backup-ok", 10*time.Millisecond, ipB, nil)

	c, _, dialers, up := newDNSDialerRaceFixture(t,
		[]*dnsMockProxy{proxyA, proxyB},
		[]*dialer.Annotation{
			{RaceTag: "hk", RaceDelay: 5 * time.Second, HasRaceDelay: true},
			{RaceTag: "hk", RaceDelay: 5 * time.Second, HasRaceDelay: true},
		},
	)

	const qname = "fast-failover.example.com"
	data := buildRaceDNSQuery(t, qname, dnswire.TypeA)
	qi := queryInfo{qname: qname, qtype: dnswire.TypeA}
	req := ObtainDnsRequest(netip.MustParseAddrPort("192.168.1.10:50000"), netip.MustParseAddrPort("8.8.8.8:53"), &bpfRoutingResult{}, false)
	defer RecycleDnsRequest(req)

	start := time.Now()
	out := &dialArgument{}
	dnsResp := &dnsResponseData{}
	if _, err := c.forwardDNSSingle(data, req, qi, up, dnsResp, out); err != nil {
		t.Fatalf("forwardDNSSingle: %v", err)
	}
	elapsed := time.Since(start)
	ips, _ := dnsAnswers(dnsResp.respData)
	if dnsResp.respData != nil && dnsResp.fromPool {
		putDnsRespBuf(dnsResp.respData)
	}
	if elapsed >= 500*time.Millisecond {
		t.Fatalf("expected 0ms fast failover, took %v", elapsed)
	}
	if out.Dialer != dialers[1] || len(ips) != 1 || ips[0] != ipB {
		t.Fatalf("expected backup to rescue query, got dialer=%v ips=%v", out.Dialer.Name, ips)
	}
}

func TestDNSDialerRaceAAAASkipsNoIpv6Backup(t *testing.T) {
	ip6 := netip.MustParseAddr("2001:db8::1")
	proxyA := newDNSMockProxy("primary-v6", 10*time.Millisecond, ip6, nil)
	proxyB := newDNSMockProxy("backup-v4only", 0, netip.MustParseAddr("2001:db8::2"), nil)

	c, _, dialers, up := newDNSDialerRaceFixture(t,
		[]*dnsMockProxy{proxyA, proxyB},
		[]*dialer.Annotation{
			{RaceTag: "hk", RaceDelay: 0, HasRaceDelay: true},
			{RaceTag: "hk", RaceDelay: 0, HasRaceDelay: true},
		},
	)
	setTestDialerNoIpv6(t, dialers[0], false)
	setTestDialerNoIpv6(t, dialers[1], true)

	const qname = "aaaa.example.com"
	data := buildRaceDNSQuery(t, qname, dnswire.TypeAAAA)
	qi := queryInfo{qname: qname, qtype: dnswire.TypeAAAA}
	req := ObtainDnsRequest(netip.MustParseAddrPort("192.168.1.10:50000"), netip.MustParseAddrPort("8.8.8.8:53"), &bpfRoutingResult{}, false)
	defer RecycleDnsRequest(req)

	out := &dialArgument{}
	dnsResp := &dnsResponseData{}
	if _, err := c.forwardDNSSingle(data, req, qi, up, dnsResp, out); err != nil {
		t.Fatalf("forwardDNSSingle: %v", err)
	}
	ips, _ := dnsAnswers(dnsResp.respData)
	if dnsResp.respData != nil && dnsResp.fromPool {
		putDnsRespBuf(dnsResp.respData)
	}
	if out.Dialer != dialers[0] || len(ips) != 1 || ips[0] != ip6 {
		t.Fatalf("expected primary v6 dialer, got dialer=%v ips=%v", out.Dialer.Name, ips)
	}
	if got := proxyB.calls.Load(); got != 0 {
		t.Fatalf("NoIpv6 backup must not be dialed for AAAA query, got %d calls", got)
	}
}

func TestDNSDialerRaceAllFailReportsError(t *testing.T) {
	proxyA := newDNSMockProxy("primary-err", 0, netip.Addr{}, errors.New("err-a"))
	proxyB := newDNSMockProxy("backup-err", 0, netip.Addr{}, errors.New("err-b"))

	c, _, _, up := newDNSDialerRaceFixture(t,
		[]*dnsMockProxy{proxyA, proxyB},
		[]*dialer.Annotation{
			{RaceTag: "hk", RaceDelay: 0, HasRaceDelay: true},
			{RaceTag: "hk", RaceDelay: 0, HasRaceDelay: true},
		},
	)

	const qname = "all-fail.example.com"
	data := buildRaceDNSQuery(t, qname, dnswire.TypeA)
	qi := queryInfo{qname: qname, qtype: dnswire.TypeA}
	req := ObtainDnsRequest(netip.MustParseAddrPort("192.168.1.10:50000"), netip.MustParseAddrPort("8.8.8.8:53"), &bpfRoutingResult{}, false)
	defer RecycleDnsRequest(req)

	out := &dialArgument{}
	dnsResp := &dnsResponseData{}
	_, err := c.forwardDNSSingle(data, req, qi, up, dnsResp, out)
	if err == nil {
		t.Fatal("expected error when all race_tag dialers fail")
	}
	if !strings.Contains(err.Error(), "all 2 race candidates failed") {
		t.Fatalf("unexpected error: %v", err)
	}
	if proxyA.calls.Load() != 1 || proxyB.calls.Load() != 1 {
		t.Fatalf("expected both dialers attempted once, got a=%d b=%d", proxyA.calls.Load(), proxyB.calls.Load())
	}
}

func TestDNSDialerRaceStaticUpstreamSkipped(t *testing.T) {
	proxyA := newDNSMockProxy("primary", 0, netip.MustParseAddr("198.51.100.1"), nil)
	proxyB := newDNSMockProxy("backup", 0, netip.MustParseAddr("203.0.113.2"), nil)

	c, _, _, _ := newDNSDialerRaceFixture(t,
		[]*dnsMockProxy{proxyA, proxyB},
		[]*dialer.Annotation{
			{RaceTag: "hk", RaceDelay: 0, HasRaceDelay: true},
			{RaceTag: "hk", RaceDelay: 0, HasRaceDelay: true},
		},
	)
	staticEntryIP := netip.MustParseAddr("192.0.2.55")
	routing, err := dns.New(&config.Dns{
		Static: map[string]config.DnsStaticEntry{
			"local": {A: []string{staticEntryIP.String()}, TTL: 60},
		},
		Routing: config.DnsRouting{
			Request:  config.DnsRequestRouting{Fallback: "local"},
			Response: config.DnsResponseRouting{Fallback: "accept"},
		},
	}, &dns.NewOption{}, nil)
	if err != nil {
		t.Fatalf("dns.New: %v", err)
	}
	c.routing = routing
	staticUp := &dns.Upstream{
		Scheme:   dns.UpstreamScheme_Static,
		Hostname: "local",
	}

	const qname = "static.example.com"
	data := buildRaceDNSQuery(t, qname, dnswire.TypeA)
	qi := queryInfo{qname: qname, qtype: dnswire.TypeA}
	req := ObtainDnsRequest(netip.MustParseAddrPort("192.168.1.10:50000"), netip.MustParseAddrPort("8.8.8.8:53"), &bpfRoutingResult{}, false)
	defer RecycleDnsRequest(req)

	out := &dialArgument{}
	dnsResp := &dnsResponseData{}
	if _, err := c.forwardDNSSingle(data, req, qi, staticUp, dnsResp, out); err != nil {
		t.Fatalf("forwardDNSSingle (static): %v", err)
	}
	ips, _ := dnsAnswers(dnsResp.respData)
	if dnsResp.respData != nil && dnsResp.fromPool {
		putDnsRespBuf(dnsResp.respData)
	}
	if len(ips) != 1 || ips[0] != staticEntryIP {
		t.Fatalf("got static IPs %v, want [%v]", ips, staticEntryIP)
	}
	if proxyA.calls.Load() != 0 || proxyB.calls.Load() != 0 {
		t.Fatalf("static upstream must never dial proxies, got a=%d b=%d", proxyA.calls.Load(), proxyB.calls.Load())
	}
}

func TestDNSDialerRaceAAAASkipsNoIpv6BeyondMaxCandidates(t *testing.T) {
	ip6Primary := netip.MustParseAddr("2001:db8::10")
	ip6Backup := netip.MustParseAddr("2001:db8::20")
	proxyPrimary := newDNSMockProxy("primary-v6", 350*time.Millisecond, ip6Primary, nil)
	proxyV4a := newDNSMockProxy("v4-backup-1", 0, netip.MustParseAddr("2001:db8::1"), nil)
	proxyV4b := newDNSMockProxy("v4-backup-2", 0, netip.MustParseAddr("2001:db8::2"), nil)
	proxyV6 := newDNSMockProxy("v6-backup-3", 10*time.Millisecond, ip6Backup, nil)

	c, _, dialers, up := newDNSDialerRaceFixture(t,
		[]*dnsMockProxy{proxyPrimary, proxyV4a, proxyV4b, proxyV6},
		[]*dialer.Annotation{
			{RaceTag: "hk", RaceDelay: 0, HasRaceDelay: true},
			{RaceTag: "hk", RaceDelay: 0, HasRaceDelay: true, Priority: 100},
			{RaceTag: "hk", RaceDelay: 0, HasRaceDelay: true, Priority: 90},
			{RaceTag: "hk", RaceDelay: 0, HasRaceDelay: true, Priority: 1},
		},
	)
	setTestDialerNoIpv6(t, dialers[0], false)
	setTestDialerNoIpv6(t, dialers[1], true)
	setTestDialerNoIpv6(t, dialers[2], true)
	setTestDialerNoIpv6(t, dialers[3], false)

	const qname = "aaaa-beyond-cap.example.com"
	data := buildRaceDNSQuery(t, qname, dnswire.TypeAAAA)
	qi := queryInfo{qname: qname, qtype: dnswire.TypeAAAA}
	req := ObtainDnsRequest(netip.MustParseAddrPort("192.168.1.10:50000"), netip.MustParseAddrPort("8.8.8.8:53"), &bpfRoutingResult{}, false)
	defer RecycleDnsRequest(req)

	out := &dialArgument{}
	dnsResp := &dnsResponseData{}
	if _, err := c.forwardDNSSingle(data, req, qi, up, dnsResp, out); err != nil {
		t.Fatalf("forwardDNSSingle: %v", err)
	}
	ips, _ := dnsAnswers(dnsResp.respData)
	if dnsResp.respData != nil && dnsResp.fromPool {
		putDnsRespBuf(dnsResp.respData)
	}
	if out.Dialer != dialers[3] || len(ips) != 1 || ips[0] != ip6Backup {
		t.Fatalf("expected v6-backup-3 beyond cap to win, got dialer=%v ips=%v", out.Dialer.Name, ips)
	}
	if proxyV4a.calls.Load() != 0 || proxyV4b.calls.Load() != 0 {
		t.Fatalf("NoIpv6 backups must be skipped, got v4a=%d v4b=%d", proxyV4a.calls.Load(), proxyV4b.calls.Load())
	}
}

func TestDNSDialerRaceAllFailPrefersPrimary(t *testing.T) {
	proxyA := newDNSMockProxy("primary-slow-fail", 0, netip.Addr{}, &net.OpError{Op: "dial", Net: "udp", Err: errors.New("primary-boom")})
	proxyB := newDNSMockProxy("backup-fast-fail", 0, netip.Addr{}, errors.New("backup-boom"))

	c, _, dialers, up := newDNSDialerRaceFixture(t,
		[]*dnsMockProxy{proxyA, proxyB},
		[]*dialer.Annotation{
			{RaceTag: "hk", RaceDelay: 0, HasRaceDelay: true},
			{RaceTag: "hk", RaceDelay: 0, HasRaceDelay: true},
		},
	)

	// Force primary error to arrive cleanly inside primary-vs-backup all-fail:
	// primary has a delayed dial error via custom mock.
	delayedErr := make(chan struct{})
	proxyA.dialErr = nil
	dialers[0].Dialer = &delayedFailProxy{
		name:  "primary-slow-fail",
		delay: 40 * time.Millisecond,
		err:   &net.OpError{Op: "dial", Net: "udp", Err: errors.New("primary-boom")},
		done:  delayedErr,
	}
	t.Cleanup(func() { close(delayedErr) })

	const qname = "all-fail-primary.example.com"
	data := buildRaceDNSQuery(t, qname, dnswire.TypeA)
	qi := queryInfo{qname: qname, qtype: dnswire.TypeA}
	req := ObtainDnsRequest(netip.MustParseAddrPort("192.168.1.10:50000"), netip.MustParseAddrPort("8.8.8.8:53"), &bpfRoutingResult{}, false)
	defer RecycleDnsRequest(req)

	out := &dialArgument{}
	dnsResp := &dnsResponseData{}
	_, err := c.forwardDNSSingle(data, req, qi, up, dnsResp, out)
	if err == nil {
		t.Fatal("expected error when all race_tag dialers fail")
	}
	if !strings.Contains(err.Error(), "primary-boom") {
		t.Fatalf("expected all-fail error to prefer primary error, got: %v", err)
	}
}

type delayedFailProxy struct {
	netproxy.Dialer
	name  string
	delay time.Duration
	err   error
	done  chan struct{}
}

func (p *delayedFailProxy) Alive() bool       { return true }
func (p *delayedFailProxy) Name() string      { return p.name }
func (p *delayedFailProxy) Disconnect() error { return nil }
func (p *delayedFailProxy) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	t := time.NewTimer(p.delay)
	defer t.Stop()
	select {
	case <-t.C:
	case <-ctx.Done():
	case <-p.done:
	}
	return nil, p.err
}
func (p *delayedFailProxy) ListenPacket(ctx context.Context, address string) (net.PacketConn, error) {
	return nil, p.err
}

func TestDNSDialerRaceEcsPolicyIsolation(t *testing.T) {
	ipStrip := netip.MustParseAddr("198.51.100.31")
	ipEcs := netip.MustParseAddr("203.0.113.32")
	proxyA := newDNSMockProxy("ecs-strip-slow", 350*time.Millisecond, ipStrip, nil)
	proxyB := newDNSMockProxy("ecs-cidr-fast", 10*time.Millisecond, ipEcs, nil)

	c, grp, dialers, up := newDNSDialerRaceFixture(t,
		[]*dnsMockProxy{proxyA, proxyB},
		[]*dialer.Annotation{
			{
				DnsCacheTag:  "mixcache",
				RaceTag:      "mix",
				RaceDelay:    0,
				HasRaceDelay: true,
				Ecs:          &dialer.EcsSpec{Strip: true, Key: dialer.EcsModeStrip},
			},
			{
				DnsCacheTag:  "mixcache",
				RaceTag:      "mix",
				RaceDelay:    0,
				HasRaceDelay: true,
				Ecs:          &dialer.EcsSpec{Prefix: netip.MustParsePrefix("203.0.113.0/24"), Key: "203.0.113.0/24"},
			},
		},
	)

	const qname = "ecs-iso.example.com"
	data := buildRaceDNSQuery(t, qname, dnswire.TypeA)
	qi := queryInfo{qname: qname, qtype: dnswire.TypeA}
	req := ObtainDnsRequest(netip.MustParseAddrPort("192.168.1.10:50000"), netip.MustParseAddrPort("8.8.8.8:53"), &bpfRoutingResult{}, false)
	defer RecycleDnsRequest(req)

	out := &dialArgument{}
	dnsResp := &dnsResponseData{}
	if _, err := c.forwardDNSSingle(data, req, qi, up, dnsResp, out); err != nil {
		t.Fatalf("forwardDNSSingle: %v", err)
	}
	if dnsResp.respData != nil && dnsResp.fromPool {
		putDnsRespBuf(dnsResp.respData)
	}
	if out.Dialer != dialers[1] {
		t.Fatalf("expected ecs-cidr backup to win, got %v", out.Dialer.Name)
	}

	keyStrip := c.GetHashKey(qname, dnswire.TypeA, grp, dialers[0])
	keyEcs := c.GetHashKey(qname, dnswire.TypeA, grp, dialers[1])
	if keyStrip == keyEcs {
		t.Fatal("different ecs policies must produce distinct cache keys")
	}
	waitForCondition(t, 2*time.Second, "strip loser finishes and caches ipStrip", func() bool {
		_, _, ok := c.dnsCache.PeekEntry(keyStrip, time.Now())
		return ok
	})
	entryEcs, _, okEcs := c.dnsCache.PeekEntry(keyEcs, time.Now())
	entryStrip, _, okStrip := c.dnsCache.PeekEntry(keyStrip, time.Now())
	if !okEcs || !okStrip {
		t.Fatalf("expected both ecs cache entries populated, ecs=%v strip=%v", okEcs, okStrip)
	}
	ecsData, _ := copyResponseFromCacheAt(entryEcs, time.Now())
	ecsIPs, _ := dnsAnswers(ecsData)
	putDnsRespBuf(ecsData)
	stripData, _ := copyResponseFromCacheAt(entryStrip, time.Now())
	stripIPs, _ := dnsAnswers(stripData)
	putDnsRespBuf(stripData)
	if len(ecsIPs) != 1 || ecsIPs[0] != ipEcs {
		t.Fatalf("ecs cache stored %v, want [%v]", ecsIPs, ipEcs)
	}
	if len(stripIPs) != 1 || stripIPs[0] != ipStrip {
		t.Fatalf("strip cache stored %v, want [%v]", stripIPs, ipStrip)
	}
}

func TestDNSRaceGroupExpandsRaceTagBackups(t *testing.T) {
	ipSG := netip.MustParseAddr("198.51.100.41")
	ipJP := netip.MustParseAddr("203.0.113.42")
	proxyA := newDNSMockProxy("grp-sg-slow", 350*time.Millisecond, ipSG, nil)
	proxyB := newDNSMockProxy("grp-jp-fast", 10*time.Millisecond, ipJP, nil)

	c, grp, dialers, up1 := newDNSDialerRaceFixture(t,
		[]*dnsMockProxy{proxyA, proxyB},
		[]*dialer.Annotation{
			{DnsCacheTag: "sg", RaceTag: "mix", RaceDelay: 30 * time.Millisecond, HasRaceDelay: true},
			{DnsCacheTag: "jp", RaceTag: "mix", RaceDelay: 30 * time.Millisecond, HasRaceDelay: true},
		},
	)
	up2 := &dns.Upstream{
		Scheme:   dns.UpstreamScheme_UDP,
		Hostname: "1.1.1.1",
		Port:     53,
		Ip4:      netip.MustParseAddr("1.1.1.1"),
	}

	const qname = "race-grp-expand.example.com"
	data := buildRaceDNSQuery(t, qname, dnswire.TypeA)
	qi := queryInfo{qname: qname, qtype: dnswire.TypeA}
	req := ObtainDnsRequest(netip.MustParseAddrPort("192.168.1.10:50000"), netip.MustParseAddrPort("8.8.8.8:53"), &bpfRoutingResult{}, false)
	defer RecycleDnsRequest(req)

	out := &dialArgument{}
	dnsResp := &dnsResponseData{}
	if _, err := c.forwardDNSRaceGroup(data, req, qi, []*dns.Upstream{up1, up2}, dnsResp, out); err != nil {
		t.Fatalf("forwardDNSRaceGroup: %v", err)
	}
	ips, _ := dnsAnswers(dnsResp.respData)
	if dnsResp.respData != nil && dnsResp.fromPool {
		putDnsRespBuf(dnsResp.respData)
	}
	if out.Dialer != dialers[1] {
		t.Fatalf("expected backup jp dialer to win inside race group, got %v", out.Dialer.Name)
	}
	if len(ips) != 1 || ips[0] != ipJP {
		t.Fatalf("got IPs %v, want [%v]", ips, ipJP)
	}

	keySG := c.GetHashKey(qname, dnswire.TypeA, grp, dialers[0])
	keyJP := c.GetHashKey(qname, dnswire.TypeA, grp, dialers[1])
	entryJP, expiredJP, okJP := c.dnsCache.PeekEntry(keyJP, time.Now())
	if !okJP || expiredJP {
		t.Fatalf("expected fresh jp cache entry, got ok=%v expired=%v", okJP, expiredJP)
	}
	jpData, _ := copyResponseFromCacheAt(entryJP, time.Now())
	jpIPs, _ := dnsAnswers(jpData)
	putDnsRespBuf(jpData)
	if len(jpIPs) != 1 || jpIPs[0] != ipJP {
		t.Fatalf("jp cache stored %v, want [%v]", jpIPs, ipJP)
	}

	waitForCondition(t, 2*time.Second, "sg primary finishes and caches ipSG", func() bool {
		_, _, ok := c.dnsCache.PeekEntry(keySG, time.Now())
		return ok
	})
	entrySG, _, _ := c.dnsCache.PeekEntry(keySG, time.Now())
	sgData, _ := copyResponseFromCacheAt(entrySG, time.Now())
	sgIPs, _ := dnsAnswers(sgData)
	putDnsRespBuf(sgData)
	if len(sgIPs) != 1 || sgIPs[0] != ipSG {
		t.Fatalf("sg cache stored %v, want [%v]", sgIPs, ipSG)
	}
}

func TestDNSRaceGroupPerMemberDistinctRaceDelay(t *testing.T) {
	common.InitMetrics()
	opt := &dialer.GlobalOption{
		CheckOptionsProvider: dialer.NewStaticCheckOptionsProvider(dialer.CheckOptions{
			UdpCheckDns:   []string{"1.1.1.1:53"},
			CheckInterval: time.Hour,
		}),
	}
	ipFast := netip.MustParseAddr("203.0.113.52")
	p1Primary := newDNSMockProxy("u1-p", 400*time.Millisecond, netip.MustParseAddr("198.51.100.51"), nil)
	p1Backup := newDNSMockProxy("u1-b", 10*time.Millisecond, ipFast, nil)
	p2Primary := newDNSMockProxy("u2-p", 400*time.Millisecond, netip.MustParseAddr("198.51.100.53"), nil)
	p2Backup := newDNSMockProxy("u2-b", 0, netip.MustParseAddr("203.0.113.54"), nil)
	proxies := []*dnsMockProxy{p1Primary, p1Backup, p2Primary, p2Backup}

	d1p := dialer.NewDialer(p1Primary, opt, &dialer.Property{Property: D.Property{Name: p1Primary.name}}, false)
	d1b := dialer.NewDialer(p1Backup, opt, &dialer.Property{Property: D.Property{Name: p1Backup.name}}, false)
	d2p := dialer.NewDialer(p2Primary, opt, &dialer.Property{Property: D.Property{Name: p2Primary.name}}, false)
	d2b := dialer.NewDialer(p2Backup, opt, &dialer.Property{Property: D.Property{Name: p2Backup.name}}, false)

	grp1 := outbound.NewDialerGroup(opt, "grp1", []*dialer.Dialer{d1p, d1b}, []*dialer.Annotation{
		{RaceTag: "t1", RaceDelay: 25 * time.Millisecond, HasRaceDelay: true},
		{RaceTag: "t1", RaceDelay: 25 * time.Millisecond, HasRaceDelay: true},
	}, dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed, FixedIndex: 0}, func(bool, *common.NetworkType) {})
	grp2 := outbound.NewDialerGroup(opt, "grp2", []*dialer.Dialer{d2p, d2b}, []*dialer.Annotation{
		{RaceTag: "t2", RaceDelay: 500 * time.Millisecond, HasRaceDelay: true},
		{RaceTag: "t2", RaceDelay: 500 * time.Millisecond, HasRaceDelay: true},
	}, dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed, FixedIndex: 0}, func(bool, *common.NetworkType) {})

	up1 := &dns.Upstream{Scheme: dns.UpstreamScheme_UDP, Hostname: "8.8.8.8", Port: 53, Ip4: netip.MustParseAddr("8.8.8.8")}
	up2 := &dns.Upstream{Scheme: dns.UpstreamScheme_UDP, Hostname: "1.1.1.1", Port: 53, Ip4: netip.MustParseAddr("1.1.1.1")}
	c := &DnsController{
		enableCache:      true,
		dnsCache:         NewCommonDnsCache(),
		dnsCacheHashSeed: maphash.MakeSeed(),
		routing:          &dns.Dns{},
		matchBitmap:      func(string, []uint32) {},
		bestDialerChooser: func(req *dnsRequest, upstream *dns.Upstream, outArg *dialArgument) error {
			if upstream == up1 {
				outArg.Outbound, outArg.Dialer = grp1, d1p
			} else {
				outArg.Outbound, outArg.Dialer = grp2, d2p
			}
			outArg.networkType = common.NETWORK_UDP4
			outArg.Target = netip.AddrPortFrom(upstream.Ip4, upstream.Port)
			return nil
		},
	}
	t.Cleanup(func() {
		for _, p := range proxies {
			p.close()
		}
		_ = c.Close()
		for _, d := range []*dialer.Dialer{d1p, d1b, d2p, d2b} {
			_ = d.Close()
		}
	})

	const qname = "race-grp-distinct-delay.example.com"
	data := buildRaceDNSQuery(t, qname, dnswire.TypeA)
	qi := queryInfo{qname: qname, qtype: dnswire.TypeA}
	req := ObtainDnsRequest(netip.MustParseAddrPort("192.168.1.10:50000"), netip.MustParseAddrPort("8.8.8.8:53"), &bpfRoutingResult{}, false)
	defer RecycleDnsRequest(req)

	out := &dialArgument{}
	dnsResp := &dnsResponseData{}
	winUp, err := c.forwardDNSRaceGroup(data, req, qi, []*dns.Upstream{up1, up2}, dnsResp, out)
	if err != nil {
		t.Fatalf("forwardDNSRaceGroup: %v", err)
	}
	ips, _ := dnsAnswers(dnsResp.respData)
	if dnsResp.respData != nil && dnsResp.fromPool {
		putDnsRespBuf(dnsResp.respData)
	}
	if winUp != up1 || out.Dialer != d1b || len(ips) != 1 || ips[0] != ipFast {
		t.Fatalf("expected up1/u1-b to win, got up=%v dialer=%v ips=%v", winUp, out.Dialer.Name, ips)
	}
	waitForCondition(t, time.Second, "both primaries launched immediately", func() bool {
		return p1Primary.calls.Load() == 1 && p2Primary.calls.Load() == 1
	})
	if p1Backup.calls.Load() != 1 {
		t.Fatalf("expected u1 backup launched after 25ms, got %d", p1Backup.calls.Load())
	}
	time.Sleep(15 * time.Millisecond)
	if p2Backup.calls.Load() != 0 {
		t.Fatalf("expected u2 backup (500ms delay) never dialed, got %d", p2Backup.calls.Load())
	}
}

func TestDNSRaceGroupEarlyPrimaryFailureTriggersOnlyItsOwnBackups(t *testing.T) {
	common.InitMetrics()
	opt := &dialer.GlobalOption{
		CheckOptionsProvider: dialer.NewStaticCheckOptionsProvider(dialer.CheckOptions{
			UdpCheckDns:   []string{"1.1.1.1:53"},
			CheckInterval: time.Hour,
		}),
	}
	ipRescue := netip.MustParseAddr("203.0.113.62")
	p1Primary := newDNSMockProxy("u1-fail", 0, netip.Addr{}, errors.New("u1 boom"))
	p1Backup := newDNSMockProxy("u1-rescue", 10*time.Millisecond, ipRescue, nil)
	p2Primary := newDNSMockProxy("u2-slow", 400*time.Millisecond, netip.MustParseAddr("198.51.100.63"), nil)
	p2Backup := newDNSMockProxy("u2-untouched", 0, netip.MustParseAddr("203.0.113.64"), nil)
	proxies := []*dnsMockProxy{p1Primary, p1Backup, p2Primary, p2Backup}

	d1p := dialer.NewDialer(p1Primary, opt, &dialer.Property{Property: D.Property{Name: p1Primary.name}}, false)
	d1b := dialer.NewDialer(p1Backup, opt, &dialer.Property{Property: D.Property{Name: p1Backup.name}}, false)
	d2p := dialer.NewDialer(p2Primary, opt, &dialer.Property{Property: D.Property{Name: p2Primary.name}}, false)
	d2b := dialer.NewDialer(p2Backup, opt, &dialer.Property{Property: D.Property{Name: p2Backup.name}}, false)

	grp1 := outbound.NewDialerGroup(opt, "grp1", []*dialer.Dialer{d1p, d1b}, []*dialer.Annotation{
		{RaceTag: "t1", RaceDelay: 5 * time.Second, HasRaceDelay: true},
		{RaceTag: "t1", RaceDelay: 5 * time.Second, HasRaceDelay: true},
	}, dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed, FixedIndex: 0}, func(bool, *common.NetworkType) {})
	grp2 := outbound.NewDialerGroup(opt, "grp2", []*dialer.Dialer{d2p, d2b}, []*dialer.Annotation{
		{RaceTag: "t2", RaceDelay: 5 * time.Second, HasRaceDelay: true},
		{RaceTag: "t2", RaceDelay: 5 * time.Second, HasRaceDelay: true},
	}, dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed, FixedIndex: 0}, func(bool, *common.NetworkType) {})

	up1 := &dns.Upstream{Scheme: dns.UpstreamScheme_UDP, Hostname: "8.8.8.8", Port: 53, Ip4: netip.MustParseAddr("8.8.8.8")}
	up2 := &dns.Upstream{Scheme: dns.UpstreamScheme_UDP, Hostname: "1.1.1.1", Port: 53, Ip4: netip.MustParseAddr("1.1.1.1")}
	c := &DnsController{
		enableCache:      true,
		dnsCache:         NewCommonDnsCache(),
		dnsCacheHashSeed: maphash.MakeSeed(),
		routing:          &dns.Dns{},
		matchBitmap:      func(string, []uint32) {},
		bestDialerChooser: func(req *dnsRequest, upstream *dns.Upstream, outArg *dialArgument) error {
			if upstream == up1 {
				outArg.Outbound, outArg.Dialer = grp1, d1p
			} else {
				outArg.Outbound, outArg.Dialer = grp2, d2p
			}
			outArg.networkType = common.NETWORK_UDP4
			outArg.Target = netip.AddrPortFrom(upstream.Ip4, upstream.Port)
			return nil
		},
	}
	t.Cleanup(func() {
		for _, p := range proxies {
			p.close()
		}
		_ = c.Close()
		for _, d := range []*dialer.Dialer{d1p, d1b, d2p, d2b} {
			_ = d.Close()
		}
	})

	const qname = "race-grp-own-backup.example.com"
	data := buildRaceDNSQuery(t, qname, dnswire.TypeA)
	qi := queryInfo{qname: qname, qtype: dnswire.TypeA}
	req := ObtainDnsRequest(netip.MustParseAddrPort("192.168.1.10:50000"), netip.MustParseAddrPort("8.8.8.8:53"), &bpfRoutingResult{}, false)
	defer RecycleDnsRequest(req)

	start := time.Now()
	out := &dialArgument{}
	dnsResp := &dnsResponseData{}
	winUp, err := c.forwardDNSRaceGroup(data, req, qi, []*dns.Upstream{up1, up2}, dnsResp, out)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("forwardDNSRaceGroup: %v", err)
	}
	ips, _ := dnsAnswers(dnsResp.respData)
	if dnsResp.respData != nil && dnsResp.fromPool {
		putDnsRespBuf(dnsResp.respData)
	}
	if elapsed >= 500*time.Millisecond {
		t.Fatalf("expected 0ms fast failover for u1 backup, took %v", elapsed)
	}
	if winUp != up1 || out.Dialer != d1b || len(ips) != 1 || ips[0] != ipRescue {
		t.Fatalf("expected up1/u1-rescue to win, got up=%v dialer=%v ips=%v", winUp, out.Dialer.Name, ips)
	}
	if p2Backup.calls.Load() != 0 {
		t.Fatalf("u1 failure must NOT launch u2 backup, got %d calls", p2Backup.calls.Load())
	}
}

func TestDNSDialerRaceConcurrentBackupsWithEqualDelay(t *testing.T) {
	ip3 := netip.MustParseAddr("203.0.113.73")
	p1 := newDNSMockProxy("d1", 400*time.Millisecond, netip.MustParseAddr("198.51.100.71"), nil)
	p2 := newDNSMockProxy("d2", 400*time.Millisecond, netip.MustParseAddr("198.51.100.72"), nil)
	p3 := newDNSMockProxy("d3", 10*time.Millisecond, ip3, nil)

	c, _, dialers, up := newDNSDialerRaceFixture(t,
		[]*dnsMockProxy{p1, p2, p3},
		[]*dialer.Annotation{
			{RaceTag: "hk", RaceDelay: 5 * time.Second, HasRaceDelay: true, Priority: 3},
			{RaceTag: "hk", RaceDelay: 35 * time.Millisecond, HasRaceDelay: true, Priority: 2},
			{RaceTag: "hk", RaceDelay: 35 * time.Millisecond, HasRaceDelay: true, Priority: 1},
		},
	)

	const qname = "dns-concurrent-backups.example.com"
	data := buildRaceDNSQuery(t, qname, dnswire.TypeA)
	qi := queryInfo{qname: qname, qtype: dnswire.TypeA}
	req := ObtainDnsRequest(netip.MustParseAddrPort("192.168.1.10:50000"), netip.MustParseAddrPort("8.8.8.8:53"), &bpfRoutingResult{}, false)
	defer RecycleDnsRequest(req)

	start := time.Now()
	p1.startTime, p2.startTime, p3.startTime = start, start, start
	out := &dialArgument{}
	dnsResp := &dnsResponseData{}
	if _, err := c.forwardDNSSingle(data, req, qi, up, dnsResp, out); err != nil {
		t.Fatalf("forwardDNSSingle: %v", err)
	}
	elapsed := time.Since(start)
	ips, _ := dnsAnswers(dnsResp.respData)
	if dnsResp.respData != nil && dnsResp.fromPool {
		putDnsRespBuf(dnsResp.respData)
	}
	if out.Dialer != dialers[2] || len(ips) != 1 || ips[0] != ip3 {
		t.Fatalf("expected d3 to win concurrently with d2 after backup delay, got dialer=%v ips=%v", out.Dialer.Name, ips)
	}
	if elapsed >= 250*time.Millisecond {
		t.Fatalf("expected primary's 5s delay ignored and d2+d3 launched after 35ms, took %v", elapsed)
	}
	waitForCondition(t, time.Second, "d2 and d3 both launched concurrently", func() bool {
		return p2.calls.Load() == 1 && p3.calls.Load() == 1 && p2.firstDialNs.Load() > 0 && p3.firstDialNs.Load() > 0
	})
	d2At := time.Duration(p2.firstDialNs.Load() - 1)
	d3At := time.Duration(p3.firstDialNs.Load() - 1)
	if diff := d2At - d3At; diff > 150*time.Millisecond || diff < -150*time.Millisecond {
		t.Fatalf("expected d2 and d3 launched concurrently, got d2=%v d3=%v (diff=%v)", d2At, d3At, diff)
	}
}

func TestDNSDialerRaceZeroBackupDelayLaunchesAllThreeImmediately(t *testing.T) {
	ip3 := netip.MustParseAddr("203.0.113.83")
	p1 := newDNSMockProxy("d1", 400*time.Millisecond, netip.MustParseAddr("198.51.100.81"), nil)
	p2 := newDNSMockProxy("d2", 400*time.Millisecond, netip.MustParseAddr("198.51.100.82"), nil)
	p3 := newDNSMockProxy("d3", 10*time.Millisecond, ip3, nil)

	c, _, dialers, up := newDNSDialerRaceFixture(t,
		[]*dnsMockProxy{p1, p2, p3},
		[]*dialer.Annotation{
			{RaceTag: "hk", RaceDelay: 5 * time.Second, HasRaceDelay: true, Priority: 3},
			{RaceTag: "hk", RaceDelay: 0, HasRaceDelay: true, Priority: 2},
			{RaceTag: "hk", RaceDelay: 0, HasRaceDelay: true, Priority: 1},
		},
	)

	const qname = "dns-zero-delay-3.example.com"
	data := buildRaceDNSQuery(t, qname, dnswire.TypeA)
	qi := queryInfo{qname: qname, qtype: dnswire.TypeA}
	req := ObtainDnsRequest(netip.MustParseAddrPort("192.168.1.10:50000"), netip.MustParseAddrPort("8.8.8.8:53"), &bpfRoutingResult{}, false)
	defer RecycleDnsRequest(req)

	start := time.Now()
	p1.startTime, p2.startTime, p3.startTime = start, start, start
	out := &dialArgument{}
	dnsResp := &dnsResponseData{}
	if _, err := c.forwardDNSSingle(data, req, qi, up, dnsResp, out); err != nil {
		t.Fatalf("forwardDNSSingle: %v", err)
	}
	elapsed := time.Since(start)
	ips, _ := dnsAnswers(dnsResp.respData)
	if dnsResp.respData != nil && dnsResp.fromPool {
		putDnsRespBuf(dnsResp.respData)
	}
	if out.Dialer != dialers[2] || len(ips) != 1 || ips[0] != ip3 {
		t.Fatalf("expected d3 win, got dialer=%v ips=%v", out.Dialer.Name, ips)
	}
	if elapsed >= 250*time.Millisecond {
		t.Fatalf("expected immediate launch of all three, took %v", elapsed)
	}
	waitForCondition(t, time.Second, "all three launched immediately", func() bool {
		return p1.calls.Load() == 1 && p2.calls.Load() == 1 && p3.calls.Load() == 1 &&
			p1.firstDialNs.Load() > 0 && p2.firstDialNs.Load() > 0 && p3.firstDialNs.Load() > 0
	})
	d1At := time.Duration(p1.firstDialNs.Load() - 1)
	d2At := time.Duration(p2.firstDialNs.Load() - 1)
	d3At := time.Duration(p3.firstDialNs.Load() - 1)
	for _, pair := range [][2]time.Duration{{d1At, d2At}, {d1At, d3At}, {d2At, d3At}} {
		if diff := pair[0] - pair[1]; diff > 150*time.Millisecond || diff < -150*time.Millisecond {
			t.Fatalf("expected all three launched concurrently, got d1=%v d2=%v d3=%v", d1At, d2At, d3At)
		}
	}
}

func TestDNSDialerRaceEarlyPrimaryFailureLaunchesBothBackups(t *testing.T) {
	ip3 := netip.MustParseAddr("203.0.113.99")
	p1 := newDNSMockProxy("d1", 0, netip.Addr{}, errors.New("d1 boom"))
	p2 := newDNSMockProxy("d2", 400*time.Millisecond, netip.MustParseAddr("198.51.100.98"), nil)
	p3 := newDNSMockProxy("d3", 10*time.Millisecond, ip3, nil)

	c, _, dialers, up := newDNSDialerRaceFixture(t,
		[]*dnsMockProxy{p1, p2, p3},
		[]*dialer.Annotation{
			{RaceTag: "hk", RaceDelay: 5 * time.Second, HasRaceDelay: true, Priority: 3},
			{RaceTag: "hk", RaceDelay: 5 * time.Second, HasRaceDelay: true, Priority: 2},
			{RaceTag: "hk", RaceDelay: 5 * time.Second, HasRaceDelay: true, Priority: 1},
		},
	)

	const qname = "dns-primary-fail-both-backups.example.com"
	data := buildRaceDNSQuery(t, qname, dnswire.TypeA)
	qi := queryInfo{qname: qname, qtype: dnswire.TypeA}
	req := ObtainDnsRequest(netip.MustParseAddrPort("192.168.1.10:50000"), netip.MustParseAddrPort("8.8.8.8:53"), &bpfRoutingResult{}, false)
	defer RecycleDnsRequest(req)

	start := time.Now()
	p1.startTime, p2.startTime, p3.startTime = start, start, start
	out := &dialArgument{}
	dnsResp := &dnsResponseData{}
	if _, err := c.forwardDNSSingle(data, req, qi, up, dnsResp, out); err != nil {
		t.Fatalf("forwardDNSSingle: %v", err)
	}
	elapsed := time.Since(start)
	ips, _ := dnsAnswers(dnsResp.respData)
	if dnsResp.respData != nil && dnsResp.fromPool {
		putDnsRespBuf(dnsResp.respData)
	}
	if out.Dialer != dialers[2] || len(ips) != 1 || ips[0] != ip3 {
		t.Fatalf("expected d3 rescue after d1 failed, got dialer=%v ips=%v", out.Dialer.Name, ips)
	}
	if elapsed >= 400*time.Millisecond {
		t.Fatalf("expected immediate 0ms launch of d2 and d3 after d1 failed, took %v", elapsed)
	}
	waitForCondition(t, time.Second, "both d2 and d3 launched concurrently", func() bool {
		return p2.calls.Load() == 1 && p3.calls.Load() == 1 && p2.firstDialNs.Load() > 0 && p3.firstDialNs.Load() > 0
	})
	d2At := time.Duration(p2.firstDialNs.Load() - 1)
	d3At := time.Duration(p3.firstDialNs.Load() - 1)
	if diff := d2At - d3At; diff > 150*time.Millisecond || diff < -150*time.Millisecond {
		t.Fatalf("expected d2 and d3 launched concurrently after d1 failed, got d2=%v d3=%v (diff=%v)", d2At, d3At, diff)
	}
}

func TestDNSDialerRaceAAAASkipsMiddleNoIpv6(t *testing.T) {
	ip6Third := netip.MustParseAddr("2001:db8::303")
	p1 := newDNSMockProxy("v6-1", 400*time.Millisecond, netip.MustParseAddr("2001:db8::301"), nil)
	p2 := newDNSMockProxy("v4-2", 0, netip.MustParseAddr("2001:db8::302"), nil)
	p3 := newDNSMockProxy("v6-3", 10*time.Millisecond, ip6Third, nil)

	c, _, dialers, up := newDNSDialerRaceFixture(t,
		[]*dnsMockProxy{p1, p2, p3},
		[]*dialer.Annotation{
			{RaceTag: "hk", RaceDelay: 5 * time.Second, HasRaceDelay: true, Priority: 3},
			{RaceTag: "hk", RaceDelay: 5 * time.Second, HasRaceDelay: true, Priority: 2},
			{RaceTag: "hk", RaceDelay: 25 * time.Millisecond, HasRaceDelay: true, Priority: 1},
		},
	)
	setTestDialerNoIpv6(t, dialers[0], false)
	setTestDialerNoIpv6(t, dialers[1], true)
	setTestDialerNoIpv6(t, dialers[2], false)

	const qname = "dns-aaaa-skip2.example.com"
	data := buildRaceDNSQuery(t, qname, dnswire.TypeAAAA)
	qi := queryInfo{qname: qname, qtype: dnswire.TypeAAAA}
	req := ObtainDnsRequest(netip.MustParseAddrPort("192.168.1.10:50000"), netip.MustParseAddrPort("8.8.8.8:53"), &bpfRoutingResult{}, false)
	defer RecycleDnsRequest(req)

	start := time.Now()
	out := &dialArgument{}
	dnsResp := &dnsResponseData{}
	if _, err := c.forwardDNSSingle(data, req, qi, up, dnsResp, out); err != nil {
		t.Fatalf("forwardDNSSingle: %v", err)
	}
	elapsed := time.Since(start)
	ips, _ := dnsAnswers(dnsResp.respData)
	if dnsResp.respData != nil && dnsResp.fromPool {
		putDnsRespBuf(dnsResp.respData)
	}
	if out.Dialer != dialers[2] || len(ips) != 1 || ips[0] != ip6Third {
		t.Fatalf("expected v6-3 win after its 25ms backup delay, got dialer=%v ips=%v", out.Dialer.Name, ips)
	}
	if p2.calls.Load() != 0 {
		t.Fatalf("NoIpv6 middle backup v4-2 must be skipped, got %d calls", p2.calls.Load())
	}
	if elapsed >= 500*time.Millisecond {
		t.Fatalf("expected v6-3 launched after its own 25ms delay (ignoring v6-1's and v4-2's 5s delays): took %v", elapsed)
	}
}

func TestDNSRaceGroupConcurrentBackupsWithEqualDelay(t *testing.T) {
	common.InitMetrics()
	opt := &dialer.GlobalOption{
		CheckOptionsProvider: dialer.NewStaticCheckOptionsProvider(dialer.CheckOptions{
			UdpCheckDns:   []string{"1.1.1.1:53"},
			CheckInterval: time.Hour,
		}),
	}
	ipWin := netip.MustParseAddr("203.0.113.123")
	p1a := newDNSMockProxy("u1-1", 400*time.Millisecond, netip.MustParseAddr("198.51.100.121"), nil)
	p1b := newDNSMockProxy("u1-2", 400*time.Millisecond, netip.MustParseAddr("198.51.100.122"), nil)
	p1c := newDNSMockProxy("u1-3", 10*time.Millisecond, ipWin, nil)
	p2a := newDNSMockProxy("u2-1", 400*time.Millisecond, netip.MustParseAddr("198.51.100.124"), nil)
	p2b := newDNSMockProxy("u2-2", 0, netip.MustParseAddr("203.0.113.125"), nil)
	proxies := []*dnsMockProxy{p1a, p1b, p1c, p2a, p2b}

	d1a := dialer.NewDialer(p1a, opt, &dialer.Property{Property: D.Property{Name: p1a.name}}, false)
	d1b := dialer.NewDialer(p1b, opt, &dialer.Property{Property: D.Property{Name: p1b.name}}, false)
	d1c := dialer.NewDialer(p1c, opt, &dialer.Property{Property: D.Property{Name: p1c.name}}, false)
	d2a := dialer.NewDialer(p2a, opt, &dialer.Property{Property: D.Property{Name: p2a.name}}, false)
	d2b := dialer.NewDialer(p2b, opt, &dialer.Property{Property: D.Property{Name: p2b.name}}, false)

	grp1 := outbound.NewDialerGroup(opt, "grp1", []*dialer.Dialer{d1a, d1b, d1c}, []*dialer.Annotation{
		{RaceTag: "t1", RaceDelay: 5 * time.Second, HasRaceDelay: true, Priority: 3},
		{RaceTag: "t1", RaceDelay: 25 * time.Millisecond, HasRaceDelay: true, Priority: 2},
		{RaceTag: "t1", RaceDelay: 25 * time.Millisecond, HasRaceDelay: true, Priority: 1},
	}, dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed, FixedIndex: 0}, func(bool, *common.NetworkType) {})
	grp2 := outbound.NewDialerGroup(opt, "grp2", []*dialer.Dialer{d2a, d2b}, []*dialer.Annotation{
		{RaceTag: "t2", RaceDelay: 500 * time.Millisecond, HasRaceDelay: true},
		{RaceTag: "t2", RaceDelay: 500 * time.Millisecond, HasRaceDelay: true},
	}, dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed, FixedIndex: 0}, func(bool, *common.NetworkType) {})

	up1 := &dns.Upstream{Scheme: dns.UpstreamScheme_UDP, Hostname: "8.8.8.8", Port: 53, Ip4: netip.MustParseAddr("8.8.8.8")}
	up2 := &dns.Upstream{Scheme: dns.UpstreamScheme_UDP, Hostname: "1.1.1.1", Port: 53, Ip4: netip.MustParseAddr("1.1.1.1")}
	c := &DnsController{
		enableCache:      true,
		dnsCache:         NewCommonDnsCache(),
		dnsCacheHashSeed: maphash.MakeSeed(),
		routing:          &dns.Dns{},
		matchBitmap:      func(string, []uint32) {},
		bestDialerChooser: func(req *dnsRequest, upstream *dns.Upstream, outArg *dialArgument) error {
			if upstream == up1 {
				outArg.Outbound, outArg.Dialer = grp1, d1a
			} else {
				outArg.Outbound, outArg.Dialer = grp2, d2a
			}
			outArg.networkType = common.NETWORK_UDP4
			outArg.Target = netip.AddrPortFrom(upstream.Ip4, upstream.Port)
			return nil
		},
	}
	t.Cleanup(func() {
		for _, p := range proxies {
			p.close()
		}
		_ = c.Close()
		for _, d := range []*dialer.Dialer{d1a, d1b, d1c, d2a, d2b} {
			_ = d.Close()
		}
	})

	const qname = "race-grp-concurrent-backups.example.com"
	data := buildRaceDNSQuery(t, qname, dnswire.TypeA)
	qi := queryInfo{qname: qname, qtype: dnswire.TypeA}
	req := ObtainDnsRequest(netip.MustParseAddrPort("192.168.1.10:50000"), netip.MustParseAddrPort("8.8.8.8:53"), &bpfRoutingResult{}, false)
	defer RecycleDnsRequest(req)

	start := time.Now()
	p1a.startTime, p1b.startTime, p1c.startTime = start, start, start
	out := &dialArgument{}
	dnsResp := &dnsResponseData{}
	winUp, err := c.forwardDNSRaceGroup(data, req, qi, []*dns.Upstream{up1, up2}, dnsResp, out)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("forwardDNSRaceGroup: %v", err)
	}
	ips, _ := dnsAnswers(dnsResp.respData)
	if dnsResp.respData != nil && dnsResp.fromPool {
		putDnsRespBuf(dnsResp.respData)
	}
	if winUp != up1 || out.Dialer != d1c || len(ips) != 1 || ips[0] != ipWin {
		t.Fatalf("expected up1/u1-3 to win, got up=%v dialer=%v ips=%v", winUp, out.Dialer.Name, ips)
	}
	if elapsed >= 250*time.Millisecond {
		t.Fatalf("expected u1-2 and u1-3 launched concurrently after 25ms, took %v", elapsed)
	}
	waitForCondition(t, time.Second, "u1-2 and u1-3 both launched concurrently", func() bool {
		return p1b.calls.Load() == 1 && p1c.calls.Load() == 1 && p1b.firstDialNs.Load() > 0 && p1c.firstDialNs.Load() > 0
	})
	bAt := time.Duration(p1b.firstDialNs.Load() - 1)
	cAt := time.Duration(p1c.firstDialNs.Load() - 1)
	if diff := bAt - cAt; diff > 150*time.Millisecond || diff < -150*time.Millisecond {
		t.Fatalf("expected u1-2 and u1-3 launched concurrently, got u1-2=%v u1-3=%v (diff=%v)", bAt, cAt, diff)
	}
	time.Sleep(15 * time.Millisecond)
	if p2b.calls.Load() != 0 {
		t.Fatalf("expected u2-2 (500ms delay) never dialed, got %d calls", p2b.calls.Load())
	}
}

func TestDNSDialerRaceMixedBackupDelays(t *testing.T) {
	ip3 := netip.MustParseAddr("203.0.113.133")
	p1 := newDNSMockProxy("d1", 600*time.Millisecond, netip.MustParseAddr("198.51.100.131"), nil)
	p2 := newDNSMockProxy("d2", 0, netip.MustParseAddr("198.51.100.132"), nil)
	p3 := newDNSMockProxy("d3", 5*time.Millisecond, ip3, nil)

	c, _, dialers, up := newDNSDialerRaceFixture(t,
		[]*dnsMockProxy{p1, p2, p3},
		[]*dialer.Annotation{
			{RaceTag: "sg", RaceDelay: 5 * time.Second, HasRaceDelay: true, Priority: 3},
			{RaceTag: "sg", RaceDelay: 500 * time.Millisecond, HasRaceDelay: true, Priority: 2},
			{RaceTag: "sg", RaceDelay: 0, HasRaceDelay: true, Priority: 1},
		},
	)

	const qname = "dns-mixed-backup-delays.example.com"
	data := buildRaceDNSQuery(t, qname, dnswire.TypeA)
	qi := queryInfo{qname: qname, qtype: dnswire.TypeA}
	req := ObtainDnsRequest(netip.MustParseAddrPort("192.168.1.10:50000"), netip.MustParseAddrPort("8.8.8.8:53"), &bpfRoutingResult{}, false)
	defer RecycleDnsRequest(req)

	start := time.Now()
	out := &dialArgument{}
	dnsResp := &dnsResponseData{}
	if _, err := c.forwardDNSSingle(data, req, qi, up, dnsResp, out); err != nil {
		t.Fatalf("forwardDNSSingle: %v", err)
	}
	elapsed := time.Since(start)
	ips, _ := dnsAnswers(dnsResp.respData)
	if dnsResp.respData != nil && dnsResp.fromPool {
		putDnsRespBuf(dnsResp.respData)
	}
	if out.Dialer != dialers[2] || len(ips) != 1 || ips[0] != ip3 {
		t.Fatalf("expected 0ms backup d3 to win, got dialer=%v ips=%v", out.Dialer.Name, ips)
	}
	if elapsed >= 250*time.Millisecond {
		t.Fatalf("expected d3 to launch immediately at 0ms, took %v", elapsed)
	}
	time.Sleep(15 * time.Millisecond)
	if p2.calls.Load() != 0 {
		t.Fatalf("d2 (500ms delay) must not be dialed, got %d calls", p2.calls.Load())
	}
}

func TestDNSDialerRaceStaggeredBackupDelaysAndBackupFailIsolation(t *testing.T) {
	ip3 := netip.MustParseAddr("203.0.113.143")
	p1 := newDNSMockProxy("d1", 600*time.Millisecond, netip.MustParseAddr("198.51.100.141"), nil)
	p2 := newDNSMockProxy("d2", 0, netip.Addr{}, errors.New("d2 boom"))
	p3 := newDNSMockProxy("d3", 0, ip3, nil)

	c, _, dialers, up := newDNSDialerRaceFixture(t,
		[]*dnsMockProxy{p1, p2, p3},
		[]*dialer.Annotation{
			{RaceTag: "sg", RaceDelay: 5 * time.Second, HasRaceDelay: true, Priority: 3},
			{RaceTag: "sg", RaceDelay: 25 * time.Millisecond, HasRaceDelay: true, Priority: 2},
			{RaceTag: "sg", RaceDelay: 90 * time.Millisecond, HasRaceDelay: true, Priority: 1},
		},
	)

	const qname = "dns-staggered-backup-isolation.example.com"
	data := buildRaceDNSQuery(t, qname, dnswire.TypeA)
	qi := queryInfo{qname: qname, qtype: dnswire.TypeA}
	req := ObtainDnsRequest(netip.MustParseAddrPort("192.168.1.10:50000"), netip.MustParseAddrPort("8.8.8.8:53"), &bpfRoutingResult{}, false)
	defer RecycleDnsRequest(req)

	start := time.Now()
	out := &dialArgument{}
	dnsResp := &dnsResponseData{}
	if _, err := c.forwardDNSSingle(data, req, qi, up, dnsResp, out); err != nil {
		t.Fatalf("forwardDNSSingle: %v", err)
	}
	elapsed := time.Since(start)
	ips, _ := dnsAnswers(dnsResp.respData)
	if dnsResp.respData != nil && dnsResp.fromPool {
		putDnsRespBuf(dnsResp.respData)
	}
	if out.Dialer != dialers[2] || len(ips) != 1 || ips[0] != ip3 {
		t.Fatalf("expected d3 to win, got dialer=%v ips=%v", out.Dialer.Name, ips)
	}
	if p2.calls.Load() != 1 {
		t.Fatalf("expected d2 attempted once at 25ms, got %d", p2.calls.Load())
	}
	if elapsed < 70*time.Millisecond || elapsed >= 400*time.Millisecond {
		t.Fatalf("expected d3 to launch at ~90ms relative to t=0 (not prematurely on d2 failure), took %v", elapsed)
	}
}

func setTestDialerNeedAliveState(t *testing.T, d *dialer.Dialer, v bool) {
	t.Helper()
	elem := reflect.ValueOf(d).Elem()
	f := elem.FieldByName("needAliveState")
	if !f.IsValid() {
		t.Fatal("needAliveState field not found")
	}
	*(*bool)(unsafe.Pointer(f.UnsafeAddr())) = v
	if v {
		sup := elem.FieldByName("supported")
		if !sup.IsValid() {
			t.Fatal("supported field not found")
		}
		(*atomic.Uint32)(unsafe.Pointer(sup.UnsafeAddr())).Store(0xffffffff)
	}
}

func TestDNSDialerRaceBackupRescueDemotesPrimary(t *testing.T) {
	ipOK := netip.MustParseAddr("203.0.113.155")
	netErr := &net.OpError{Op: "dial", Net: "udp", Err: errors.New("broken route")}

	t.Run("primary net error rescued by backup demotes primary only", func(t *testing.T) {
		p1 := newDNSMockProxy("primary-err", 0, netip.Addr{}, netErr)
		p2 := newDNSMockProxy("backup-ok", 5*time.Millisecond, ipOK, nil)
		c, _, dialers, up := newDNSDialerRaceFixture(t,
			[]*dnsMockProxy{p1, p2},
			[]*dialer.Annotation{
				{RaceTag: "sg", RaceDelay: 500 * time.Millisecond, HasRaceDelay: true},
				{RaceTag: "sg", RaceDelay: 500 * time.Millisecond, HasRaceDelay: true},
			},
		)
		for _, d := range dialers {
			setTestDialerNeedAliveState(t, d, true)
		}
		const qname = "dns-rescue-demote.example.com"
		data := buildRaceDNSQuery(t, qname, dnswire.TypeA)
		req := ObtainDnsRequest(netip.MustParseAddrPort("192.168.1.10:50000"), netip.MustParseAddrPort("8.8.8.8:53"), &bpfRoutingResult{}, false)
		defer RecycleDnsRequest(req)

		out := &dialArgument{}
		dnsResp := &dnsResponseData{}
		if _, err := c.forwardDNSSingle(data, req, queryInfo{qname: qname, qtype: dnswire.TypeA}, up, dnsResp, out); err != nil {
			t.Fatalf("forwardDNSSingle: %v", err)
		}
		if dnsResp.respData != nil && dnsResp.fromPool {
			putDnsRespBuf(dnsResp.respData)
		}
		if out.Dialer != dialers[1] {
			t.Fatalf("expected backup to win, got %v", out.Dialer.Name)
		}
		if got := dialerCheckNotified(t, dialers[0]); got != 1 {
			t.Fatalf("primary ReportUnavailable notifications = %d, want 1", got)
		}
		if got := dialerCheckNotified(t, dialers[1]); got != 0 {
			t.Fatalf("backup ReportUnavailable notifications = %d, want 0", got)
		}
	})

	t.Run("slow primary beaten by backup does not demote primary", func(t *testing.T) {
		p1 := newDNSMockProxy("primary-slow", 300*time.Millisecond, ipOK, nil)
		p2 := newDNSMockProxy("backup-fast", 5*time.Millisecond, ipOK, nil)
		c, _, dialers, up := newDNSDialerRaceFixture(t,
			[]*dnsMockProxy{p1, p2},
			[]*dialer.Annotation{
				{RaceTag: "sg", RaceDelay: 20 * time.Millisecond, HasRaceDelay: true},
				{RaceTag: "sg", RaceDelay: 20 * time.Millisecond, HasRaceDelay: true},
			},
		)
		for _, d := range dialers {
			setTestDialerNeedAliveState(t, d, true)
		}
		const qname = "dns-slow-no-demote.example.com"
		data := buildRaceDNSQuery(t, qname, dnswire.TypeA)
		req := ObtainDnsRequest(netip.MustParseAddrPort("192.168.1.10:50000"), netip.MustParseAddrPort("8.8.8.8:53"), &bpfRoutingResult{}, false)
		defer RecycleDnsRequest(req)

		out := &dialArgument{}
		dnsResp := &dnsResponseData{}
		if _, err := c.forwardDNSSingle(data, req, queryInfo{qname: qname, qtype: dnswire.TypeA}, up, dnsResp, out); err != nil {
			t.Fatalf("forwardDNSSingle: %v", err)
		}
		if dnsResp.respData != nil && dnsResp.fromPool {
			putDnsRespBuf(dnsResp.respData)
		}
		if out.Dialer != dialers[1] {
			t.Fatalf("expected backup to win, got %v", out.Dialer.Name)
		}
		if got := dialerCheckNotified(t, dialers[0]); got != 0 {
			t.Fatalf("slow healthy primary ReportUnavailable notifications = %d, want 0", got)
		}
		if got := dialerCheckNotified(t, dialers[1]); got != 0 {
			t.Fatalf("backup ReportUnavailable notifications = %d, want 0", got)
		}
	})

	t.Run("race group peer upstream win does not demote failed primary of another upstream", func(t *testing.T) {
		common.InitMetrics()
		opt := &dialer.GlobalOption{
			CheckOptionsProvider: dialer.NewStaticCheckOptionsProvider(dialer.CheckOptions{
				UdpCheckDns:   []string{"1.1.1.1:53"},
				CheckInterval: time.Hour,
			}),
		}
		p1 := newDNSMockProxy("up1-err", 0, netip.Addr{}, netErr)
		p2 := newDNSMockProxy("up2-ok", 20*time.Millisecond, ipOK, nil)
		d1 := dialer.NewDialer(p1, opt, &dialer.Property{Property: D.Property{Name: p1.name}}, false)
		d2 := dialer.NewDialer(p2, opt, &dialer.Property{Property: D.Property{Name: p2.name}}, false)
		setTestDialerNeedAliveState(t, d1, true)
		setTestDialerNeedAliveState(t, d2, true)
		grp1 := outbound.NewDialerGroup(opt, "grp1", []*dialer.Dialer{d1}, []*dialer.Annotation{{}},
			dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed, FixedIndex: 0}, func(bool, *common.NetworkType) {})
		grp2 := outbound.NewDialerGroup(opt, "grp2", []*dialer.Dialer{d2}, []*dialer.Annotation{{}},
			dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed, FixedIndex: 0}, func(bool, *common.NetworkType) {})
		up1 := &dns.Upstream{Scheme: dns.UpstreamScheme_UDP, Hostname: "8.8.8.8", Port: 53, Ip4: netip.MustParseAddr("8.8.8.8")}
		up2 := &dns.Upstream{Scheme: dns.UpstreamScheme_UDP, Hostname: "1.1.1.1", Port: 53, Ip4: netip.MustParseAddr("1.1.1.1")}
		c := &DnsController{
			enableCache:      true,
			dnsCache:         NewCommonDnsCache(),
			dnsCacheHashSeed: maphash.MakeSeed(),
			routing:          &dns.Dns{},
			matchBitmap:      func(string, []uint32) {},
			bestDialerChooser: func(_ *dnsRequest, upstream *dns.Upstream, outArg *dialArgument) error {
				if upstream == up1 {
					outArg.Outbound, outArg.Dialer = grp1, d1
				} else {
					outArg.Outbound, outArg.Dialer = grp2, d2
				}
				outArg.networkType = common.NETWORK_UDP4
				outArg.Target = netip.AddrPortFrom(upstream.Ip4, upstream.Port)
				return nil
			},
		}
		t.Cleanup(func() {
			p1.close()
			p2.close()
			_ = c.Close()
			_ = d1.Close()
			_ = d2.Close()
		})

		const qname = "dns-peer-win-no-demote.example.com"
		data := buildRaceDNSQuery(t, qname, dnswire.TypeA)
		req := ObtainDnsRequest(netip.MustParseAddrPort("192.168.1.10:50000"), netip.MustParseAddrPort("8.8.8.8:53"), &bpfRoutingResult{}, false)
		defer RecycleDnsRequest(req)

		out := &dialArgument{}
		dnsResp := &dnsResponseData{}
		winUp, err := c.forwardDNSRaceGroup(data, req, queryInfo{qname: qname, qtype: dnswire.TypeA}, []*dns.Upstream{up1, up2}, dnsResp, out)
		if err != nil {
			t.Fatalf("forwardDNSRaceGroup: %v", err)
		}
		if dnsResp.respData != nil && dnsResp.fromPool {
			putDnsRespBuf(dnsResp.respData)
		}
		if winUp != up2 || out.Dialer != d2 {
			t.Fatalf("expected up2/d2 to win, got up=%v dialer=%v", winUp, out.Dialer.Name)
		}
		if got := dialerCheckNotified(t, d1); got != 0 {
			t.Fatalf("peer upstream win demoted d1 (%d times), want 0", got)
		}
		if got := dialerCheckNotified(t, d2); got != 0 {
			t.Fatalf("winning d2 demoted (%d times), want 0", got)
		}
	})
}
