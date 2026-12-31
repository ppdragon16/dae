package control

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime/debug"
	"sync"
	"sync/atomic"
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

type testStaticForwarder struct {
	name    string
	routing *dns.Dns
}

func (s *testStaticForwarder) ForwardDNS(data []byte) ([]byte, error) {
	return forwardStaticDNS(s.routing, s.name, data)
}

func newTestStaticForwarder(t *testing.T) *testStaticForwarder {
	t.Helper()
	routing, err := dns.New(&config.Dns{
		Static: map[string]config.DnsStaticEntry{
			"local": {
				A:    []string{"192.0.2.1"},
				AAAA: []string{"2001:db8::1"},
				TXT:  []string{"hello-static"},
				TTL:  120,
			},
		},
		Routing: config.DnsRouting{
			Request: config.DnsRequestRouting{
				Fallback: "local",
			},
			Response: config.DnsResponseRouting{
				Fallback: "accept",
			},
		},
	}, &dns.NewOption{}, nil)
	if err != nil {
		t.Fatalf("dns.New: %v", err)
	}
	return &testStaticForwarder{
		name:    "local",
		routing: routing,
	}
}

func TestStaticForwarderEDNS0Preservation(t *testing.T) {
	sf := newTestStaticForwarder(t)

	t.Run("bare OPT fast path preserves UDP payload size", func(t *testing.T) {
		q := new(dnstest.Msg)
		q.SetQuestion("example.com.", dnswire.TypeA)
		q.SetEdns0(4096, false)
		raw := q.MustPack(t)

		respRaw, err := sf.ForwardDNS(raw)
		if err != nil {
			t.Fatalf("ForwardDNS: %v", err)
		}
		resp := dnstest.MustUnpack(t, respRaw)
		if len(resp.Answer) != 1 {
			t.Fatalf("answers = %d, want 1", len(resp.Answer))
		}
		opt := resp.IsEdns0()
		if opt == nil {
			t.Fatalf("expected OPT record in response")
		}
		if got := opt.UDPSize(); got != 4096 {
			t.Fatalf("UDPSize = %d, want 4096", got)
		}
		if opt.Do() {
			t.Fatalf("unexpected DO bit set")
		}
		opts, err := opt.EDNS0Options()
		if err != nil || len(opts) != 0 {
			t.Fatalf("expected no EDNS0 options, got %d (err=%v)", len(opts), err)
		}
	})

	t.Run("OPT with DO bit preserves DO", func(t *testing.T) {
		q := new(dnstest.Msg)
		q.SetQuestion("example.com.", dnswire.TypeA)
		q.SetEdns0(1232, true)
		raw := q.MustPack(t)

		respRaw, err := sf.ForwardDNS(raw)
		if err != nil {
			t.Fatalf("ForwardDNS: %v", err)
		}
		resp := dnstest.MustUnpack(t, respRaw)
		opt := resp.IsEdns0()
		if opt == nil {
			t.Fatalf("expected OPT record in response")
		}
		if !opt.Do() {
			t.Fatalf("DO bit was dropped")
		}
		if got := opt.UDPSize(); got != 1232 {
			t.Fatalf("UDPSize = %d, want 1232", got)
		}
	})

	t.Run("OPT with EDNS0 options preserves options", func(t *testing.T) {
		q := new(dnstest.Msg)
		q.SetQuestion("example.com.", dnswire.TypeAAAA)
		q.Extra = append(q.Extra, dnstest.OPT(1400, false,
			dnstest.CookieOption("0123456789abcdef"),
			dnstest.ECSOption(1, 24, net.IPv4(198, 51, 100, 0)),
		))
		raw := q.MustPack(t)

		respRaw, err := sf.ForwardDNS(raw)
		if err != nil {
			t.Fatalf("ForwardDNS: %v", err)
		}
		resp := dnstest.MustUnpack(t, respRaw)
		if len(resp.Answer) != 1 {
			t.Fatalf("answers = %d, want 1", len(resp.Answer))
		}
		opt := resp.IsEdns0()
		if opt == nil {
			t.Fatalf("expected OPT record in response")
		}
		if got := opt.UDPSize(); got != 1400 {
			t.Fatalf("UDPSize = %d, want 1400", got)
		}
		opts, err := opt.EDNS0Options()
		if err != nil || len(opts) != 2 {
			t.Fatalf("EDNS0 options = %d (err=%v), want 2", len(opts), err)
		}
	})

	t.Run("TXT and ANY answers", func(t *testing.T) {
		qTXT := new(dnstest.Msg)
		qTXT.SetQuestion("example.com.", dnswire.TypeTXT)
		respRaw, err := sf.ForwardDNS(qTXT.MustPack(t))
		if err != nil {
			t.Fatalf("ForwardDNS TXT: %v", err)
		}
		respTXT := dnstest.MustUnpack(t, respRaw)
		if len(respTXT.Answer) != 1 || respTXT.Answer[0].Type != dnswire.TypeTXT {
			t.Fatalf("TXT answers = %+v, want 1 TXT", respTXT.Answer)
		}
		if got := dnswire.FormatAnswers(respRaw); got != `example.com.(TXT): "hello-static"` {
			t.Fatalf("formatted TXT = %q", got)
		}

		qANY := new(dnstest.Msg)
		qANY.SetQuestion("example.com.", dnswire.TypeANY)
		qANY.SetEdns0(1232, false)
		respAnyRaw, err := sf.ForwardDNS(qANY.MustPack(t))
		if err != nil {
			t.Fatalf("ForwardDNS ANY: %v", err)
		}
		respANY := dnstest.MustUnpack(t, respAnyRaw)
		if len(respANY.Answer) != 3 {
			t.Fatalf("ANY answers = %d, want 3 (A+AAAA+TXT)", len(respANY.Answer))
		}
		if opt := respANY.IsEdns0(); opt == nil || opt.UDPSize() != 1232 {
			t.Fatalf("ANY response lost OPT: %+v", opt)
		}
	})

	t.Run("malformed and empty-question requests error", func(t *testing.T) {
		if _, err := sf.ForwardDNS([]byte{1, 2, 3}); err == nil {
			t.Fatal("truncated header must return error")
		}
		empty := make([]byte, 12)
		if _, err := sf.ForwardDNS(empty); err == nil {
			t.Fatal("empty question section must return error")
		}
		// Self-referencing compression pointer in QNAME (0xC0 0x0C at offset 12).
		selfPtr := []byte{
			0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0,
			0xc0, 0x0c, 0, 1, 0, 1,
		}
		if _, err := sf.ForwardDNS(selfPtr); err == nil {
			t.Fatal("self-referencing QNAME pointer must return error")
		}
		// Out-of-bounds compression pointer in QNAME.
		oobPtr := []byte{
			0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0,
			0xc0, 0xff, 0, 1, 0, 1,
		}
		if _, err := sf.ForwardDNS(oobPtr); err == nil {
			t.Fatal("OOB QNAME pointer must return error")
		}
		// Truncated EDNS0 option TLV inside OPT RDATA.
		badOpt := []byte{
			0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 1,
			0x00, 0, 1, 0, 1,
			0x00, 0, byte(dnswire.TypeOPT), 0x04, 0xd2, 0, 0, 0, 0, 0, 2, 0, 8,
		}
		if _, err := sf.ForwardDNS(badOpt); err == nil {
			t.Fatal("truncated EDNS0 OPT TLV must return error")
		}
	})
}

func isRaceBuild() bool {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return false
	}
	for _, s := range bi.Settings {
		if s.Key == "-race" {
			return s.Value == "true"
		}
	}
	return false
}

func TestStaticForwarderDynamicUpdateInvalidatesWireCache(t *testing.T) {
	sf := newTestStaticForwarder(t)

	qA := new(dnstest.Msg)
	qA.SetQuestion("example.com.", dnswire.TypeA)
	rawA := qA.MustPack(t)

	qAAAA := new(dnstest.Msg)
	qAAAA.SetQuestion("example.com.", dnswire.TypeAAAA)
	rawAAAA := qAAAA.MustPack(t)

	qTXT := new(dnstest.Msg)
	qTXT.SetQuestion("example.com.", dnswire.TypeTXT)
	rawTXT := qTXT.MustPack(t)

	respRaw, err := sf.ForwardDNS(rawA)
	if err != nil {
		t.Fatalf("initial ForwardDNS A: %v", err)
	}
	resp := dnstest.MustUnpack(t, respRaw)
	if len(resp.Answer) != 1 || resp.Answer[0].TTL != 120 {
		t.Fatalf("initial A answer = %+v, want 1 record with TTL 120", resp.Answer)
	}
	if ips, _ := dnsAnswers(respRaw); len(ips) != 1 || ips[0] != netip.MustParseAddr("192.0.2.1") {
		t.Fatalf("initial A IPs = %v, want [192.0.2.1]", ips)
	}

	// Update with invalid IPs mixed in and TTL=0 (must inherit old TTL=120).
	updated := &config.DnsStaticEntry{
		A:    []string{"198.51.100.2", "invalid-ip", "198.51.100.3"},
		AAAA: []string{"2001:db8::2", "not-v6"},
		TXT:  []string{"updated-a", "updated-b"},
		TTL:  0,
	}
	if err := sf.routing.UpdateStaticEntry("local", updated); err != nil {
		t.Fatalf("UpdateStaticEntry: %v", err)
	}

	respRaw, err = sf.ForwardDNS(rawA)
	if err != nil {
		t.Fatalf("updated ForwardDNS A: %v", err)
	}
	resp = dnstest.MustUnpack(t, respRaw)
	if len(resp.Answer) != 2 || resp.Answer[0].TTL != 120 || resp.Answer[1].TTL != 120 {
		t.Fatalf("updated A answers = %+v, want 2 records with inherited TTL 120", resp.Answer)
	}
	if ips, _ := dnsAnswers(respRaw); len(ips) != 2 || ips[0] != netip.MustParseAddr("198.51.100.2") || ips[1] != netip.MustParseAddr("198.51.100.3") {
		t.Fatalf("updated A IPs = %v, want [198.51.100.2 198.51.100.3]", ips)
	}

	respRaw, err = sf.ForwardDNS(rawAAAA)
	if err != nil {
		t.Fatalf("updated ForwardDNS AAAA: %v", err)
	}
	resp = dnstest.MustUnpack(t, respRaw)
	if len(resp.Answer) != 1 || resp.Answer[0].TTL != 120 {
		t.Fatalf("updated AAAA answers = %+v, want 1 record with TTL 120", resp.Answer)
	}
	if ips, _ := dnsAnswers(respRaw); len(ips) != 1 || ips[0] != netip.MustParseAddr("2001:db8::2") {
		t.Fatalf("updated AAAA IPs = %v, want [2001:db8::2]", ips)
	}

	respRaw, err = sf.ForwardDNS(rawTXT)
	if err != nil {
		t.Fatalf("updated ForwardDNS TXT: %v", err)
	}
	resp = dnstest.MustUnpack(t, respRaw)
	if len(resp.Answer) != 2 || resp.Answer[0].TTL != 120 || resp.Answer[1].TTL != 120 {
		t.Fatalf("updated TXT answers = %+v, want 2 records with TTL 120", resp.Answer)
	}

	// Mutate the same pointer and re-pass it; UpdateStaticEntry copies into a
	// fresh struct so the pre-encoded wire cache must still invalidate.
	updated.A = []string{"203.0.113.7"}
	updated.TTL = 45
	if err := sf.routing.UpdateStaticEntry("local", updated); err != nil {
		t.Fatalf("second UpdateStaticEntry: %v", err)
	}
	respRaw, err = sf.ForwardDNS(rawA)
	if err != nil {
		t.Fatalf("re-updated ForwardDNS A: %v", err)
	}
	resp = dnstest.MustUnpack(t, respRaw)
	if len(resp.Answer) != 1 || resp.Answer[0].TTL != 45 {
		t.Fatalf("re-updated A answers = %+v, want 1 record with TTL 45", resp.Answer)
	}
	if ips, _ := dnsAnswers(respRaw); len(ips) != 1 || ips[0] != netip.MustParseAddr("203.0.113.7") {
		t.Fatalf("re-updated A IPs = %v, want [203.0.113.7]", ips)
	}

	// Mutating the slice element AFTER UpdateStaticEntry without calling it
	// again must NOT affect the compiled entry (proves deep Clone).
	updated.A[0] = "198.51.100.99"
	respRaw, err = sf.ForwardDNS(rawA)
	if err != nil {
		t.Fatalf("post-mutation ForwardDNS A: %v", err)
	}
	if ips, _ := dnsAnswers(respRaw); len(ips) != 1 || ips[0] != netip.MustParseAddr("203.0.113.7") {
		t.Fatalf("after caller slice mutation A IPs = %v, want [203.0.113.7]", ips)
	}

	if err := sf.routing.UpdateStaticEntry("local", nil); err == nil {
		t.Fatal("UpdateStaticEntry with nil entry must return error")
	}
	if c, ok := (*dns.Dns)(nil).GetCompiledStaticEntry("local"); ok || c != nil {
		t.Fatalf("nil Dns GetCompiledStaticEntry = (%v, %v), want (nil, false)", c, ok)
	}
}

func newTestStaticController(tb testing.TB, entry config.DnsStaticEntry) (*DnsController, *dns.Dns, *outbound.DialerGroup, *dialer.Dialer, *dns.Upstream, func()) {
	tb.Helper()
	common.InitMetrics()
	option := &dialer.GlobalOption{
		CheckOptionsProvider: dialer.NewStaticCheckOptionsProvider(dialer.CheckOptions{
			UdpCheckDns:   []string{"1.1.1.1:53"},
			CheckInterval: time.Hour,
		}),
	}
	d := dialer.NewDialer(&raceStubProxy{}, option, &dialer.Property{Property: D.Property{Name: "dummy"}}, false)
	group := outbound.NewDialerGroup(option, "grp-dummy", []*dialer.Dialer{d}, []*dialer.Annotation{{}},
		dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed, FixedIndex: 0},
		func(alive bool, networkType *common.NetworkType) {})
	tb.Cleanup(func() { group.Close() })
	routing, err := dns.New(&config.Dns{
		Static: map[string]config.DnsStaticEntry{
			"local": entry,
		},
		Routing: config.DnsRouting{
			Request:  config.DnsRequestRouting{Fallback: "local"},
			Response: config.DnsResponseRouting{Fallback: "accept"},
		},
	}, &dns.NewOption{}, nil)
	if err != nil {
		tb.Fatalf("dns.New: %v", err)
	}
	c, err := NewDnsController(routing, &DnsControllerOption{
		EnableCache: true,
		EcsDefault:  "strip",
		BestDialerChooser: func(req *dnsRequest, upstream *dns.Upstream, outArg *dialArgument) error {
			outArg.networkType = common.IndexToNetworkType(0)
			outArg.Outbound = group
			outArg.Dialer = d
			outArg.Target = netip.AddrPort{}
			outArg.staticEntry = upstream.Hostname
			return nil
		},
	})
	if err != nil {
		routing.Release()
		tb.Fatalf("NewDnsController: %v", err)
	}
	var closeOnce sync.Once
	var closeErr error
	closeCtrl := func() error {
		closeOnce.Do(func() {
			closeErr = c.Close()
		})
		return closeErr
	}
	tb.Cleanup(func() { _ = closeCtrl() })
	staticUp := &dns.Upstream{
		Scheme:   dns.UpstreamScheme_Static,
		Hostname: "local",
		Label:    "static://local",
	}
	return c, routing, group, d, staticUp, func() {
		if err := closeCtrl(); err != nil {
			tb.Fatalf("c.Close: %v", err)
		}
	}
}

func TestStaticDNSFastPathZeroAllocAndCacheIsolation(t *testing.T) {
	c, _, group, d, staticUp, closeCtrl := newTestStaticController(t, config.DnsStaticEntry{
		A:   []string{"192.0.2.55"},
		TTL: 60,
	})

	const qname = "static.example.com"
	conflictKey := c.GetHashKey(qname, dnswire.TypeA, group, d)
	c.dnsCache.Save(conflictKey, raceTestAnswer(t, qname, netip.MustParseAddr("203.0.113.99")), dnsCacheSaveOptions{FixedTtl: 600})

	q := new(dnstest.Msg)
	q.ID = 0x1234
	q.SetQuestion(qname+".", dnswire.TypeA)
	q.Extra = append(q.Extra, dnstest.OPT(4096, false,
		dnstest.ECSOption(1, 24, net.IPv4(198, 51, 100, 0)),
	))
	raw := q.MustPack(t)
	qi := queryInfo{qname: qname, qtype: dnswire.TypeA}
	req := ObtainDnsRequest(netip.MustParseAddrPort("192.168.1.10:50000"), netip.MustParseAddrPort("8.8.8.8:53"), &bpfRoutingResult{}, false)
	defer RecycleDnsRequest(req)

	out := &dialArgument{}
	dnsResp := &dnsResponseData{}
	winner, err := c.forwardDNSSingle(raw, req, qi, staticUp, dnsResp, out)
	if err != nil {
		t.Fatalf("forwardDNSSingle: %v", err)
	}
	if winner != staticUp {
		t.Fatalf("winner = %v, want %v", winner, staticUp)
	}
	if !dnsResp.fromPool || !dnsResp.isNew || dnsResp.cacheEntry != nil {
		t.Fatalf("unexpected dnsResp metadata: fromPool=%v isNew=%v cacheEntry=%v",
			dnsResp.fromPool, dnsResp.isNew, dnsResp.cacheEntry)
	}
	resp := dnstest.MustUnpack(t, dnsResp.respData)
	if resp.ID != 0x1234 {
		t.Fatalf("response ID = %#x, want 0x1234", resp.ID)
	}
	if ips, _ := dnsAnswers(dnsResp.respData); len(ips) != 1 || ips[0] != netip.MustParseAddr("192.0.2.55") {
		t.Fatalf("got IPs %v, want [192.0.2.55] (must not hit dnsCache 203.0.113.99)", ips)
	}
	opt := resp.IsEdns0()
	if opt == nil {
		t.Fatal("expected OPT record preserved verbatim")
	}
	if got := opt.UDPSize(); got != 4096 {
		t.Fatalf("OPT UDPSize = %d, want 4096 (must not be clamped)", got)
	}
	opts, err := opt.EDNS0Options()
	if err != nil || len(opts) != 1 {
		t.Fatalf("OPT options = %d (err=%v), want 1 (ECS must not be stripped)", len(opts), err)
	}
	putDnsRespBuf(dnsResp.respData)
	*dnsResp = dnsResponseData{}

	// Warm up pool and metric series before measuring steady-state allocations.
	for range 4 {
		if _, err := c.forwardDNSSingle(raw, req, qi, staticUp, dnsResp, out); err != nil {
			t.Fatalf("warmup forwardDNSSingle: %v", err)
		}
		putDnsRespBuf(dnsResp.respData)
		*dnsResp = dnsResponseData{}
	}
	allocs := testing.AllocsPerRun(100, func() {
		if _, err := c.forwardDNSSingle(raw, req, qi, staticUp, dnsResp, out); err != nil {
			t.Fatalf("forwardDNSSingle: %v", err)
		}
		if dnsResp.fromPool {
			putDnsRespBuf(dnsResp.respData)
		}
		*dnsResp = dnsResponseData{}
	})
	if !isRaceBuild() && allocs != 0 {
		t.Fatalf("static DNS fast path allocated %.2f objects/run, want 0", allocs)
	}

	// Nil routing must return an error without panicking.
	origRouting := c.routing
	c.routing = nil
	if _, err := c.forwardDNSSingle(raw, req, qi, staticUp, dnsResp, out); err == nil {
		t.Fatal("expected error when routing is nil")
	}
	c.routing = origRouting

	// Closing must return ErrDnsForwardersClosed without polluting dummy dialer ErrorCount.
	errLabels := [5]string{group.Name, d.Property.SubscriptionTag, d.Name, common.IndexToNetworkType(0).String(), d.MetricID()}
	errBefore := common.Metrics.ErrorCount.With5(errLabels).Load()
	closeCtrl()
	_, err = c.forwardDNSSingle(raw, req, qi, staticUp, dnsResp, out)
	if !errors.Is(err, ErrDnsForwardersClosed) {
		t.Fatalf("after Close err = %v, want ErrDnsForwardersClosed", err)
	}
	if dnsResp.respData != nil || dnsResp.fromPool {
		t.Fatalf("after Close expected empty dnsResp, got respData=%v fromPool=%v", dnsResp.respData != nil, dnsResp.fromPool)
	}
	if got := common.Metrics.ErrorCount.With5(errLabels).Load() - errBefore; got != 0 {
		t.Fatalf("static DNS error polluted dummy dialer ErrorCount by %d, want 0", got)
	}
}

func TestStaticDNSOversizedPooledAndTruncated(t *testing.T) {
	ips40 := make([]string, 40)
	for i := range ips40 {
		ips40[i] = fmt.Sprintf("192.0.2.%d", i+1)
	}
	c, _, _, _, staticUp, _ := newTestStaticController(t, config.DnsStaticEntry{
		A:   ips40,
		TTL: 60,
	})

	const qname = "big.example.com"
	raw := buildRaceDNSQuery(t, qname, dnswire.TypeA)
	qi := queryInfo{qname: qname, qtype: dnswire.TypeA}
	req := ObtainDnsRequest(netip.MustParseAddrPort("192.168.1.10:50000"), netip.MustParseAddrPort("8.8.8.8:53"), &bpfRoutingResult{}, false)
	defer RecycleDnsRequest(req)

	out := &dialArgument{}
	dnsResp := &dnsResponseData{}
	if _, err := c.forwardDNSSingle(raw, req, qi, staticUp, dnsResp, out); err != nil {
		t.Fatalf("forwardDNSSingle: %v", err)
	}
	if !dnsResp.fromPool {
		t.Fatal("expected pooled buffer for oversized static response")
	}
	defer putDnsRespBuf(dnsResp.respData)
	if len(dnsResp.respData) <= dnsRespSmallCap {
		t.Fatalf("response len = %d, want > %d", len(dnsResp.respData), dnsRespSmallCap)
	}
	truncated := truncateDNSResponse(raw, dnsResp.respData)
	if len(truncated) > dnsDefaultUDPSize {
		t.Fatalf("truncated len = %d, want <= %d", len(truncated), dnsDefaultUDPSize)
	}
	resp := dnstest.MustUnpack(t, truncated)
	if !resp.Truncated {
		t.Fatal("expected TC=1 on truncated oversized UDP static response")
	}
}

func TestStaticDNSConcurrentUpdateAndQuery(t *testing.T) {
	ipA := netip.MustParseAddr("192.0.2.1")
	ipB := netip.MustParseAddr("192.0.2.2")
	c, routing, _, _, staticUp, _ := newTestStaticController(t, config.DnsStaticEntry{
		A:   []string{ipA.String()},
		TTL: 60,
	})

	const qname = "concurrent.example.com"
	raw := buildRaceDNSQuery(t, qname, dnswire.TypeA)
	qi := queryInfo{qname: qname, qtype: dnswire.TypeA}

	var stop atomic.Bool
	var wg sync.WaitGroup
	errCh := make(chan error, 1)
	reportErr := func(err error) {
		select {
		case errCh <- err:
		default:
		}
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := range 200 {
			ip := ipA.String()
			if i%2 == 1 {
				ip = ipB.String()
			}
			if err := routing.UpdateStaticEntry("local", &config.DnsStaticEntry{A: []string{ip}, TTL: 60}); err != nil {
				reportErr(err)
				return
			}
		}
		stop.Store(true)
	}()

	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := ObtainDnsRequest(netip.MustParseAddrPort("192.168.1.10:50000"), netip.MustParseAddrPort("8.8.8.8:53"), &bpfRoutingResult{}, false)
			defer RecycleDnsRequest(req)
			out := &dialArgument{}
			dnsResp := &dnsResponseData{}
			for !stop.Load() {
				if _, err := c.forwardDNSSingle(raw, req, qi, staticUp, dnsResp, out); err != nil {
					reportErr(err)
					return
				}
				if !dnsResp.fromPool {
					reportErr(errors.New("expected pooled response buffer"))
					return
				}
				ips, _ := dnsAnswers(dnsResp.respData)
				putDnsRespBuf(dnsResp.respData)
				*dnsResp = dnsResponseData{}
				if len(ips) != 1 || (ips[0] != ipA && ips[0] != ipB) {
					reportErr(errors.New("unexpected static DNS answer IP"))
					return
				}
			}
		}()
	}

	wg.Wait()
	select {
	case err := <-errCh:
		t.Fatal(err)
	default:
	}
}
