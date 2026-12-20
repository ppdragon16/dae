// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/common/netutils"
	"github.com/daeuniverse/dae/component/dns"
	"github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	D "github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/quic-go"
	utls "github.com/refraction-networking/utls"
)

type stubEarlyConn struct {
	quic.EarlyConnection
	ctx        context.Context
	cancel     context.CancelFunc
	closeCalls atomic.Int32
}

func (c *stubEarlyConn) Context() context.Context { return c.ctx }

func (c *stubEarlyConn) CloseWithError(quic.ApplicationErrorCode, string) error {
	c.closeCalls.Add(1)
	c.cancel()
	return nil
}

type trackingCloser struct {
	closed chan struct{}
	once   sync.Once
	calls  atomic.Int32
}

func newTrackingCloser() *trackingCloser {
	return &trackingCloser{closed: make(chan struct{})}
}

func (c *trackingCloser) Close() error {
	c.calls.Add(1)
	c.once.Do(func() { close(c.closed) })
	return nil
}

func TestDoTLSImplementsCloserAndConcurrentPutClose(t *testing.T) {
	up := &dns.Upstream{Scheme: dns.UpstreamScheme_TLS, Hostname: "dns.example"}
	dot := NewDoTLS(up, dialArgument{})

	// Compile-time and runtime io.Closer check (required by DnsController.Close).
	var closer io.Closer = dot
	if closer == nil {
		t.Fatal("DoTLS does not implement io.Closer")
	}

	// Put a conn, close twice concurrently with more puts: must never panic.
	c1, c2 := net.Pipe()
	defer c2.Close()
	dot.putConn(utls.Client(c1, &utls.Config{ServerName: "dns.example"}))

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p1, p2 := net.Pipe()
			defer p2.Close()
			dot.putConn(utls.Client(p1, &utls.Config{ServerName: "dns.example"}))
		}()
	}
	if err := dot.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	if err := dot.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	wg.Wait()

	if _, err := dot.getConn(context.Background()); err == nil {
		t.Fatal("getConn after Close succeeded, want error")
	}
}

func TestOwnedEarlyConnClosesPacketConnOnIdleContextCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	qc := &stubEarlyConn{ctx: ctx, cancel: cancel}
	pc := newTrackingCloser()

	wrapped := ownEarlyConnection(qc, pc)

	// Simulate QUIC idle timeout / peer close cancelling the connection context
	// without CloseWithError being called.
	cancel()

	select {
	case <-pc.closed:
	case <-time.After(time.Second):
		t.Fatal("packetConn was not closed after QUIC context cancellation")
	}
	if got := pc.calls.Load(); got != 1 {
		t.Fatalf("packetConn.Close called %d times, want 1", got)
	}

	// Subsequent CloseWithError must not double-close packetConn.
	if err := wrapped.CloseWithError(0, ""); err != nil {
		t.Fatalf("CloseWithError: %v", err)
	}
	if got := pc.calls.Load(); got != 1 {
		t.Fatalf("packetConn.Close called %d times after CloseWithError, want 1", got)
	}
}

func TestChooseBestDnsDialerHonorsViaDirectAndBlock(t *testing.T) {
	common.InitMetrics()
	option := &dialer.GlobalOption{CheckOptionsProvider: dialer.NewStaticCheckOptionsProvider(dialer.CheckOptions{UdpCheckDns: []string{"1.1.1.1:53"}, CheckInterval: time.Hour})}
	newGroup := func(name string) *outbound.DialerGroup {
		d := dialer.NewDialer(&raceStubProxy{}, option, &dialer.Property{Property: D.Property{Name: name + "-d"}}, false)
		d.Update(true, 10*time.Millisecond, common.NETWORK_UDP4, nil)
		return outbound.NewDialerGroup(option, name, []*dialer.Dialer{d}, []*dialer.Annotation{{}},
			dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed, FixedIndex: 0},
			func(bool, *common.NetworkType) {})
	}

	directGroup := newGroup(consts.OutboundDirect.String())
	blockGroup := newGroup(consts.OutboundBlock.String())
	proxyGroup := newGroup("proxy")
	defer directGroup.Close()
	defer blockGroup.Close()
	defer proxyGroup.Close()

	cp := &ControlPlane{}
	cp.outbounds.Store(&outboundTable{
		groups: []*outbound.DialerGroup{
			consts.OutboundDirect:         directGroup,
			consts.OutboundBlock:          blockGroup,
			consts.OutboundUserDefinedMin: proxyGroup,
		},
	})

	req := &dnsRequest{}
	req.Src = netip.MustParseAddrPort("10.0.0.1:50000")

	for _, tc := range []struct {
		name     string
		outbound consts.OutboundIndex
		want     *outbound.DialerGroup
	}{
		{"via_direct", consts.OutboundDirect, directGroup},
		{"via_block", consts.OutboundBlock, blockGroup},
	} {
		t.Run(tc.name, func(t *testing.T) {
			up := &dns.Upstream{
				Scheme:   dns.UpstreamScheme_UDP,
				Hostname: "1.1.1.1",
				Port:     53,
				Ip46:     netutils.FromAddr(netip.MustParseAddr("1.1.1.1")),
				Outbound: tc.outbound,
			}
			// Notice cp.routingMatcher is nil: if chooseBestDnsDialer mistakenly
			// ignored via: direct/block and called c.Route(), it would fail.
			var out dialArgument
			if err := cp.chooseBestDnsDialer(req, up, &out); err != nil {
				t.Fatalf("chooseBestDnsDialer(%s): %v", tc.name, err)
			}
			if out.Outbound != tc.want {
				t.Fatalf("Outbound = %v, want %v", out.Outbound, tc.want)
			}
		})
	}

	// Verify dnsRouteCacheKey distinguishes both l4proto and ipversion.
	up := &dns.Upstream{Scheme: dns.UpstreamScheme_UDP, Hostname: "dual.example", Port: 53}
	src := netip.MustParseAddr("10.0.0.1")
	kUDP4 := dnsRouteCacheKey{upstream: up, src: src, l4proto: consts.L4ProtoStr_UDP, ipversion: consts.IpVersionStr_4}
	kUDP6 := dnsRouteCacheKey{upstream: up, src: src, l4proto: consts.L4ProtoStr_UDP, ipversion: consts.IpVersionStr_6}
	kTCP4 := dnsRouteCacheKey{upstream: up, src: src, l4proto: consts.L4ProtoStr_TCP, ipversion: consts.IpVersionStr_4}
	if kUDP4 == kUDP6 || kUDP4 == kTCP4 || kUDP6 == kTCP4 {
		t.Fatal("dnsRouteCacheKey collided across l4proto or ipversion")
	}
}

func TestUpdateLookupCacheConcurrentNoDoubleAddAndOrderedEvict(t *testing.T) {
	common.InitMetrics()
	var mu sync.Mutex
	var events []string
	var adds atomic.Int32
	var removes atomic.Int32

	c, err := NewDnsController(nil, &DnsControllerOption{
		NewLookupCache: func(ip netip.Addr, _ *[32]uint32) error {
			adds.Add(1)
			mu.Lock()
			events = append(events, "add:"+ip.String())
			mu.Unlock()
			return nil
		},
		LookupCacheTimeout: func(ip netip.Addr, _ *[32]uint32) error {
			removes.Add(1)
			mu.Lock()
			events = append(events, "rem:"+ip.String())
			mu.Unlock()
			return nil
		},
	})
	if err != nil {
		t.Fatalf("NewDnsController: %v", err)
	}
	// Replace coreIpDomainCache with a fast tick wheel to exercise real eviction ordering.
	_ = c.coreIpDomainCache.Close()
	c.coreIpDomainCache = common.NewTimeWheelCache(
		100*time.Millisecond, 10*time.Millisecond, func(_ HashKey, v coreIpDomainCacheValue, replaced bool) {
			if !replaced {
				c.recycleLookupCache(v.ip, v.bitmap)
			}
		})

	ip := netip.MustParseAddr("1.2.3.4")
	bitmap := make([]uint32, 32)
	bitmap[0] = 1

	const workers = 32
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_ = c.updateLookupCache("example.com", bitmap, []netip.Addr{ip}, 30*time.Millisecond)
		}()
	}
	close(start)
	wg.Wait()

	// Wait for eviction and worker drain.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if removes.Load() >= 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	_ = c.Close()

	if got := adds.Load(); got != 1 {
		t.Fatalf("newLookupCache called %d times for concurrent identical (qname, ip), want 1", got)
	}
	if got := removes.Load(); got != 1 {
		t.Fatalf("lookupCacheTimeout called %d times, want 1", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(events) != 2 || events[0] != "add:1.2.3.4" || events[1] != "rem:1.2.3.4" {
		t.Fatalf("event order = %v, want [add:1.2.3.4 rem:1.2.3.4]", events)
	}
}

func TestNewDnsControllerInvalidEcsAndClose(t *testing.T) {
	if _, err := NewDnsController(nil, &DnsControllerOption{EcsDefault: "not-a-valid-ecs-spec"}); err == nil {
		t.Fatal("expected error for invalid EcsDefault")
	}
	c, err := NewDnsController(nil, &DnsControllerOption{})
	if err != nil {
		t.Fatalf("NewDnsController: %v", err)
	}
	if err := c.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	// Idempotent second close must not block or panic.
	if err := c.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}
