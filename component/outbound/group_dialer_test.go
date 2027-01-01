/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package outbound

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/dae/config"
	"github.com/daeuniverse/dae/pkg/config_parser"
	D "github.com/daeuniverse/outbound/dialer"
	_ "github.com/daeuniverse/outbound/dialer/socks"
	"github.com/daeuniverse/outbound/netproxy"
)

type stubNetProxy struct {
	name            string
	dialCount       atomic.Int32
	listenCount     atomic.Int32
	connectCount    atomic.Int32
	disconnectCount atomic.Int32
	lastNetwork     atomic.Value
	lastAddress     atomic.Value
}

func (s *stubNetProxy) Alive() bool       { return true }
func (s *stubNetProxy) Connect() error    { s.connectCount.Add(1); return nil }
func (s *stubNetProxy) Disconnect() error { s.disconnectCount.Add(1); return nil }

func (s *stubNetProxy) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	s.dialCount.Add(1)
	s.lastNetwork.Store(network)
	s.lastAddress.Store(address)
	c1, c2 := net.Pipe()
	go func() {
		defer c2.Close()
		_, _ = io.WriteString(c2, s.name)
	}()
	return c1, nil
}

func (s *stubNetProxy) ListenPacket(ctx context.Context, address string) (net.PacketConn, error) {
	s.listenCount.Add(1)
	s.lastAddress.Store(address)
	return net.ListenPacket("udp4", "127.0.0.1:0")
}

func newTestProxyDialer(name string, proxy netproxy.Dialer) *dialer.Dialer {
	opt := dialer.NewGlobalOption(&config.GlobalTrimmed{})
	d := dialer.NewDialer(proxy, opt, &dialer.Property{Property: D.Property{Name: name}}, true)
	const allSupported = uint32(0b1111)
	setDialerState(d, true, allSupported)
	d.Update(true, 10*time.Millisecond, common.NETWORK_TCP4, nil)
	d.Update(true, 10*time.Millisecond, common.NETWORK_UDP4, nil)
	return d
}

func TestGroupDialerDynamicSelectionAndLifecycle(t *testing.T) {
	opt := dialer.NewGlobalOption(&config.GlobalTrimmed{})
	p1 := &stubNetProxy{name: "up1"}
	p2 := &stubNetProxy{name: "up2"}
	d1 := newTestProxyDialer("up1", p1)
	d2 := newTestProxyDialer("up2", p2)
	defer d1.Close()
	defer d2.Close()

	// Use min_moving_avg so latency changes dynamically switch the chosen upstream.
	upGrp := NewDialerGroup(opt, "upstream",
		[]*dialer.Dialer{d1, d2},
		[]*dialer.Annotation{{}, {}},
		dialer.DialerSelectionPolicy{
			Policy:   consts.DialerSelectionPolicy_MinMovingAverageLatencies,
			EmaAlpha: 1,
		},
		nil,
	)
	defer upGrp.Close()

	d1.Update(true, 5*time.Millisecond, common.NETWORK_TCP4, nil)
	d1.Update(true, 5*time.Millisecond, common.NETWORK_UDP4, nil)
	d2.Update(true, 100*time.Millisecond, common.NETWORK_TCP4, nil)
	d2.Update(true, 100*time.Millisecond, common.NETWORK_UDP4, nil)

	gd := NewGroupDialer("upstream", func(name string) *DialerGroup {
		if name == "upstream" {
			return upGrp
		}
		return nil
	})
	if !gd.Alive() {
		t.Fatal("GroupDialer should be alive when upstream group has alive dialers")
	}

	// First dial picks up1 (5ms < 100ms).
	conn, err := gd.DialContext(context.Background(), "tcp", "1.1.1.1:443")
	if err != nil {
		t.Fatalf("DialContext #1: %v", err)
	}
	b, _ := io.ReadAll(conn)
	_ = conn.Close()
	if string(b) != "up1" {
		t.Fatalf("dial #1 hit %q, want up1", string(b))
	}

	// Flip latencies so up2 wins dynamically without rebuilding GroupDialer.
	d1.Update(true, 200*time.Millisecond, common.NETWORK_TCP4, nil)
	d1.Update(true, 200*time.Millisecond, common.NETWORK_UDP4, nil)
	d2.Update(true, 2*time.Millisecond, common.NETWORK_TCP4, nil)
	d2.Update(true, 2*time.Millisecond, common.NETWORK_UDP4, nil)

	conn2, err := gd.DialContext(context.Background(), "tcp", "1.1.1.1:443")
	if err != nil {
		t.Fatalf("DialContext #2: %v", err)
	}
	b2, _ := io.ReadAll(conn2)
	_ = conn2.Close()
	if string(b2) != "up2" {
		t.Fatalf("dial #2 hit %q, want up2", string(b2))
	}

	pc, err := gd.ListenPacket(context.Background(), "1.1.1.1:53")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	_ = pc.Close()
	if p2.listenCount.Load() != 1 {
		t.Fatalf("expected up2 ListenPacket count=1, got %d", p2.listenCount.Load())
	}

	// Lifecycle isolation: Connect/Disconnect on GroupDialer must NOT touch upstreams.
	if err := gd.Connect(); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	if err := gd.Disconnect(); err != nil {
		t.Fatalf("Disconnect: %v", err)
	}
	if p1.connectCount.Load() != 0 || p2.connectCount.Load() != 0 ||
		p1.disconnectCount.Load() != 0 || p2.disconnectCount.Load() != 0 {
		t.Fatalf("GroupDialer leaked Connect/Disconnect to upstream dialers")
	}

	// Closing upstream makes GroupDialer report not-alive and fail dials.
	_ = upGrp.Close()
	if gd.Alive() {
		t.Fatal("GroupDialer should be not-alive after upstream group closes")
	}
	if _, err := gd.DialContext(context.Background(), "tcp", "1.1.1.1:443"); err == nil {
		t.Fatal("expected error dialing closed upstream group")
	}
}

func TestGroupDialerMultiHopAndCycleGuard(t *testing.T) {
	opt := dialer.NewGlobalOption(&config.GlobalTrimmed{})
	edgeProxy := &stubNetProxy{name: "edge"}
	edgeDialer := newTestProxyDialer("edge", edgeProxy)
	defer edgeDialer.Close()

	groups := make(map[string]*DialerGroup)
	resolver := func(name string) *DialerGroup { return groups[name] }

	edgeGrp := NewDialerGroup(opt, "edge", []*dialer.Dialer{edgeDialer}, []*dialer.Annotation{{}},
		dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed, FixedIndex: 0}, nil)
	defer edgeGrp.Close()
	groups["edge"] = edgeGrp

	midDialer := newTestProxyDialer("mid", NewGroupDialer("edge", resolver))
	defer midDialer.Close()
	midGrp := NewDialerGroup(opt, "mid", []*dialer.Dialer{midDialer}, []*dialer.Annotation{{}},
		dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed, FixedIndex: 0}, nil)
	defer midGrp.Close()
	groups["mid"] = midGrp

	gd := NewGroupDialer("mid", resolver)
	conn, err := gd.DialContext(context.Background(), "tcp", "1.1.1.1:443")
	if err != nil {
		t.Fatalf("multi-hop DialContext: %v", err)
	}
	b, _ := io.ReadAll(conn)
	_ = conn.Close()
	if string(b) != "edge" {
		t.Fatalf("multi-hop got %q, want edge", string(b))
	}

	// Artificial runtime cycle: Alive must NOT recurse infinitely, and DialContext
	// must hit ErrViaDepthExceeded.
	var cyclicGroup *DialerGroup
	cyclicResolver := func(name string) *DialerGroup { return cyclicGroup }
	cycDialer := newTestProxyDialer("cyc", NewGroupDialer("cyc", cyclicResolver))
	defer cycDialer.Close()
	cyclicGroup = NewDialerGroup(opt, "cyc", []*dialer.Dialer{cycDialer}, []*dialer.Annotation{{}},
		dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed, FixedIndex: 0}, nil)
	defer cyclicGroup.Close()

	cyclicGD := NewGroupDialer("cyc", cyclicResolver)
	if !cyclicGD.Alive() {
		t.Fatal("expected non-recursive Alive() to return true for locally alive dialer")
	}
	if _, err := cyclicGD.DialContext(context.Background(), "tcp", "1.1.1.1:443"); !errors.Is(err, ErrViaDepthExceeded) {
		t.Fatalf("expected ErrViaDepthExceeded, got %v", err)
	}
}

func TestDialerSetViaModesAndIsolation(t *testing.T) {
	opt := dialer.NewGlobalOption(&config.GlobalTrimmed{})
	links := map[string][]string{
		"": {
			"socks5://127.0.0.1:1080#n1",
			"socks5://127.0.0.1:1081#n2",
		},
	}
	ds := NewDialerSetFromLinks(opt, links)
	ds.SetGroupResolver(func(name string) *DialerGroup { return nil })

	filters := [][]*config_parser.Function{
		{{Name: "name", Params: []*config_parser.Param{{Val: "n1"}}}},
		{{Name: "name", Params: []*config_parser.Param{{Val: "n2"}}}},
	}
	annotations := [][]*config_parser.Param{
		nil,
		{{Key: dialer.AnnotationKey_Via, Val: "direct"}},
	}
	dialers, _, _, err := ds.FilterAndAnnotateOwners(filters, annotations, "", "up_a")
	if err != nil {
		t.Fatalf("FilterAndAnnotateOwners: %v", err)
	}
	if len(dialers) != 2 {
		t.Fatalf("got %d dialers, want 2", len(dialers))
	}
	defer dialers[0].Close()
	defer dialers[1].Close()

	if dialers[0].Property.Via != "up_a" {
		t.Fatalf("n1 Via = %q, want up_a", dialers[0].Property.Via)
	}
	if dialers[1].Property.Via != "" {
		t.Fatalf("n2 Via = %q, want empty (direct opt-out)", dialers[1].Property.Via)
	}

	// Standalone n1 NodeInfo must NOT have leaked CreatedDialer.
	for _, info := range ds.nodeInfos {
		if info.Property.Name == "n1" && info.CreatedDialer != nil {
			t.Fatal("via leaked standalone NodeInfo.CreatedDialer for n1")
		}
	}

	// Same node with a different via gets a distinct wrapper.
	otherDialers, _, _, err := ds.FilterAndAnnotateOwners(filters[:1], [][]*config_parser.Param{nil}, "", "up_b")
	if err != nil {
		t.Fatalf("FilterAndAnnotateOwners up_b: %v", err)
	}
	defer otherDialers[0].Close()
	if otherDialers[0] == dialers[0] || otherDialers[0].Property.Via != "up_b" {
		t.Fatalf("expected distinct dialer for up_b, got same=%v dp=%q", otherDialers[0] == dialers[0], otherDialers[0].Property.Via)
	}

	// Reject block target.
	if _, _, _, err := ds.FilterAndAnnotateOwners(filters[:1], [][]*config_parser.Param{nil}, "", "block"); err == nil {
		t.Fatal("expected error for via=block")
	}

	// Reject missing resolver.
	noRes := NewDialerSetFromLinks(opt, links)
	if _, _, _, err := noRes.FilterAndAnnotateOwners(filters[:1], [][]*config_parser.Param{nil}, "", "up_a"); err == nil {
		t.Fatal("expected error when group resolver is nil")
	}
}

func TestGroupDialerZeroAllocHelpers(t *testing.T) {
	allocs := testing.AllocsPerRun(100, func() {
		if networkTypeForDial("tcp", "[2001:db8::1]:443") != common.NETWORK_TCP6 {
			t.Fatal("unexpected tcp6")
		}
		if networkTypeForDial("udp", "1.1.1.1:53") != common.NETWORK_UDP4 {
			t.Fatal("unexpected udp4")
		}
		if networkTypeForDial("tcp4", "1.1.1.1:80") != common.NETWORK_TCP4 {
			t.Fatal("unexpected tcp4")
		}
		if networkTypeForDial("udp6", "example.com:443") != common.NETWORK_UDP6 {
			t.Fatal("unexpected udp6")
		}
	})
	if allocs != 0 {
		t.Fatalf("networkTypeForDial allocs = %v, want 0", allocs)
	}

	opt := dialer.NewGlobalOption(&config.GlobalTrimmed{})
	d := newTestProxyDialer("up", &stubNetProxy{name: "up"})
	defer d.Close()
	g := NewDialerGroup(opt, "up", []*dialer.Dialer{d}, []*dialer.Annotation{{}},
		dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed, FixedIndex: 0}, nil)
	defer g.Close()
	gd := NewGroupDialer("up", func(string) *DialerGroup { return g })

	aliveAllocs := testing.AllocsPerRun(100, func() {
		if !gd.Alive() {
			t.Fatal("expected alive")
		}
	})
	if aliveAllocs != 0 {
		t.Fatalf("GroupDialer.Alive allocs = %v, want 0", aliveAllocs)
	}

	// Fixed-policy Alive must reflect FixedIndex specifically, not other members.
	d0 := newTestProxyDialer("d0", &stubNetProxy{name: "d0"})
	d1 := newTestProxyDialer("d1", &stubNetProxy{name: "d1"})
	defer d0.Close()
	defer d1.Close()
	d0.Update(false, 0, nil, errors.New("down"))
	d1.Update(true, 10*time.Millisecond, common.NETWORK_TCP4, nil)
	fg := NewDialerGroup(opt, "fixed", []*dialer.Dialer{d0, d1}, []*dialer.Annotation{{}, {}},
		dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed, FixedIndex: 0}, nil)
	defer fg.Close()
	fgd := NewGroupDialer("fixed", func(string) *DialerGroup { return fg })
	if fgd.Alive() {
		t.Fatal("Fixed GroupDialer.Alive must be false when FixedIndex member is dead")
	}
}

type stubCWConn struct{ net.Conn }

func (stubCWConn) CloseWrite() error { return nil }

type stubAddrPortPacketConn struct{ net.PacketConn }

func (stubAddrPortPacketConn) ReadFromAddrPort([]byte) (int, netip.AddrPort, error) {
	return 0, netip.AddrPort{}, nil
}
func (stubAddrPortPacketConn) WriteToAddrPort([]byte, netip.AddrPort) (int, error) {
	return 0, nil
}

type stubRichNetProxy struct{ stubNetProxy }

func (s *stubRichNetProxy) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	c1, c2 := net.Pipe()
	go func() { _ = c2.Close() }()
	return stubCWConn{Conn: c1}, nil
}

func (s *stubRichNetProxy) ListenPacket(ctx context.Context, address string) (net.PacketConn, error) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	return stubAddrPortPacketConn{PacketConn: pc}, nil
}

func TestGroupDialerTrackedConnAndPacketConnUnregister(t *testing.T) {
	opt := dialer.NewGlobalOption(&config.GlobalTrimmed{})
	d := newTestProxyDialer("rich", &stubRichNetProxy{})
	defer d.Close()
	g := NewDialerGroup(opt, "rich", []*dialer.Dialer{d}, []*dialer.Annotation{{}},
		dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed, FixedIndex: 0}, nil)
	defer g.Close()
	gd := NewGroupDialer("rich", func(string) *DialerGroup { return g })

	conn, err := gd.DialContext(context.Background(), "tcp", "1.1.1.1:443")
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	if _, ok := conn.(interface{ CloseWrite() error }); !ok {
		t.Fatal("expected wrapped conn to preserve CloseWrite()")
	}
	if got := d.ActiveConnCount(); got != 1 {
		t.Fatalf("ActiveConnCount after DialContext = %d, want 1", got)
	}
	_ = conn.Close()
	if got := d.ActiveConnCount(); got != 0 {
		t.Fatalf("ActiveConnCount after conn.Close() = %d, want 0", got)
	}

	pc, err := gd.ListenPacket(context.Background(), "1.1.1.1:53")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	if _, ok := pc.(addrPortPacketConn); !ok {
		t.Fatal("expected wrapped PacketConn to preserve ReadFromAddrPort/WriteToAddrPort")
	}
	if got := d.ActiveConnCount(); got != 1 {
		t.Fatalf("ActiveConnCount after ListenPacket = %d, want 1", got)
	}
	_ = pc.Close()
	if got := d.ActiveConnCount(); got != 0 {
		t.Fatalf("ActiveConnCount after pc.Close() = %d, want 0", got)
	}
}
