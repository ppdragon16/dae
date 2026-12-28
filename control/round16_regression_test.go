package control

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/common/dnswire"
	"github.com/daeuniverse/dae/common/dnswire/dnstest"
	"github.com/daeuniverse/dae/component/dns"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/dae/config"
	"github.com/daeuniverse/dae/pkg/config_parser"
	D "github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
)

func TestConnectivitySuppressedDuringReloadAndClearedOnCutover(t *testing.T) {
	var writes atomic.Int32
	core := &controlPlaneCore{
		connectivityWriter: func(outbound uint8, networkType *common.NetworkType, value uint32) error {
			writes.Add(1)
			return nil
		},
	}
	core.connectivitySuppressed.Store(true)
	rtSnap, err := newGlobalRuntime(&config.Global{
		LogLevel:               "info",
		RerouteMode:            consts.RerouteMode_None,
		SniffVerifyMode:        consts.SniffVerifyMode_None,
		UnexpectedExitBehavior: "bypass",
		NoConnectivityBehavior: "direct",
		CheckInterval:          30 * time.Second,
	})
	if err != nil {
		t.Fatalf("newGlobalRuntime: %v", err)
	}
	rtStore := &runtimeConfigStore{}
	rtStore.store(rtSnap)
	cb := core.outboundAliveChangeCallbackWithGuard(2, "proxy", rtStore, nil)

	cb(false, common.NETWORK_TCP4)
	if got := writes.Load(); got != 0 {
		t.Fatalf("suppressed reload callback wrote %d BPF entries, want 0", got)
	}

	core.connectivitySuppressed.Store(false)
	cb(true, common.NETWORK_TCP4)
	if got := writes.Load(); got != 1 {
		t.Fatalf("post-cutover callback wrote %d BPF entries, want 1", got)
	}
}

func TestRelayDirectionShortIdleKeepsRearming(t *testing.T) {
	srcR, srcW := net.Pipe()
	dstR, dstW := net.Pipe()
	defer srcR.Close()
	defer srcW.Close()
	defer dstR.Close()
	defer dstW.Close()

	var idle atomic.Int64
	idle.Store(int64(90 * time.Millisecond))

	done := make(chan error, 1)
	go func() {
		done <- relayDirectionWithBuf(dstW, srcR, &idle, 512, 2)
	}()

	// Drain dst side concurrently.
	gotCh := make(chan []byte, 1)
	go func() {
		b, _ := io.ReadAll(dstR)
		gotCh <- b
	}()

	// Send 6 small writes spaced 35ms apart (~210ms total > 90ms idle):
	// each interval is well under 90ms, so an active flow must NOT time out.
	for i := range 6 {
		if _, err := srcW.Write([]byte{byte('a' + i)}); err != nil {
			t.Fatalf("write %d: %v", i, err)
		}
		time.Sleep(35 * time.Millisecond)
	}
	_ = srcW.Close()

	if err := <-done; err != nil && !errors.Is(err, io.EOF) {
		t.Fatalf("active short-idle relay failed prematurely: %v", err)
	}
	_ = dstW.Close()
	if got := string(<-gotCh); got != "abcdef" {
		t.Fatalf("relayed payload = %q, want %q", got, "abcdef")
	}
}

func TestDnsManagerStreamSendsOnceWithoutRetransmit(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()

	var received atomic.Int32
	go func() {
		var lenBuf [2]byte
		for {
			if _, err := io.ReadFull(server, lenBuf[:]); err != nil {
				return
			}
			n := int(binary.BigEndian.Uint16(lenBuf[:]))
			msg := make([]byte, n)
			if _, err := io.ReadFull(server, msg); err != nil {
				return
			}
			count := received.Add(1)
			if count == 1 {
				// Reply after 1.15s (> dnsRetryInterval=1s, < 2s attempt timeout).
				go func(req []byte) {
					time.Sleep(1150 * time.Millisecond)
					req[2] |= 0x80
					out := make([]byte, 2+len(req))
					binary.BigEndian.PutUint16(out[:2], uint16(len(req)))
					copy(out[2:], req)
					_, _ = server.Write(out)
				}(msg)
			}
		}
	}()

	mgr := NewDnsManager(client, true, "test-tcp-single-send")
	defer mgr.Close()

	q := make([]byte, 24)
	binary.BigEndian.PutUint16(q[:2], 0x4242)
	resp, err := mgr.Resolve(context.Background(), q)
	if err != nil {
		t.Fatalf("TCP Resolve failed: %v", err)
	}
	if len(resp) != len(q) {
		t.Fatalf("TCP Resolve resp len = %d, want %d", len(resp), len(q))
	}
	if got := received.Load(); got != 1 {
		t.Fatalf("TCP DnsManager sent %d copies of the query, want 1 (no duplicate retransmit)", got)
	}
}

func TestObtainUdpRoutineParamDropsTruncatedDatagram(t *testing.T) {
	ln, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer ln.Close()

	sender, err := net.DialUDP("udp4", nil, ln.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatalf("DialUDP: %v", err)
	}
	defer sender.Close()

	oversize := bytes.Repeat([]byte{0x5A}, consts.EthernetMtu+128)
	if _, err := sender.Write(oversize); err != nil {
		t.Fatalf("Write oversize datagram: %v", err)
	}
	_ = ln.SetReadDeadline(time.Now().Add(2 * time.Second))

	var oob [128]byte
	param, err := obtainUdpRoutineParam(ln, oob[:])
	if !errors.Is(err, errUdpTruncated) || param != nil {
		t.Fatalf("obtainUdpRoutineParam(oversize) = (%v, %v), want (nil, errUdpTruncated)", param, err)
	}
}

type blockingPacketDialer struct {
	netproxy.Dialer
	started chan struct{}
	once    sync.Once
}

func (d *blockingPacketDialer) Alive() bool       { return true }
func (d *blockingPacketDialer) Connect() error    { return nil }
func (d *blockingPacketDialer) Disconnect() error { return nil }

func (d *blockingPacketDialer) ListenPacket(ctx context.Context, addr string) (net.PacketConn, error) {
	d.once.Do(func() { close(d.started) })
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestDoQCloseDoesNotBlockBehindHangingDial(t *testing.T) {
	bd := &blockingPacketDialer{started: make(chan struct{})}
	blockDialer := dialer.NewDialer(bd, &dialer.GlobalOption{}, &dialer.Property{Property: D.Property{Name: "block"}}, false)
	defer blockDialer.Close()
	d := NewDoQ(&dns.Upstream{Hostname: "dns.example"}, dialArgument{
		Dialer: blockDialer,
		Target: netip.MustParseAddrPort("1.1.1.1:853"),
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		_, _, err := d.getConnection(ctx)
		errCh <- err
	}()

	<-bd.started

	closeDone := make(chan struct{})
	go func() {
		_ = d.Close()
		close(closeDone)
	}()

	select {
	case <-closeDone:
	case <-time.After(1 * time.Second):
		t.Fatal("DoQ.Close() blocked behind in-flight dial")
	}
	cancel()
	<-errCh
}

type localUDPDialer struct {
	netproxy.Dialer
}

func (localUDPDialer) Alive() bool       { return true }
func (localUDPDialer) Connect() error    { return nil }
func (localUDPDialer) Disconnect() error { return nil }
func (localUDPDialer) Name() string      { return "local-udp" }
func (localUDPDialer) Dial(network, address string) (net.Conn, error) {
	return net.Dial(network, address)
}
func (localUDPDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, address)
}
func (localUDPDialer) ListenPacket(ctx context.Context, address string) (net.PacketConn, error) {
	return net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
}

func TestDnsControllerIpVersionPreferAlternateErrorPreservesPrimary(t *testing.T) {
	common.InitMetrics()
	// Start a local UDP DNS server that answers A queries immediately.
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 512)
		for {
			n, from, err := pc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			msg, err := dnstest.Unpack(buf[:n])
			if err != nil || len(msg.Question) == 0 {
				continue
			}
			resp := &dnstest.Msg{
				ID:                 msg.ID,
				Response:           true,
				RecursionDesired:   msg.RecursionDesired,
				RecursionAvailable: true,
				Question:           msg.Question,
			}
			q := msg.Question[0]
			if q.Qtype == dnswire.TypeA {
				resp.Answer = append(resp.Answer, dnstest.A(q.Name, 60, "93.184.216.34"))
			}
			if wire, err := resp.Pack(); err == nil {
				_, _ = pc.WriteToUDP(wire, from)
			}
		}
	}()

	cfgText := `dns {
  ipversion_prefer: 6
  upstream {
    up_a: 'udp://` + pc.LocalAddr().String() + `'
    up_aaaa_fail: 'udp://127.0.0.1:1'
  }
  routing {
    request {
      qtype(aaaa) -> up_aaaa_fail
      fallback: up_a
    }
    response {
      fallback: accept
    }
  }
}`
	secs, err := config_parser.Parse(cfgText)
	if err != nil || len(secs) != 1 {
		t.Fatalf("Parse dns config: %v (len=%d)", err, len(secs))
	}
	var dnsCfg config.Dns
	if err := config.SectionParser(reflect.ValueOf(&dnsCfg), secs[0]); err != nil {
		t.Fatalf("SectionParser: %v", err)
	}
	config.ApplyEmptyDnsDefaults(&dnsCfg)

	dnsUpstream, err := dns.New(&dnsCfg, &dns.NewOption{
		UpstreamReadyCallback: func(*dns.Upstream) {},
	}, map[string]uint8{"direct": 0})
	if err != nil {
		t.Fatalf("dns.New: %v", err)
	}
	defer dnsUpstream.Release()

	directDialer := dialer.NewDialer(localUDPDialer{}, &dialer.GlobalOption{}, &dialer.Property{Property: D.Property{Name: "direct"}}, false)
	defer directDialer.Close()

	dc, err := NewDnsController(dnsUpstream, &DnsControllerOption{
		IpVersionPrefer:    6,
		MatchBitmap:        func(string, []uint32) {},
		NewLookupCache:     func(netip.Addr, *[32]uint32) error { return nil },
		LookupCacheTimeout: func(netip.Addr, *[32]uint32) error { return nil },
		ClearLookupCache:   func() error { return nil },
		BestDialerChooser: func(req *dnsRequest, upstream *dns.Upstream, outArg *dialArgument) error {
			if upstream.Port == 1 {
				return errors.New("simulated AAAA upstream error")
			}
			*outArg = dialArgument{
				Dialer:      directDialer,
				networkType: common.NETWORK_UDP4,
				Target:      netip.MustParseAddrPort(pc.LocalAddr().String()),
			}
			return nil
		},
	})
	if err != nil {
		t.Fatalf("NewDnsController: %v", err)
	}
	defer dc.Close()

	q := new(dnstest.Msg)
	q.SetQuestion("example.com.", dnswire.TypeA)
	wire, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	req := &dnsRequest{
		routingResult: &bpfRoutingResult{},
	}
	req.Src = netip.MustParseAddrPort("127.0.0.1:12345")
	dnsResp := &dnsResponseData{}
	if err := dc.resolveQuery(wire, req, dnsQueryInfo(wire), dnsResp); err != nil {
		t.Fatalf("resolveQuery failed when alternate AAAA probe errored: %v", err)
	}
	if dnsResp.rejected || len(dnsResp.respData) == 0 {
		t.Fatalf("expected non-rejected primary A response, got rejected=%v len=%d", dnsResp.rejected, len(dnsResp.respData))
	}
	var ips [4]netip.Addr
	gotIPs, _ := dnsAnswersInto(dnsResp.respData, ips[:0])
	if len(gotIPs) != 1 || gotIPs[0] != netip.MustParseAddr("93.184.216.34") {
		t.Fatalf("got A answers %v, want [93.184.216.34]", gotIPs)
	}
}

func TestDnsManagerStreamHealthySurvivesConcurrentSlowQueryOverTCP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer ln.Close()

	// Server replies immediately to "fast.example." and ignores "slow.example.".
	go func() {
		srv, err := ln.Accept()
		if err != nil {
			return
		}
		defer srv.Close()
		var lenBuf [2]byte
		for {
			if _, err := io.ReadFull(srv, lenBuf[:]); err != nil {
				return
			}
			n := int(binary.BigEndian.Uint16(lenBuf[:]))
			msg := make([]byte, n)
			if _, err := io.ReadFull(srv, msg); err != nil {
				return
			}
			q, err := dnstest.Unpack(msg)
			if err != nil || len(q.Question) == 0 {
				continue
			}
			if q.Question[0].Name == "slow.example." {
				continue
			}
			resp := &dnstest.Msg{
				ID:                 q.ID,
				Response:           true,
				RecursionDesired:   q.RecursionDesired,
				RecursionAvailable: true,
				Question:           q.Question,
			}
			wire, err := resp.Pack()
			if err != nil {
				continue
			}
			var hdr [2]byte
			binary.BigEndian.PutUint16(hdr[:], uint16(len(wire)))
			_, _ = srv.Write(append(hdr[:], wire...))
		}
	}()

	cli, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("net.Dial: %v", err)
	}
	dm := NewDnsManager(cli, true, "test-tcp")
	defer dm.Close()

	slowQ := new(dnstest.Msg)
	slowQ.SetQuestion("slow.example.", dnswire.TypeA)
	slowWire, _ := slowQ.Pack()

	fastQ := new(dnstest.Msg)
	fastQ.SetQuestion("fast.example.", dnswire.TypeA)
	fastWire, _ := fastQ.Pack()

	// Launch slow query and immediately send a fast query without sleeping so
	// both arm deadlines at ~T0; the socket read deadline must stay past the
	// 2s per-query timer so the healthy TCP stream survives slow's timeout.
	slowDone := make(chan error, 1)
	go func() {
		_, err := dm.Resolve(context.Background(), slowWire)
		slowDone <- err
	}()
	if _, err := dm.Resolve(context.Background(), fastWire); err != nil {
		t.Fatalf("fast query failed: %v", err)
	}
	if err := <-slowDone; err == nil {
		t.Fatal("expected slow query to time out")
	}

	// Stream must still be alive for subsequent queries.
	if _, err := dm.Resolve(context.Background(), fastWire); err != nil {
		t.Fatalf("healthy TCP stream was torn down by single slow query: %v", err)
	}
}

func TestRelayDirectionShortIdleActiveNearHalfIntervalDoesNotTimeout(t *testing.T) {
	srcR, srcW := net.Pipe()
	dstR, dstW := net.Pipe()
	defer srcR.Close()
	defer srcW.Close()
	defer dstR.Close()
	defer dstW.Close()

	var idle atomic.Int64
	idle.Store(int64(100 * time.Millisecond))

	done := make(chan error, 1)
	go func() {
		done <- relayDirectionWithBuf(dstW, srcR, &idle, 512, 2)
	}()
	gotCh := make(chan []byte, 1)
	go func() {
		b, _ := io.ReadAll(dstR)
		gotCh <- b
	}()

	// Write at t=0, t=40ms (< idle/2), then t=105ms (65ms gap < 100ms idle):
	// previously the t=40ms read skipped re-arming, expiring the t=0 deadline at t=100ms.
	if _, err := srcW.Write([]byte("1")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(40 * time.Millisecond)
	if _, err := srcW.Write([]byte("2")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(65 * time.Millisecond)
	if _, err := srcW.Write([]byte("3")); err != nil {
		t.Fatal(err)
	}
	_ = srcW.Close()

	if err := <-done; err != nil && !errors.Is(err, io.EOF) {
		t.Fatalf("active short-idle relay timed out prematurely: %v", err)
	}
	_ = dstW.Close()
	if got := string(<-gotCh); got != "123" {
		t.Fatalf("relayed payload = %q, want 123", got)
	}
}

func TestReconcileDomainMapsAfterReloadReFlushesStates(t *testing.T) {
	var bumpUpdates, routingUpdates int
	core := &controlPlaneCore{
		domainStates:    make(map[netip.Addr]*domainState),
		domainBitLength: 8,
		domainMapOps: &domainMapOps{
			updateBump:    func([4]uint32, bpfDomainRouting) error { bumpUpdates++; return nil },
			deleteBump:    func([4]uint32) error { return nil },
			updateRouting: func([4]uint32, bpfDomainRouting) error { routingUpdates++; return nil },
			deleteRouting: func([4]uint32) error { return nil },
		},
	}

	var nonZero [32]uint32
	nonZero[0] = 1
	var zero [32]uint32
	ip1 := netip.MustParseAddr("1.1.1.1")
	ip2 := netip.MustParseAddr("2.2.2.2")
	if err := core.BatchNewDomain(ip1, &nonZero); err != nil {
		t.Fatal(err)
	}
	if err := core.BatchNewDomain(ip2, &zero); err != nil {
		t.Fatal(err)
	}
	if bumpUpdates != 1 || routingUpdates != 1 {
		t.Fatalf("initial updates = (%d, %d), want (1, 1)", bumpUpdates, routingUpdates)
	}

	// Reconcile resets cached BPF presence flags and re-flushes non-zero states
	// (while keeping all-zero states absent from BPF).
	if err := core.reconcileDomainMapsAfterReload(); err != nil {
		t.Fatal(err)
	}
	if bumpUpdates != 2 || routingUpdates != 2 {
		t.Fatalf("post-reconcile updates = (%d, %d), want (2, 2)", bumpUpdates, routingUpdates)
	}
}
