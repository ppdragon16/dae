// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/outbound"
	dnsmessage "github.com/miekg/dns"
)

func TestDnsRejectTruncatesTrailingSections(t *testing.T) {
	msg := &dnsmessage.Msg{}
	msg.SetQuestion("example.com.", dnsmessage.TypeAAAA)
	msg.Response = true
	msg.Truncated = true
	rr, err := dnsmessage.NewRR("example.com. 300 IN AAAA 2001:db8::1")
	if err != nil {
		t.Fatalf("NewRR: %v", err)
	}
	msg.Answer = []dnsmessage.RR{rr}
	opt := &dnsmessage.OPT{Hdr: dnsmessage.RR_Header{Name: ".", Rrtype: dnsmessage.TypeOPT, Class: 1232}}
	msg.Extra = []dnsmessage.RR{opt}

	raw, err := msg.Pack()
	if err != nil {
		t.Fatalf("Pack: %v", err)
	}
	origCap := cap(raw)
	origLen := len(raw)

	dc := &DnsController{}
	rejected := dc.reject(raw)
	if len(rejected) >= origLen {
		t.Fatalf("reject did not truncate trailing sections: len=%d, orig=%d", len(rejected), origLen)
	}
	if cap(rejected) != origCap {
		t.Fatalf("reject changed slice cap: got %d, want %d (must stay pool-compatible)", cap(rejected), origCap)
	}

	var parsed dnsmessage.Msg
	if err := parsed.Unpack(rejected); err != nil {
		t.Fatalf("Unpack rejected packet failed: %v", err)
	}
	if !parsed.Response {
		t.Fatalf("expected QR=1 in rejected response")
	}
	if parsed.Truncated {
		t.Fatalf("expected TC=0 in rejected response")
	}
	if len(parsed.Question) != 1 || parsed.Question[0].Name != "example.com." {
		t.Fatalf("unexpected question section: %+v", parsed.Question)
	}
	if len(parsed.Answer) != 0 || len(parsed.Ns) != 0 || len(parsed.Extra) != 0 {
		t.Fatalf("expected empty answer/ns/extra sections, got %d/%d/%d", len(parsed.Answer), len(parsed.Ns), len(parsed.Extra))
	}
}

func TestDnsCacheFixedTtlDoesNotPinEmptyAnswer(t *testing.T) {
	common.InitMetrics()
	c := NewCommonDnsCache()
	defer func() { _ = c.Close() }()

	// Build a NODATA DNS response (ANCOUNT=0) that has no RR TTL offsets.
	msg := &dnsmessage.Msg{}
	msg.SetQuestion("empty.example.com.", dnsmessage.TypeAAAA)
	msg.Response = true
	raw, err := msg.Pack()
	if err != nil {
		t.Fatalf("Pack: %v", err)
	}

	key := HashKey(4242)
	c.Save(key, raw, dnsCacheSaveOptions{FixedTtl: 60})
	if resp, _, _ := c.Get(key); resp != nil {
		t.Fatalf("empty answer must not be cached even with FixedTtl > 0")
	}
}

func TestDnsAnswersAndLookupDomainsUnmapIPv4MappedIPv6(t *testing.T) {
	common.InitMetrics()
	msg := &dnsmessage.Msg{}
	msg.SetQuestion("mapped.example.com.", dnsmessage.TypeAAAA)
	msg.Response = true
	rr, err := dnsmessage.NewRR("mapped.example.com. 120 IN AAAA ::ffff:192.0.2.55")
	if err != nil {
		t.Fatalf("NewRR: %v", err)
	}
	msg.Answer = []dnsmessage.RR{rr}
	raw, err := msg.Pack()
	if err != nil {
		t.Fatalf("Pack: %v", err)
	}

	ips, _ := dnsAnswersInto(raw, nil)
	if len(ips) != 1 {
		t.Fatalf("dnsAnswersInto len = %d, want 1", len(ips))
	}
	wantV4 := netip.MustParseAddr("192.0.2.55")
	if ips[0] != wantV4 || !ips[0].Is4() {
		t.Fatalf("dnsAnswersInto returned %v (is4=%v), want unmapped %v", ips[0], ips[0].Is4(), wantV4)
	}

	cache := NewCommonDnsCache()
	defer func() { _ = cache.Close() }()
	cache.Save(HashKey(9001), raw, dnsCacheSaveOptions{})

	dc := &DnsController{dnsCache: cache}
	resV4 := dc.LookupDomainsByIP(wantV4)
	if len(resV4) != 1 || resV4[0].QName != "mapped.example.com." {
		t.Fatalf("LookupDomainsByIP(v4) = %+v, want mapped.example.com.", resV4)
	}
	resMapped := dc.LookupDomainsByIP(netip.MustParseAddr("::ffff:192.0.2.55"))
	if len(resMapped) != 1 || resMapped[0].QName != "mapped.example.com." {
		t.Fatalf("LookupDomainsByIP(v4-in-v6) = %+v, want mapped.example.com.", resMapped)
	}
}

func TestHandleTcpDnsIgnoresResponseFlagQR1(t *testing.T) {
	cp := &ControlPlane{}
	src := netip.MustParseAddrPort("127.0.0.1:23456")
	dst := netip.MustParseAddrPort("127.0.0.1:53")

	msg := &dnsmessage.Msg{}
	msg.SetQuestion("qr1.example.com.", dnsmessage.TypeA)
	msg.Response = true
	raw, err := msg.Pack()
	if err != nil {
		t.Fatalf("Pack: %v", err)
	}

	client, server := net.Pipe()
	done := make(chan []byte, 1)
	go func() {
		defer client.Close()
		var hdr [2]byte
		binary.BigEndian.PutUint16(hdr[:], uint16(len(raw)))
		_, _ = client.Write(hdr[:])
		_, _ = client.Write(raw)
		_ = client.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		b, _ := io.ReadAll(client)
		done <- b
	}()

	err = cp.handleTcpDns(server, src, dst, &bpfRoutingResult{})
	_ = server.Close()
	if err != nil {
		t.Fatalf("handleTcpDns returned error on QR=1 packet: %v", err)
	}
	if resp := <-done; len(resp) != 0 {
		t.Fatalf("expected no response written for QR=1 packet, got %d bytes", len(resp))
	}
}

type noopPacketConn struct{}

func (noopPacketConn) ReadFrom([]byte) (int, net.Addr, error) { return 0, nil, io.EOF }
func (noopPacketConn) WriteTo([]byte, net.Addr) (int, error)  { return 0, nil }
func (noopPacketConn) Close() error                           { return nil }
func (noopPacketConn) LocalAddr() net.Addr                    { return nil }
func (noopPacketConn) SetDeadline(time.Time) error            { return nil }
func (noopPacketConn) SetReadDeadline(time.Time) error        { return nil }
func (noopPacketConn) SetWriteDeadline(time.Time) error       { return nil }

func TestUdpEndpointPoolLockFreeConcurrentGetStoreRemove(t *testing.T) {
	pool := &UdpEndpointPool{
		UdpEndpointKeyLocker: common.NewShardedKeyLocker(64, AddrPortPairShard),
	}
	keys := make([]UdpEndpointKey, 16)
	for i := range keys {
		keys[i] = UdpEndpointKey{
			Src: netip.MustParseAddrPort("127.0.0.1:10000"),
			Dst: netip.AddrPortFrom(netip.MustParseAddr("198.51.100.1"), uint16(20000+i)),
		}
	}

	var readersWg, writersWg sync.WaitGroup
	stop := make(chan struct{})
	// Readers hammer lock-free Get continuously.
	for range 4 {
		readersWg.Add(1)
		go func() {
			defer readersWg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					for _, k := range keys {
						_, _ = pool.Get(k)
					}
				}
			}
		}()
	}
	// Writers store and remove endpoints across shards.
	for w := range 4 {
		writersWg.Add(1)
		go func(id int) {
			defer writersWg.Done()
			for iter := range 100 {
				k := keys[(id+iter)%len(keys)]
				ue := &UdpEndpoint{UdpEndpointKey: k, conn: noopPacketConn{}}
				pool.store(k, ue)
				if iter%2 == 0 {
					pool.RemoveIfMatch(k, ue)
				} else {
					_ = pool.Remove(k)
				}
			}
		}(w)
	}
	writersWg.Wait()
	close(stop)
	readersWg.Wait()
}

func TestValidateRedirectAndValidatePriority(t *testing.T) {
	groups := make([]*outbound.DialerGroup, consts.OutboundBlock+3)
	groups[consts.OutboundDirect] = &outbound.DialerGroup{Name: "direct"}
	groups[consts.OutboundBlock] = &outbound.DialerGroup{Name: "block"}
	groups[consts.OutboundBlock+1] = &outbound.DialerGroup{Name: "proxy_a"}
	groups[consts.OutboundBlock+2] = &outbound.DialerGroup{Name: "proxy_b"}

	cp := &ControlPlane{}
	cp.outbounds.Store(testOutboundTable(groups))

	if err := cp.ValidateRedirect("proxy_a", "proxy_b"); err != nil {
		t.Fatalf("valid redirect rejected: %v", err)
	}
	if err := cp.ValidateRedirect("proxy_a", ""); err != nil {
		t.Fatalf("clearing redirect rejected: %v", err)
	}
	if err := cp.ValidateRedirect("proxy_a", "proxy_a"); err == nil {
		t.Fatalf("expected error on self-redirect")
	}
	if err := cp.ValidateRedirect("direct", "proxy_a"); err == nil {
		t.Fatalf("expected error redirecting reserved outbound 'direct'")
	}
	if err := cp.ValidateRedirect("proxy_a", "nonexistent"); err == nil {
		t.Fatalf("expected error redirecting to unknown outbound")
	}

	if err := cp.ValidatePriority("proxy_a", "", "", "1"); err != nil {
		t.Fatalf("valid priority rejected: %v", err)
	}
	if err := cp.ValidatePriority("proxy_a", "", "", ""); err != nil {
		t.Fatalf("clearing priority rejected: %v", err)
	}
	if err := cp.ValidatePriority("missing_group", "", "", "1"); err == nil {
		t.Fatalf("expected error for missing outbound")
	}
	if err := cp.ValidatePriority("proxy_a", "", "", "not-a-valid-priority(abc)"); err == nil {
		t.Fatalf("expected error for invalid priority syntax")
	}
}
