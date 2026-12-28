package control

import (
	"net"
	"testing"

	"github.com/daeuniverse/dae/common/dnswire"
	"github.com/daeuniverse/dae/common/dnswire/dnstest"
	"github.com/daeuniverse/dae/component/dns"
	"github.com/daeuniverse/dae/config"
)

func newTestStaticForwarder(t *testing.T) *StaticForwarder {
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
	return &StaticForwarder{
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
