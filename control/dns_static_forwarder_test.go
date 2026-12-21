package control

import (
	"net"
	"testing"

	"github.com/daeuniverse/dae/component/dns"
	"github.com/daeuniverse/dae/config"
	dnsmessage "github.com/miekg/dns"
)

func newTestStaticForwarder(t *testing.T) *StaticForwarder {
	t.Helper()
	routing, err := dns.New(&config.Dns{
		Static: map[string]config.DnsStaticEntry{
			"local": {
				A:    []string{"192.0.2.1"},
				AAAA: []string{"2001:db8::1"},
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
		q := new(dnsmessage.Msg)
		q.SetQuestion("example.com.", dnsmessage.TypeA)
		q.SetEdns0(4096, false)
		raw, err := q.Pack()
		if err != nil {
			t.Fatalf("pack query: %v", err)
		}

		respRaw, err := sf.ForwardDNS(raw)
		if err != nil {
			t.Fatalf("ForwardDNS: %v", err)
		}
		var resp dnsmessage.Msg
		if err := resp.Unpack(respRaw); err != nil {
			t.Fatalf("unpack resp: %v", err)
		}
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
		if len(opt.Option) != 0 {
			t.Fatalf("expected no EDNS0 options, got %d", len(opt.Option))
		}
	})

	t.Run("OPT with DO bit falls back and preserves DO", func(t *testing.T) {
		q := new(dnsmessage.Msg)
		q.SetQuestion("example.com.", dnsmessage.TypeA)
		q.SetEdns0(1232, true)
		raw, err := q.Pack()
		if err != nil {
			t.Fatalf("pack query: %v", err)
		}

		respRaw, err := sf.ForwardDNS(raw)
		if err != nil {
			t.Fatalf("ForwardDNS: %v", err)
		}
		var resp dnsmessage.Msg
		if err := resp.Unpack(respRaw); err != nil {
			t.Fatalf("unpack resp: %v", err)
		}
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

	t.Run("OPT with EDNS0 options falls back and preserves options", func(t *testing.T) {
		q := new(dnsmessage.Msg)
		q.SetQuestion("example.com.", dnsmessage.TypeAAAA)
		optReq := &dnsmessage.OPT{
			Hdr: dnsmessage.RR_Header{
				Name:   ".",
				Rrtype: dnsmessage.TypeOPT,
			},
		}
		optReq.SetUDPSize(1400)
		optReq.Option = append(optReq.Option,
			&dnsmessage.EDNS0_COOKIE{Code: dnsmessage.EDNS0COOKIE, Cookie: "0123456789abcdef"},
			&dnsmessage.EDNS0_SUBNET{
				Code:          dnsmessage.EDNS0SUBNET,
				Family:        1,
				SourceNetmask: 24,
				Address:       net.IPv4(198, 51, 100, 0),
			},
		)
		q.Extra = append(q.Extra, optReq)
		raw, err := q.Pack()
		if err != nil {
			t.Fatalf("pack query: %v", err)
		}

		respRaw, err := sf.ForwardDNS(raw)
		if err != nil {
			t.Fatalf("ForwardDNS: %v", err)
		}
		var resp dnsmessage.Msg
		if err := resp.Unpack(respRaw); err != nil {
			t.Fatalf("unpack resp: %v", err)
		}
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
		if len(opt.Option) != 2 {
			t.Fatalf("EDNS0 options = %d, want 2", len(opt.Option))
		}
	})
}
