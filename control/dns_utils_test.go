/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.us>
 */

package control

import (
	"bytes"
	"net"
	"net/netip"
	"testing"

	"github.com/daeuniverse/dae/component/sniffing"
	dnsmessage "github.com/miekg/dns"
)

// packSVCBAnswer builds a NOERROR response with one SVCB/HTTPS record.
// hints maps SvcParam key 4 (ipv4hint) / 6 (ipv6hint) to addresses.
func packSVCBAnswer(t *testing.T, qname string, rrtype uint16, ttl uint32, v4, v6 []string) []byte {
	t.Helper()
	msg := &dnsmessage.Msg{}
	msg.SetQuestion(dnsmessage.Fqdn(qname), rrtype)
	msg.Response = true
	record := &dnsmessage.SVCB{
		Hdr:      dnsmessage.RR_Header{Name: dnsmessage.Fqdn(qname), Rrtype: rrtype, Class: dnsmessage.ClassINET, Ttl: ttl},
		Priority: 1,
		Target:   ".",
		Value:    []dnsmessage.SVCBKeyValue{&dnsmessage.SVCBAlpn{Alpn: []string{"h3", "h2"}}},
	}
	if len(v4) > 0 {
		hints := make([]net.IP, 0, len(v4))
		for _, s := range v4 {
			hints = append(hints, net.ParseIP(s).To4())
		}
		record.Value = append(record.Value, &dnsmessage.SVCBIPv4Hint{Hint: hints})
	}
	if len(v6) > 0 {
		hints := make([]net.IP, 0, len(v6))
		for _, s := range v6 {
			hints = append(hints, net.ParseIP(s))
		}
		record.Value = append(record.Value, &dnsmessage.SVCBIPv6Hint{Hint: hints})
	}
	// HTTPS is a SVCB with the same wire format; miekg models it separately.
	if rrtype == dnsmessage.TypeHTTPS {
		msg.Answer = append(msg.Answer, &dnsmessage.HTTPS{SVCB: *record})
	} else {
		msg.Answer = append(msg.Answer, record)
	}
	data, err := msg.Pack()
	if err != nil {
		t.Fatalf("pack: %v", err)
	}
	return data
}

// TestDnsAnswersSVCBHints pins that ipv4hint/ipv6hint from SVCB and HTTPS
// records are extracted like A/AAAA records: they feed ip(...) response
// matching and the domain lookup cache.
func TestDnsAnswersSVCBHints(t *testing.T) {
	for _, rrtype := range []uint16{dnsmessage.TypeHTTPS, dnsmessage.TypeSVCB} {
		data := packSVCBAnswer(t, "www.example.com", rrtype, 300,
			[]string{"10.1.2.3", "10.4.5.6"}, []string{"2001:db8::1"})
		ips, ttl := dnsAnswers(data)
		if ttl != 300 {
			t.Errorf("type %d: minTTL = %d, want 300", rrtype, ttl)
		}
		want := map[netip.Addr]bool{
			netip.MustParseAddr("10.1.2.3"):    true,
			netip.MustParseAddr("10.4.5.6"):    true,
			netip.MustParseAddr("2001:db8::1"): true,
		}
		if len(ips) != len(want) {
			t.Fatalf("type %d: got %v, want 3 hint addresses", rrtype, ips)
		}
		for _, ip := range ips {
			if !want[ip] {
				t.Errorf("type %d: unexpected address %v", rrtype, ip)
			}
		}
	}
}

// TestDnsAnswersSVCBWithoutHints pins the common case: an SVCB/HTTPS answer
// that only carries alpn/ech contributes no addresses, so ip(...) cannot match
// it and only the record TTL is reported.
func TestDnsAnswersSVCBWithoutHints(t *testing.T) {
	data := packSVCBAnswer(t, "www.example.com", dnsmessage.TypeHTTPS, 120, nil, nil)
	ips, ttl := dnsAnswers(data)
	if len(ips) != 0 {
		t.Fatalf("got %v, want no addresses", ips)
	}
	if ttl != 120 {
		t.Fatalf("minTTL = %d, want 120", ttl)
	}
}

// TestDnsAnswersStillReadsAAndAAAA guards against the SVCB branch disturbing
// the classic path.
func TestDnsAnswersStillReadsAAndAAAA(t *testing.T) {
	msg := &dnsmessage.Msg{}
	msg.SetQuestion("www.example.com.", dnsmessage.TypeA)
	msg.Response = true
	msg.Answer = append(msg.Answer,
		&dnsmessage.A{Hdr: dnsmessage.RR_Header{Name: "www.example.com.", Rrtype: dnsmessage.TypeA, Class: dnsmessage.ClassINET, Ttl: 60}, A: net.ParseIP("203.0.113.7").To4()},
		&dnsmessage.AAAA{Hdr: dnsmessage.RR_Header{Name: "www.example.com.", Rrtype: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET, Ttl: 30}, AAAA: net.ParseIP("2001:db8::2")},
	)
	data, err := msg.Pack()
	if err != nil {
		t.Fatalf("pack: %v", err)
	}
	ips, ttl := dnsAnswers(data)
	if len(ips) != 2 {
		t.Fatalf("got %v, want 2 addresses", ips)
	}
	if ttl != 30 {
		t.Fatalf("minTTL = %d, want 30 (the AAA record)", ttl)
	}
}

// buildECHConfigListBytes builds an ECHConfigList whose only ECHConfig carries
// publicName as its public_name. The key material is filler.
func buildECHConfigListBytes(publicName string) []byte {
	contents := []byte{0x2a}                            // config_id
	contents = append(contents, 0x00, 0x20)             // kem_id
	contents = append(contents, 0x00, 0x04)             // public_key length
	contents = append(contents, 0x01, 0x02, 0x03, 0x04) // public_key
	contents = append(contents, 0x00, 0x04)             // cipher_suites length
	contents = append(contents, 0x00, 0x01, 0x00, 0x01) // kdf_id, aead_id
	contents = append(contents, 0x00)                   // maximum_name_length
	contents = append(contents, byte(len(publicName)))
	contents = append(contents, publicName...)
	contents = append(contents, 0x00, 0x00) // extensions length

	config := []byte{0xfe, 0x0d, byte(len(contents) >> 8), byte(len(contents))}
	config = append(config, contents...)
	list := []byte{byte(len(config) >> 8), byte(len(config))}
	return append(list, config...)
}

// TestDnsECHConfigLists pins that the ech SvcParam of an HTTPS answer is
// extracted and reaches the sniffer's public-name registry, which is what lets
// the sniffer recognise a real ECH ClientHello later.
func TestDnsECHConfigLists(t *testing.T) {
	echRaw := buildECHConfigListBytes("public.example.net")
	msg := &dnsmessage.Msg{}
	msg.SetQuestion("www.example.com.", dnsmessage.TypeHTTPS)
	msg.Response = true
	msg.Answer = append(msg.Answer, &dnsmessage.HTTPS{SVCB: dnsmessage.SVCB{
		Hdr:      dnsmessage.RR_Header{Name: "www.example.com.", Rrtype: dnsmessage.TypeHTTPS, Class: dnsmessage.ClassINET, Ttl: 300},
		Priority: 1,
		Target:   ".",
		Value:    []dnsmessage.SVCBKeyValue{&dnsmessage.SVCBECHConfig{ECH: echRaw}},
	}})
	data, err := msg.Pack()
	if err != nil {
		t.Fatalf("pack: %v", err)
	}
	lists := dnsECHConfigLists(data)
	if len(lists) != 1 {
		t.Fatalf("got %d ech lists, want 1", len(lists))
	}
	if !bytes.Equal(lists[0], echRaw) {
		t.Fatalf("ech list mismatch: %x", lists[0])
	}

	sniffing.RegisterECHConfigList(lists[0])
	if !sniffing.IsECHPublicName("public.example.net") {
		t.Fatal("public_name did not reach the sniffer registry")
	}

	// Answers without SVCB/HTTPS records contribute nothing.
	plain := raceTestAnswer(t, "www.example.com", netip.MustParseAddr("203.0.113.7"))
	if lists := dnsECHConfigLists(plain); len(lists) != 0 {
		t.Fatalf("plain A answer yielded %d ech lists", len(lists))
	}
}
