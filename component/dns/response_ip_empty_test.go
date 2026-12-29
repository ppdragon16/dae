/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package dns

import (
	"net/netip"
	"reflect"
	"testing"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/common/dnswire"
	"github.com/daeuniverse/dae/config"
	"github.com/daeuniverse/dae/pkg/config_parser"
)

func buildResponseDns(t *testing.T, responseBlock string) *Dns {
	t.Helper()
	src := "dns {\n  upstream {\n    race_dns: 'race(udp://1.1.1.1:53,udp://8.8.8.8:53)'\n  }\n" +
		"  routing {\n    response {\n" + responseBlock + "      fallback: accept\n    }\n  }\n}\n"
	sections, err := config_parser.Parse(src)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	var dnsCfg config.Dns
	if err := config.SectionParser(reflect.ValueOf(&dnsCfg), sections[0]); err != nil {
		t.Fatalf("section: %v", err)
	}
	config.ApplyEmptyDnsDefaults(&dnsCfg)
	s, err := New(&dnsCfg, &NewOption{UpstreamReadyCallback: func(*Upstream) {}}, map[string]uint8{})
	if err != nil {
		t.Fatalf("dns.New: %v", err)
	}
	return s
}

func selectResponse(t *testing.T, s *Dns, ips []netip.Addr) consts.DnsResponseOutboundIndex {
	t.Helper()
	idx, _, err := s.ResponseSelect("example.com.", uint16(dnswire.TypeA), ips, 0, nil, [6]byte{}, netip.Addr{})
	if err != nil {
		t.Fatalf("ResponseSelect: %v", err)
	}
	return idx
}

// TestResponseIpEmptyWithCidrs pins the response block that used to abort the
// daemon at startup: a standalone ip(empty) rule next to ip(<cidr list>) (the
// shape a geoip: expansion takes). The rule merge folds the pair into
// ip(empty, <cidrs>), so the parser must read the operands as a union.
func TestResponseIpEmptyWithCidrs(t *testing.T) {
	// Two rules: folded by the rule merge.
	s := buildResponseDns(t, "      ip(empty) -> accept\n      ip(192.0.2.0/24, 198.51.100.0/24) -> accept\n"+
		"      qtype(a, aaaa) -> race_dns\n")
	cases := []struct {
		name string
		ips  []netip.Addr
		want string
	}{
		{"empty answer", nil, "accept"},
		{"cidr answer", []netip.Addr{netip.MustParseAddr("192.0.2.7")}, "accept"},
		{"foreign answer", []netip.Addr{netip.MustParseAddr("203.0.113.7")}, "race"},
	}
	for _, tc := range cases {
		idx := selectResponse(t, s, tc.ips)
		switch tc.want {
		case "accept":
			if idx != consts.DnsResponseOutboundIndex_Accept {
				t.Fatalf("%s: outbound = %v, want accept", tc.name, idx)
			}
		case "race":
			if idx.IsReserved() {
				t.Fatalf("%s: outbound = %v, want the race group", tc.name, idx)
			}
		}
	}

	// The same union written explicitly still works.
	s = buildResponseDns(t, "      ip(empty, 192.0.2.0/24) -> accept\n")
	if idx := selectResponse(t, s, nil); idx != consts.DnsResponseOutboundIndex_Accept {
		t.Fatalf("explicit ip(empty, cidr): empty answer = %v, want accept", idx)
	}
	if idx := selectResponse(t, s, []netip.Addr{netip.MustParseAddr("192.0.2.7")}); idx != consts.DnsResponseOutboundIndex_Accept {
		t.Fatalf("explicit ip(empty, cidr): cidr answer = %v, want accept", idx)
	}

	// Negated union: !ip(empty, <cidr>) matches neither an empty answer nor a
	// CIDR answer, and nothing else is rejected.
	s = buildResponseDns(t, "      !ip(empty, 192.0.2.0/24) -> reject\n")
	if idx := selectResponse(t, s, nil); idx != consts.DnsResponseOutboundIndex_Accept {
		t.Fatalf("!ip(empty, cidr): empty answer = %v, want accept", idx)
	}
	if idx := selectResponse(t, s, []netip.Addr{netip.MustParseAddr("192.0.2.7")}); idx != consts.DnsResponseOutboundIndex_Accept {
		t.Fatalf("!ip(empty, cidr): cidr answer = %v, want accept", idx)
	}
	if idx := selectResponse(t, s, []netip.Addr{netip.MustParseAddr("203.0.113.7")}); idx != consts.DnsResponseOutboundIndex_Reject {
		t.Fatalf("!ip(empty, cidr): foreign answer = %v, want reject", idx)
	}
}
