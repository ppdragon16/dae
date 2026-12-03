/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package dns

import (
	"testing"

	"github.com/daeuniverse/dae/config"
	"github.com/daeuniverse/dae/pkg/config_parser"
)

// TestNoOptimisticCacheMatcher pins that dns.no_optimistic_cache accepts the
// same domain keys as qname(...) and that matching is per-name.
func TestNoOptimisticCacheMatcher(t *testing.T) {
	s, err := New(&config.Dns{
		Upstream: []config.KeyableString{"up:udp://1.1.1.1:53"},
		NoOptimisticCache: []string{
			"full:exact.example.com",
			"suffix:suffixed.test",
			"keyword:ads",
			"regex:^dyn[0-9]+\\.example\\.net$",
			// geosite: needs the geo assets to expand; its syntax is covered by
			// TestParseNoOptimisticCache and the load path mirrors routing rules.
		},
		Routing: config.DnsRouting{
			Request:  config.DnsRequestRouting{Fallback: "asis"},
			Response: config.DnsResponseRouting{Fallback: "accept"},
		},
	}, &NewOption{UpstreamReadyCallback: func(*Upstream) {}}, map[string]uint8{})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	cases := []struct {
		name     string
		optimist bool
	}{
		{"exact.example.com.", false},
		{"sub.exact.example.com.", true}, // full: does not cover subdomains
		{"suffixed.test.", false},
		{"x.suffixed.test.", false},
		{"ads.example.com.", false},
		{"dyn12.example.net.", false},
		{"dynx.example.net.", true},
		{"normal.example.com.", true},
	}
	for _, tc := range cases {
		if got := s.OptimisticCacheAllowed(tc.name); got != tc.optimist {
			t.Errorf("OptimisticCacheAllowed(%q) = %v, want %v", tc.name, got, tc.optimist)
		}
	}
}

func TestParseNoOptimisticCache(t *testing.T) {
	params, err := ParseNoOptimisticCache([]string{"SUFFIX:lan", "regex:^a:b$", "geosite:gfw"})
	if err != nil {
		t.Fatalf("ParseNoOptimisticCache: %v", err)
	}
	if len(params) != 3 {
		t.Fatalf("got %d params", len(params))
	}
	if params[0].Key != "suffix" || params[0].Val != "lan" {
		t.Fatalf("param 0 = %+v", params[0])
	}
	if params[1].Key != "regex" || params[1].Val != "^a:b$" {
		t.Fatalf("param 1 = %+v (value must keep its colons)", params[1])
	}
	if params[2].Key != "geosite" || params[2].Val != "gfw" {
		t.Fatalf("param 2 = %+v", params[2])
	}

	for _, bad := range [][]string{
		{"no-key.example.com"},
		{"bogus:example.com"},
		{"suffix:"},
		{":value"},
	} {
		if _, err := ParseNoOptimisticCache(bad); err == nil {
			t.Fatalf("expected an error for %v", bad)
		}
	}
}

// TestDomainSetMatcherMatchDoesNotAllocate pins the per-query cost of the
// no_optimistic_cache decision: Match must not touch the heap. The result
// bitmap used to escape through the routing.DomainMatcher interface, costing
// one 4-byte allocation on every expired cache hit.
func TestDomainSetMatcherMatchDoesNotAllocate(t *testing.T) {
	m, err := NewDomainSetMatcher([]*config_parser.Param{
		{Key: "full", Val: "strict.example.com"},
		{Key: "suffix", Val: ".bank.example"},
		{Key: "keyword", Val: "blocked"},
	})
	if err != nil {
		t.Fatalf("NewDomainSetMatcher: %v", err)
	}
	d := &Dns{noOptimisticCache: m}
	for _, qname := range []string{"www.strict.example.com", "cdn.other.example.net"} {
		allocs := testing.AllocsPerRun(100, func() {
			if !d.OptimisticCacheAllowed(qname) {
				t.Fatalf("OptimisticCacheAllowed(%q) = false, want true", qname)
			}
		})
		if allocs != 0 {
			t.Fatalf("OptimisticCacheAllowed(%q) allocated %v per call, want 0", qname, allocs)
		}
	}
	// No policy configured (nil matcher) must be free as well.
	empty := &Dns{}
	if allocs := testing.AllocsPerRun(100, func() { empty.OptimisticCacheAllowed("any.example") }); allocs != 0 {
		t.Fatalf("nil matcher allocated %v per call, want 0", allocs)
	}
}
