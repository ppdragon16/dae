/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"errors"
	"net/netip"
	"testing"
)

// TestResolveUdpDnsRoutingResultTriesNormalizedKeyFirst pins the lookup order:
// LAN clients share the sport=0 DNS tuple, so that key is probed first; WAN
// local processes keep their real source port as the fallback.
func TestResolveUdpDnsRoutingResultTriesNormalizedKeyFirst(t *testing.T) {
	src := netip.MustParseAddrPort("192.168.16.129:44081")
	dst := netip.MustParseAddrPort("8.8.8.8:53")
	var asked []string
	lookup := func(s, d netip.AddrPort, out *bpfRoutingResult) error {
		asked = append(asked, s.String())
		out.Mark = 7
		return nil
	}

	result, cacheable, found := resolveUdpDnsRoutingResult(lookup, src, dst)
	if !cacheable || !found {
		t.Fatalf("a successful normalized lookup must be cacheable and found: cacheable=%v found=%v", cacheable, found)
	}
	if result.Mark != 7 {
		t.Fatalf("result not filled by the lookup: mark=%d", result.Mark)
	}
	if len(asked) != 1 || asked[0] != "192.168.16.129:0" {
		t.Fatalf("expected one lookup with the normalized key, got %v", asked)
	}
}

// TestResolveUdpDnsRoutingResultFallsBackToRealPort covers WAN-egress local
// processes, whose DNS tuples keep the real source port.
func TestResolveUdpDnsRoutingResultFallsBackToRealPort(t *testing.T) {
	src := netip.MustParseAddrPort("192.168.16.129:44081")
	dst := netip.MustParseAddrPort("8.8.8.8:53")
	var asked []string
	lookup := func(s, d netip.AddrPort, out *bpfRoutingResult) error {
		asked = append(asked, s.String())
		if s.Port() != 0 {
			out.Mark = 9
			return nil
		}
		return errors.New("key does not exist")
	}

	result, cacheable, found := resolveUdpDnsRoutingResult(lookup, src, dst)
	if cacheable || !found || result.Mark != 9 {
		t.Fatalf("real-port fallback must be found and not IP-cached: cacheable=%v found=%v mark=%d", cacheable, found, result.Mark)
	}
	if len(asked) != 2 || asked[0] != "192.168.16.129:0" || asked[1] != "192.168.16.129:44081" {
		t.Fatalf("unexpected lookup order: %v", asked)
	}
}

// TestResolveUdpDnsRoutingResultFailsOpenOnTotalMiss pins the fix for the
// outage: when the dataplane recorded nothing for the flow, the query must not
// be dropped — a zeroed, non-cacheable result (Must == 0) keeps static/local
// DNS answers working and lets the next query re-probe the map.
func TestResolveUdpDnsRoutingResultFailsOpenOnTotalMiss(t *testing.T) {
	src := netip.MustParseAddrPort("[fdfe::c73c:bbcc:15b4:b311]:40954")
	dst := netip.MustParseAddrPort("[fdfe::1638:10ff:fe25:7177]:53")
	miss := func(s, d netip.AddrPort, out *bpfRoutingResult) error {
		return errors.New("key does not exist")
	}

	result, cacheable, found := resolveUdpDnsRoutingResult(miss, src, dst)
	if cacheable || found {
		t.Fatalf("a failed lookup must be uncached and not found: cacheable=%v found=%v", cacheable, found)
	}
	if result == nil {
		t.Fatal("fail-open must return a usable result")
	}
	if result.Must != 0 || result.Mark != 0 || result.Outbound != 0 {
		t.Fatalf("fail-open result must be zeroed, got must=%d mark=%d outbound=%d",
			result.Must, result.Mark, result.Outbound)
	}
}
