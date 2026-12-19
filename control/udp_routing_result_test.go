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

// TestRetrieveUdpEndpointRoutingResultProbesNormalizedDNSKeyFirst pins the
// lookup order for relayed DNS: LAN clients use the shared sport=0 key, so it
// is probed first; WAN-egress local processes use their real source port as
// the fallback.
func TestRetrieveUdpEndpointRoutingResultProbesNormalizedDNSKeyFirst(t *testing.T) {
	src := netip.MustParseAddrPort("192.168.16.129:44081")
	dst := netip.MustParseAddrPort("8.8.8.8:53")
	var asked []string
	out := &bpfRoutingResult{}
	lookup := func(s, d netip.AddrPort, got *bpfRoutingResult) error {
		asked = append(asked, s.String())
		if s.Port() != 0 {
			return errors.New("key does not exist")
		}
		got.Mark = 7
		return nil
	}

	if err := retrieveUdpEndpointRoutingResult(lookup, src, dst, out); err != nil {
		t.Fatal(err)
	}
	if out.Mark != 7 {
		t.Fatalf("result not filled by lookup: mark=%d", out.Mark)
	}
	if len(asked) != 1 || asked[0] != "192.168.16.129:0" {
		t.Fatalf("expected one normalized-key lookup, got %v", asked)
	}
}

// TestRetrieveUdpEndpointRoutingResultFallsBackToRealPort covers WAN-egress
// local processes, whose DNS tuples keep the real source port.
func TestRetrieveUdpEndpointRoutingResultFallsBackToRealPort(t *testing.T) {
	src := netip.MustParseAddrPort("192.168.16.129:44081")
	dst := netip.MustParseAddrPort("8.8.8.8:53")
	var asked []string
	out := &bpfRoutingResult{}
	lookup := func(s, d netip.AddrPort, got *bpfRoutingResult) error {
		asked = append(asked, s.String())
		if s.Port() == 0 {
			got.Mark = 99 // must be cleared before the fallback lookup
			return errors.New("key does not exist")
		}
		got.Mark = 9
		return nil
	}

	if err := retrieveUdpEndpointRoutingResult(lookup, src, dst, out); err != nil {
		t.Fatal(err)
	}
	if out.Mark != 9 {
		t.Fatalf("fallback lookup result not kept: mark=%d", out.Mark)
	}
	if len(asked) != 2 || asked[0] != "192.168.16.129:0" || asked[1] != "192.168.16.129:44081" {
		t.Fatalf("unexpected lookup order: %v", asked)
	}
}

// TestRetrieveUdpEndpointRoutingResultDNSBothMiss ensures a total DNS miss
// still fails the relayed flow instead of routing without a verdict.
func TestRetrieveUdpEndpointRoutingResultDNSBothMiss(t *testing.T) {
	src := netip.MustParseAddrPort("192.168.16.129:44081")
	dst := netip.MustParseAddrPort("8.8.8.8:53")
	var asked []string
	out := &bpfRoutingResult{}
	lookup := func(s, d netip.AddrPort, got *bpfRoutingResult) error {
		asked = append(asked, s.String())
		got.Mark = 42
		return errors.New("key does not exist")
	}

	if err := retrieveUdpEndpointRoutingResult(lookup, src, dst, out); err == nil {
		t.Fatal("both DNS lookups missing must return an error")
	}
	if len(asked) != 2 {
		t.Fatalf("expected normalized then real-port lookup, got %v", asked)
	}
	if out.Mark != 0 {
		t.Fatalf("failed lookups must not leave a partial result, mark=%d", out.Mark)
	}
}

// TestRetrieveUdpEndpointRoutingResultNonDNSDoesNotNormalize pins that only
// UDP 53 gets the sport=0 probe.
func TestRetrieveUdpEndpointRoutingResultNonDNSDoesNotNormalize(t *testing.T) {
	src := netip.MustParseAddrPort("192.168.16.129:44081")
	dst := netip.MustParseAddrPort("1.2.3.4:443")
	var asked []string
	out := &bpfRoutingResult{}
	lookup := func(s, d netip.AddrPort, got *bpfRoutingResult) error {
		asked = append(asked, s.String())
		got.Mark = 5
		return nil
	}

	if err := retrieveUdpEndpointRoutingResult(lookup, src, dst, out); err != nil {
		t.Fatal(err)
	}
	if out.Mark != 5 {
		t.Fatalf("result not filled by lookup: mark=%d", out.Mark)
	}
	if len(asked) != 1 || asked[0] != "192.168.16.129:44081" {
		t.Fatalf("non-DNS must use the full 5-tuple, got %v", asked)
	}
}
