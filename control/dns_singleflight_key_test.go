/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"hash/maphash"
	"testing"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/common/dnswire"

	"github.com/daeuniverse/dae/component/dns"
	"github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	D "github.com/daeuniverse/outbound/dialer"
)

// TestSingleFlightKeySeparatesUpstreams pins the flight-key contract the race
// path relies on: two members of one race group resolve to different upstream
// pointers and must therefore fly separately (so both upstreams are queried
// and a down upstream fails over to the other), while repeated keys for the
// same upstream still merge into one flight.
func TestSingleFlightKeySeparatesUpstreams(t *testing.T) {
	c := &DnsController{dnsCacheHashSeed: maphash.MakeSeed()}
	qi := queryInfo{qname: "race.example.com.", qtype: dnswire.TypeA}
	dialArg := &dialArgument{}
	u1 := &dns.Upstream{Scheme: dns.UpstreamScheme_UDP, Hostname: "1.1.1.1", Port: 53}
	u2 := &dns.Upstream{Scheme: dns.UpstreamScheme_UDP, Hostname: "8.8.8.8", Port: 53}

	k1a := c.singleFlightKey(qi, u1, dialArg)
	k1b := c.singleFlightKey(qi, u1, dialArg)
	k2 := c.singleFlightKey(qi, u2, dialArg)

	if k1a != k1b {
		t.Fatalf("same upstream must map to a single flight key: %v != %v", k1a, k1b)
	}
	if k1a == k2 {
		t.Fatalf("different upstreams must not share a flight key: race would collapse into one upstream query")
	}
}

// TestSingleFlightKeySeparatesDialers pins that two distinct dialers sharing
// the same outbound group, upstream, and dns_cache_tag still map to separate
// singleflight keys so race_tag DNS racing never collapses backup into primary.
func TestSingleFlightKeySeparatesDialers(t *testing.T) {
	c := &DnsController{dnsCacheHashSeed: maphash.MakeSeed()}
	qi := queryInfo{qname: "race.example.com.", qtype: dnswire.TypeA}
	up := &dns.Upstream{Scheme: dns.UpstreamScheme_UDP, Hostname: "8.8.8.8", Port: 53}

	dA := dialer.NewDialer(&raceStubProxy{}, &dialer.GlobalOption{}, &dialer.Property{Property: D.Property{Name: "a"}}, false)
	dB := dialer.NewDialer(&raceStubProxy{}, &dialer.GlobalOption{}, &dialer.Property{Property: D.Property{Name: "b"}}, false)
	anno := &dialer.Annotation{DnsCacheTag: "sg", RaceTag: "sg"}
	grp := outbound.NewDialerGroup(
		&dialer.GlobalOption{},
		"grp",
		[]*dialer.Dialer{dA, dB},
		[]*dialer.Annotation{anno, anno},
		dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed, FixedIndex: 0},
		func(bool, *common.NetworkType) {},
	)

	argA := &dialArgument{Outbound: grp, Dialer: dA}
	argB := &dialArgument{Outbound: grp, Dialer: dB}

	if gotA, gotB := c.GetHashKey(qi.qname, qi.qtype, grp, dA), c.GetHashKey(qi.qname, qi.qtype, grp, dB); gotA != gotB {
		t.Fatalf("expected same dns_cache_tag to share response cache key: %v != %v", gotA, gotB)
	}

	kA1 := c.singleFlightKey(qi, up, argA)
	kA2 := c.singleFlightKey(qi, up, argA)
	kB := c.singleFlightKey(qi, up, argB)
	if kA1 != kA2 {
		t.Fatalf("same dialer must map to a single flight key: %v != %v", kA1, kA2)
	}
	if kA1 == kB {
		t.Fatalf("different dialers sharing dns_cache_tag must not share a flight key")
	}
}
