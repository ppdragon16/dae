/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"net/netip"
	"testing"
	"unsafe"

	"github.com/daeuniverse/dae/common"
)

// TestDomainRoutingBitmapRequiresAllDomainsToMatch locks down the
// domain_routing_map invariant: bit i must be set only when EVERY cached
// domain for an IP matches rule i. An all-zero (non-matching) domain sharing
// the IP must therefore clear a bit that a single matching domain had set.
//
// This is the regression guard for the bug where googleapis.com subdomains
// (all-zero bitmap) co-residing with gemini/aistudio domains (matching the
// ai rule) on Google's shared IPv6 were incorrectly routed to the ai group.
func TestDomainRoutingBitmapRequiresAllDomainsToMatch(t *testing.T) {
	const aiRule = 3

	gemini := &[32]uint32{} // matches rule aiRule
	setBit(gemini[:], aiRule)
	play := &[32]uint32{} // matches no rule (all-zero)

	s := &domainState{matched: make([]uint32, 8)}

	// Only gemini cached for this IP: ai bit must be set.
	s.add(gemini)
	_, routing := computeDomainBitmaps(s)
	if getBit(routing.Bitmap[:], aiRule) == 0 {
		t.Fatalf("gemini-only: ai bit should be set (matched==total)")
	}

	// play.googleapis.com (matches nothing) shares the same IP: ai bit must
	// be cleared because NOT all cached domains match the ai rule.
	s.add(play)
	_, routing = computeDomainBitmaps(s)
	if getBit(routing.Bitmap[:], aiRule) != 0 {
		t.Fatalf("after adding all-zero domain: ai bit must be cleared (matched<total)")
	}

	// Removing the all-zero domain restores the bit.
	s.remove(play)
	_, routing = computeDomainBitmaps(s)
	if getBit(routing.Bitmap[:], aiRule) == 0 {
		t.Fatalf("after removing all-zero domain: ai bit should be restored")
	}
}

func TestNewDomainStateSizesMatched(t *testing.T) {
	if sz := unsafe.Sizeof(domainState{}); sz > 64 {
		t.Fatalf("sizeof(domainState) = %d bytes, want <= 64", sz)
	}
	c := &controlPlaneCore{domainBitLength: 46}
	s := c.newDomainState()
	if s.bitLength != 46 {
		t.Fatalf("expected bitLength 46, got %d", s.bitLength)
	}
	if s.matched != nil {
		t.Fatal("new domainState should allocate matched lazily")
	}
	bm := &[32]uint32{}
	setBit(bm[:], 5)
	s.add(bm)
	if s.matched != nil {
		t.Fatal("single-domain IP with <=64 rules should stay inline without allocating matched")
	}
	s.add(&[32]uint32{})
	if len(s.matched) != 46 {
		t.Fatalf("expected materialized matched len 46, got %d", len(s.matched))
	}
}

func TestFlushDomainStateSkipsAllZeroAndDeletesOnAmbiguity(t *testing.T) {
	bumpMap := make(map[[4]uint32]bpfDomainRouting)
	routingMap := make(map[[4]uint32]bpfDomainRouting)
	var bumpUpdates, bumpDeletes, routingUpdates, routingDeletes int

	core := &controlPlaneCore{
		domainStates:    make(map[netip.Addr]*domainState),
		domainBitLength: 32,
		domainMapOps: &domainMapOps{
			updateBump: func(key [4]uint32, val bpfDomainRouting) error {
				bumpUpdates++
				bumpMap[key] = val
				return nil
			},
			deleteBump: func(key [4]uint32) error {
				bumpDeletes++
				delete(bumpMap, key)
				return nil
			},
			updateRouting: func(key [4]uint32, val bpfDomainRouting) error {
				routingUpdates++
				routingMap[key] = val
				return nil
			},
			deleteRouting: func(key [4]uint32) error {
				routingDeletes++
				delete(routingMap, key)
				return nil
			},
		},
	}

	ipZero := netip.MustParseAddr("203.0.113.1")
	zeroBM := &[32]uint32{}

	// 1. All-zero domain must NOT write to BPF maps at all, nor call Delete on removal.
	if err := core.BatchNewDomain(ipZero, zeroBM); err != nil {
		t.Fatal(err)
	}
	if err := core.BatchNewDomain(ipZero, zeroBM); err != nil {
		t.Fatal(err)
	}
	if bumpUpdates != 0 || routingUpdates != 0 {
		t.Fatalf("all-zero domains wrote to BPF: bump=%d routing=%d", bumpUpdates, routingUpdates)
	}
	if err := core.BatchRemoveDomain(ipZero, zeroBM); err != nil {
		t.Fatal(err)
	}
	if err := core.BatchRemoveDomain(ipZero, zeroBM); err != nil {
		t.Fatal(err)
	}
	if bumpDeletes != 0 || routingDeletes != 0 {
		t.Fatalf("removing all-zero domains called BPF Delete: bump=%d routing=%d", bumpDeletes, routingDeletes)
	}

	// 2. Shared IP transitions:
	//    +rule3 -> inserts both bump & routing
	//    +zero  -> keeps bump unchanged (0 updates), deletes routing (became all-zero)
	//    -zero  -> restores routing, keeps bump unchanged
	//    -rule3 -> deletes both
	ipShared := netip.MustParseAddr("2001:db8::1")
	rule3 := &[32]uint32{}
	setBit(rule3[:], 3)

	if err := core.BatchNewDomain(ipShared, rule3); err != nil {
		t.Fatal(err)
	}
	if len(bumpMap) != 1 || len(routingMap) != 1 || bumpUpdates != 1 || routingUpdates != 1 {
		t.Fatalf("after +rule3: len(bump)=%d len(routing)=%d updates=(%d,%d)", len(bumpMap), len(routingMap), bumpUpdates, routingUpdates)
	}

	if err := core.BatchNewDomain(ipShared, zeroBM); err != nil {
		t.Fatal(err)
	}
	if len(bumpMap) != 1 || len(routingMap) != 0 || bumpUpdates != 1 || routingDeletes != 1 {
		t.Fatalf("after +zero: len(bump)=%d len(routing)=%d bumpUpdates=%d routingDeletes=%d",
			len(bumpMap), len(routingMap), bumpUpdates, routingDeletes)
	}

	if err := core.BatchRemoveDomain(ipShared, zeroBM); err != nil {
		t.Fatal(err)
	}
	if len(bumpMap) != 1 || len(routingMap) != 1 || bumpUpdates != 1 || routingUpdates != 2 {
		t.Fatalf("after -zero: len(bump)=%d len(routing)=%d updates=(%d,%d)", len(bumpMap), len(routingMap), bumpUpdates, routingUpdates)
	}

	if err := core.BatchRemoveDomain(ipShared, rule3); err != nil {
		t.Fatal(err)
	}
	if len(bumpMap) != 0 || len(routingMap) != 0 || bumpDeletes != 1 || routingDeletes != 2 {
		t.Fatalf("after -rule3: len(bump)=%d len(routing)=%d deletes=(%d,%d)", len(bumpMap), len(routingMap), bumpDeletes, routingDeletes)
	}

	// 3. Wide config (> 64 domain rules) works identically via lastExt.
	core.setDomainBitLength(128)
	ipWide := netip.MustParseAddr("198.51.100.7")
	rule99 := &[32]uint32{}
	setBit(rule99[:], 99)
	if err := core.BatchNewDomain(ipWide, rule99); err != nil {
		t.Fatal(err)
	}
	if len(bumpMap) != 1 || len(routingMap) != 1 {
		t.Fatalf("wide +rule99: len(bump)=%d len(routing)=%d", len(bumpMap), len(routingMap))
	}
	if err := core.BatchNewDomain(ipWide, zeroBM); err != nil {
		t.Fatal(err)
	}
	if len(bumpMap) != 1 || len(routingMap) != 0 {
		t.Fatalf("wide +zero: len(bump)=%d len(routing)=%d", len(bumpMap), len(routingMap))
	}
	if err := core.ClearDomainStates(); err != nil {
		t.Fatal(err)
	}
	if len(bumpMap) != 0 || len(routingMap) != 0 {
		t.Fatalf("after ClearDomainStates: len(bump)=%d len(routing)=%d", len(bumpMap), len(routingMap))
	}
}

func TestIsBitmapZero(t *testing.T) {
	if !isBitmapZero([]uint32{0, 0, 0}) {
		t.Fatal("all-zero bitmap should be detected as zero")
	}
	if isBitmapZero([]uint32{0, 1, 0}) {
		t.Fatal("bitmap with a set bit should not be zero")
	}
}

func TestInternBitmap(t *testing.T) {
	common.InitMetrics()
	c := &DnsController{bitmapIntern: make(map[[32]uint32]*[32]uint32)}

	// Identical non-zero bitmaps share one canonical pointer.
	a := make([]uint32, 32)
	a[1] = 1
	pa := c.internBitmap(a)
	pb := c.internBitmap(a)
	if pa != pb {
		t.Fatal("identical bitmaps must be interned to the same pointer")
	}
	if pa == zeroDomainBitmap {
		t.Fatal("non-zero bitmap must not return zeroDomainBitmap")
	}

	// A different bitmap is a distinct canonical pointer.
	d := make([]uint32, 32)
	d[1] = 2
	if pd := c.internBitmap(d); pd == pa {
		t.Fatal("different bitmaps must be distinct")
	}

	// All-zero returns the shared zero bitmap.
	if pz := c.internBitmap(make([]uint32, 32)); pz != zeroDomainBitmap {
		t.Fatal("all-zero bitmap must return zeroDomainBitmap")
	}
}
