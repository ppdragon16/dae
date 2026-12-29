/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package domain_matcher

import (
	"fmt"
	"io"
	"testing"

	"github.com/daeuniverse/dae/common/consts"
	log "github.com/daeuniverse/dae/pkg/logger"
)

func TestAddSetParallelBuildAndInternBalance(t *testing.T) {
	// Populate 6 slots: 2 duplicate large suffix lists (testing concurrent
	// intern reuse), 1 full list, 1 leading-dot suffix list, 2 AC keyword lists.
	largeA := make([]string, 500)
	for i := range largeA {
		largeA[i] = fmt.Sprintf("Domain-%04d.Example.COM", i)
	}
	largeB := make([]string, 500)
	for i := range largeB {
		largeB[i] = fmt.Sprintf("Other-%04d.Net", i)
	}

	m := NewAhocorasickSlimtrie(6)
	m.AddSet(0, largeA, consts.RoutingDomainKey_Suffix)
	m.AddSet(1, largeA, consts.RoutingDomainKey_Suffix) // duplicate content: should intern
	m.AddSet(2, largeB, consts.RoutingDomainKey_Suffix)
	m.AddSet(3, []string{"Exact.Host.IO", "bad^host.io"}, consts.RoutingDomainKey_Full)
	m.AddSet(4, []string{".subonly.org"}, consts.RoutingDomainKey_Suffix)
	m.AddSet(5, []string{"Tracker", "Analytics"}, consts.RoutingDomainKey_Keyword)

	if err := m.Build(); err != nil {
		t.Fatalf("Build: %v", err)
	}
	defer m.Release()

	// Slots 0 and 1 must share the exact same interned *trie.Trie pointer.
	if m.trie[0] == nil || m.trie[0] != m.trie[1] {
		t.Fatalf("expected duplicate suffix slots 0 and 1 to share interned trie pointer")
	}

	bm := m.MatchDomainBitmap("sub.domain-0042.example.com")
	if bm[0]&(1<<0) == 0 || bm[0]&(1<<1) == 0 {
		t.Fatalf("expected sub.domain-0042.example.com to match slots 0 and 1, got %#x", bm[0])
	}
	bm = m.MatchDomainBitmap("domain-0042.example.com")
	if bm[0]&(1<<0) == 0 {
		t.Fatalf("expected root domain-0042.example.com to match slot 0, got %#x", bm[0])
	}
	bm = m.MatchDomainBitmap("exact.host.io")
	if bm[0]&(1<<3) == 0 {
		t.Fatalf("expected exact.host.io to match slot 3, got %#x", bm[0])
	}
	bm = m.MatchDomainBitmap("sub.exact.host.io")
	if bm[0]&(1<<3) != 0 {
		t.Fatalf("expected sub.exact.host.io NOT to match full slot 3, got %#x", bm[0])
	}
	bm = m.MatchDomainBitmap("a.subonly.org")
	if bm[0]&(1<<4) == 0 {
		t.Fatalf("expected a.subonly.org to match leading-dot suffix slot 4, got %#x", bm[0])
	}
	bm = m.MatchDomainBitmap("subonly.org")
	if bm[0]&(1<<4) != 0 {
		t.Fatalf("expected bare subonly.org NOT to match leading-dot suffix slot 4, got %#x", bm[0])
	}
	bm = m.MatchDomainBitmap("my-tracker.example.org")
	if bm[0]&(1<<5) == 0 {
		t.Fatalf("expected keyword slot 5 to match my-tracker.example.org, got %#x", bm[0])
	}
}

func BenchmarkAhocorasickSlimtrieBuild(b *testing.B) {
	prevOut := log.GetOutput()
	log.SetOutput(io.Discard)
	b.Cleanup(func() { log.SetOutput(prevOut) })

	sets := make([][]string, 4)
	for s := range sets {
		sets[s] = make([]string, 5000)
		for i := range sets[s] {
			sets[s][i] = fmt.Sprintf("host-%d-%05d.sub.example.com", s, i)
		}
	}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		m := NewAhocorasickSlimtrie(4)
		for s := range sets {
			m.AddSet(s, sets[s], consts.RoutingDomainKey_Suffix)
		}
		if err := m.Build(); err != nil {
			b.Fatal(err)
		}
		m.Release()
	}
}
