/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package trie

import (
	"net/netip"
	"slices"
	"testing"
)

func TestNewTrieFromPrefixesWeakIntern(t *testing.T) {
	prefixes := make([]netip.Prefix, 0, 64)
	for i := range 64 {
		prefixes = append(prefixes, netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i), 0, 0}), 16))
	}
	reversed := slices.Clone(prefixes)
	slices.Reverse(reversed)

	t1, err := NewTrieFromPrefixes(prefixes)
	if err != nil {
		t.Fatalf("NewTrieFromPrefixes(1): %v", err)
	}
	t2, err := NewTrieFromPrefixes(reversed)
	if err != nil {
		t.Fatalf("NewTrieFromPrefixes(2): %v", err)
	}
	if t1 != t2 {
		t.Fatal("expected identical CIDR sets in different order to reuse weakly interned *Trie")
	}
	if !t1.HasPrefixAddr(netip.MustParseAddr("10.42.1.2").As16()) {
		t.Fatal("expected 10.42.1.2 to match")
	}
	if t1.HasPrefixAddr(netip.MustParseAddr("10.200.1.2").As16()) {
		t.Fatal("expected 10.200.1.2 not to match")
	}
}
