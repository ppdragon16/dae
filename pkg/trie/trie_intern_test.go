/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package trie

import (
	"net/netip"
	"runtime"
	"slices"
	"testing"
	"time"
	"weak"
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

func TestNewTrieFromPrefixesWeakInternGCReclaim(t *testing.T) {
	prefixes := make([]netip.Prefix, 0, 48)
	keys := make([]string, 0, 48)
	for i := range 48 {
		p := netip.PrefixFrom(netip.AddrFrom4([4]byte{172, 16, byte(i), 0}), 24)
		prefixes = append(prefixes, p)
		keys = append(keys, Prefix2bin128(p))
	}
	slices.Sort(keys)
	keys = slices.Compact(keys)
	hashKey := hashSortedKeys(keys)

	var oldWp weak.Pointer[Trie]
	func() {
		tr, err := NewTrieFromPrefixes(prefixes)
		if err != nil {
			t.Fatalf("NewTrieFromPrefixes: %v", err)
		}
		prefixTrieCacheMu.Lock()
		var ok bool
		oldWp, ok = prefixTrieCache[hashKey]
		prefixTrieCacheMu.Unlock()
		if !ok || oldWp.Value() != tr {
			t.Fatal("expected newly built trie to be registered in prefixTrieCache")
		}
		runtime.KeepAlive(tr)
	}()

	// Once strong references are gone, GC + runtime.AddCleanup must evict the entry.
	deadline := time.Now().Add(2 * time.Second)
	reclaimed := false
	for time.Now().Before(deadline) {
		runtime.GC()
		runtime.Gosched()
		prefixTrieCacheMu.Lock()
		_, stillPresent := prefixTrieCache[hashKey]
		prefixTrieCacheMu.Unlock()
		if !stillPresent {
			reclaimed = true
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !reclaimed {
		t.Fatal("expected GC cleanup to evict unreferenced trie from prefixTrieCache")
	}

	// Re-intern the same key and verify a late stale cleanup does not evict the new entry.
	tr2, err := NewTrieFromPrefixes(prefixes)
	if err != nil {
		t.Fatalf("NewTrieFromPrefixes(re-intern): %v", err)
	}
	cleanupPrefixTrie(prefixTrieCleanupArg{key: hashKey, wp: oldWp})

	prefixTrieCacheMu.Lock()
	curWp, ok := prefixTrieCache[hashKey]
	prefixTrieCacheMu.Unlock()
	if !ok || curWp.Value() != tr2 {
		t.Fatal("stale cleanup unexpectedly evicted replacement trie from prefixTrieCache")
	}
	runtime.KeepAlive(tr2)
}
