/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package domain_matcher

import (
	"math/rand"
	"strings"
	"testing"

	"github.com/daeuniverse/dae/common/consts"
	log "github.com/sirupsen/logrus"
	"golang.org/x/exp/slices"
)

func TestAhocorasickSlimtrie(t *testing.T) {

	log.SetLevel(log.TraceLevel)
	simulatedDomainSet, err := getDomain()
	if err != nil {
		t.Fatal(err)
	}
	bf := NewBruteforce(consts.MaxMatchSetLen)
	actrie := NewAhocorasickSlimtrie(consts.MaxMatchSetLen)
	for _, domains := range simulatedDomainSet {
		bf.AddSet(domains.RuleIndex, domains.Domains, domains.Key)
		actrie.AddSet(domains.RuleIndex, domains.Domains, domains.Key)
	}
	if err = bf.Build(); err != nil {
		t.Fatal(err)
	}
	if err = actrie.Build(); err != nil {
		t.Fatal(err)
	}

	rng := rand.New(rand.NewSource(200))
	for i := range 10000 {
		sample := TestSample[rng.Intn(len(TestSample))]
		choice := rng.Intn(10)
		switch {
		case choice < 4:
			addN := rng.Intn(5)
			buf := make([]byte, addN)
			for i := range buf {
				buf[i] = 'a' + byte(rng.Intn('z'-'a'))
			}
			sample = string(buf) + "." + sample
		case choice >= 4 && choice < 6:
			k := rng.Intn(len(sample))
			sample = sample[k:]
		default:
		}
		bitmap := bf.MatchDomainBitmap(sample)
		bitmap2 := actrie.MatchDomainBitmap(sample)
		if !slices.Equal(bitmap, bitmap2) {
			t.Fatal(i, sample, bitmap, bitmap2)
		}
	}
}

// TestAhocorasickSlimtrieCaseNormalization pins that mixed-case Full, Suffix
// and Keyword patterns match lowercased input: the matching side normalizes
// its input to lowercase and ValidDomainChars only accepts lowercase, so
// unnormalized patterns were silently dropped (Full/Suffix) or never matched
// (Keyword).
func TestAhocorasickSlimtrieCaseNormalization(t *testing.T) {
	const bitLength = 8
	actrie := NewAhocorasickSlimtrie(bitLength)
	actrie.AddSet(0, []string{"Exact.Example"}, consts.RoutingDomainKey_Full)
	actrie.AddSet(1, []string{"Example.COM"}, consts.RoutingDomainKey_Suffix)
	actrie.AddSet(2, []string{"Keyword.CASE"}, consts.RoutingDomainKey_Keyword)
	if err := actrie.Build(); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		domain  string
		bit     uint32
		matched bool
	}{
		{"exact.example", 0, true},
		{"Exact.Example", 0, true},
		{"sub.example.com", 1, true},
		{"example.com", 1, true},
		{"xxkeyword.casexx", 2, true},
		{"exact.example.com", 0, false},
		{"notrelated.net", 1, false},
	}
	for _, c := range cases {
		bitmap := actrie.MatchDomainBitmap(c.domain)
		set := bitmap[c.bit/32]&(1<<(c.bit%32)) != 0
		if set != c.matched {
			t.Fatalf("domain %q: rule bit %d matched=%v, want %v", c.domain, c.bit, set, c.matched)
		}
	}
}

// TestAhocorasickSlimtrieRuleIndexOutOfRange pins that an out-of-range rule
// index surfaces as a Build error instead of panicking on the slice writes
// inside AddSet.
func TestAhocorasickSlimtrieRuleIndexOutOfRange(t *testing.T) {
	for _, bitIndex := range []int{-1, 2} {
		actrie := NewAhocorasickSlimtrie(2)
		actrie.AddSet(bitIndex, []string{"a.example"}, consts.RoutingDomainKey_Full)
		err := actrie.Build()
		if err == nil || !strings.Contains(err.Error(), "out of range") {
			t.Fatalf("bitIndex %d: expected out-of-range build error, got %v", bitIndex, err)
		}
	}
}

// TestAnchorCharsInNameForgeNoMatch pins dae#528's forgery: a queried name that
// carries "^" or "$" supplied the anchors of the stored patterns itself, so
// x^example.com matched full:example.com even though it is a different name.
// Such a name must match neither the suffix trie nor the keyword automaton.
func TestAnchorCharsInNameForgeNoMatch(t *testing.T) {
	const bitLength = 8
	for _, tc := range []struct{ rule, key string }{
		{"example.com", "full"},
		{"example.com", "suffix"},
		{"example.com", "keyword"},
	} {
		actrie := NewAhocorasickSlimtrie(bitLength)
		keyType := consts.RoutingDomainKey_Full
		switch tc.key {
		case "suffix":
			keyType = consts.RoutingDomainKey_Suffix
		case "keyword":
			keyType = consts.RoutingDomainKey_Keyword
		}
		actrie.AddSet(0, []string{tc.rule}, keyType)
		if err := actrie.Build(); err != nil {
			t.Fatalf("%s: Build: %v", tc.key, err)
		}
		if bitmap := actrie.MatchDomainBitmap(tc.rule); bitmap[0]&1 == 0 {
			t.Fatalf("%s: the plain name %q no longer matches", tc.key, tc.rule)
		}
		for _, forged := range []string{"x^" + tc.rule, "x$" + tc.rule, tc.rule + "^x", tc.rule + "$x"} {
			if bitmap := actrie.MatchDomainBitmap(forged); bitmap[0]&1 != 0 {
				t.Errorf("%s: query %q forged a match for %q", tc.key, forged, tc.rule)
			}
		}
	}
}

// TestAnchorInPatternIsRejected pins the other half: a full or suffix pattern
// carrying "^" can never match, because the builder adds that anchor itself.
// It is skipped like any other invalid pattern instead of being stored dead.
func TestAnchorInPatternIsRejected(t *testing.T) {
	const bitLength = 8
	for _, key := range []consts.RoutingDomainKey{
		consts.RoutingDomainKey_Full, consts.RoutingDomainKey_Suffix,
	} {
		for _, pattern := range []string{"^example.com", "example.com^", "ex^ample.com"} {
			actrie := NewAhocorasickSlimtrie(bitLength)
			actrie.AddSet(0, []string{pattern}, key)
			if err := actrie.Build(); err != nil {
				t.Fatalf("%v %q: Build: %v", key, pattern, err)
			}
			if bitmap := actrie.MatchDomainBitmap("example.com"); bitmap[0]&1 != 0 {
				t.Errorf("%v: rejected pattern %q matched example.com", key, pattern)
			}
			if bitmap := actrie.MatchDomainBitmap(pattern); bitmap[0]&1 != 0 {
				t.Errorf("%v: rejected pattern %q matched itself", key, pattern)
			}
		}
	}
}
