/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package ahocorasick

import (
	"math/rand"
	"strings"
	"testing"
)

// bruteContains reports whether any keyword is a substring of in.
func bruteContains(keywords [][]byte, in []byte) bool {
	for _, k := range keywords {
		if strings.Contains(string(in), string(k)) {
			return true
		}
	}
	return false
}

func TestContainsMatchesBruteForce(t *testing.T) {
	rng := rand.New(rand.NewSource(200))
	const valid = "abcdefghijklmnopqrstuvwxyz-.^$0123456789_"

	randKeyword := func() []byte {
		l := 1 + rng.Intn(12)
		b := make([]byte, l)
		for i := range b {
			b[i] = valid[rng.Intn(len(valid))]
		}
		return b
	}

	for round := range 200 {
		n := 1 + rng.Intn(30)
		keywords := make([][]byte, n)
		for i := range keywords {
			keywords[i] = randKeyword()
		}
		m, err := NewMatcher(keywords)
		if err != nil {
			t.Fatal(err)
		}
		for range 1000 {
			l := rng.Intn(40)
			in := make([]byte, l)
			for i := range in {
				in[i] = valid[rng.Intn(len(valid))]
			}
			got := m.Contains(in)
			want := bruteContains(keywords, in)
			if got != want {
				t.Fatalf("round %d: Contains(%q) = %v, want %v (keywords=%q)",
					round, in, got, want, keywords)
			}
		}
	}
}

func TestContainsBasic(t *testing.T) {
	cases := []struct {
		keywords []string
		in       string
		want     bool
	}{
		{[]string{"ads"}, "^www.example.com$", false},
		{[]string{"ads"}, "^ads.example.com$", true},
		{[]string{"example", "google"}, "^www.google.com$", true},
		{[]string{"ab", "bc"}, "^abc$", true},
		{[]string{"abc", "bcd"}, "^abcd$", true},
		// suffix-link: "bc" is a keyword, "abc" is a keyword too.
		{[]string{"abc", "bc"}, "^abc$", true},
		{[]string{"xyz"}, "^abc$", false},
	}
	for _, c := range cases {
		var dict [][]byte
		for _, k := range c.keywords {
			dict = append(dict, []byte(k))
		}
		m, err := NewMatcher(dict)
		if err != nil {
			t.Fatal(err)
		}
		if got := m.Contains([]byte(c.in)); got != c.want {
			t.Errorf("Contains(%q) = %v, want %v (keywords=%v)", c.in, got, c.want, c.keywords)
		}
	}
}

func TestContainsInvalidCharsNoFalsePositive(t *testing.T) {
	// When a state has an 'a' child, an invalid byte (whose table[b] == 0 ==
	// index of 'a') must reset the state to root rather than staying at the
	// current node and matching the rest of a split keyword.
	m, err := NewMatcher([][]byte{[]byte("google.com"), []byte("google.a")})
	if err != nil {
		t.Fatal(err)
	}
	for _, in := range []string{"google.Xcom", "google.\x00com", "google./com", "google.Acom"} {
		if m.Contains([]byte(in)) {
			t.Fatalf("Contains(%q) = true, want false", in)
		}
	}
	// A valid keyword after an invalid byte must still match.
	if !m.Contains([]byte("Xgoogle.com")) {
		t.Fatalf("Contains(%q) = false, want true", "Xgoogle.com")
	}

	// Fuzz with mixed valid + invalid bytes against brute-force substring check.
	rng := rand.New(rand.NewSource(42))
	const valid = "abcdefghijklmnopqrstuvwxyz-.^$0123456789_"
	const mixed = valid + "ABCDEFGHIJKLMNOPQRSTUVWXYZ/ \x00!@#"
	for round := range 50 {
		keywords := make([][]byte, 1+rng.Intn(20))
		for i := range keywords {
			b := make([]byte, 1+rng.Intn(8))
			for j := range b {
				b[j] = valid[rng.Intn(len(valid))]
			}
			keywords[i] = b
		}
		fm, err := NewMatcher(keywords)
		if err != nil {
			t.Fatal(err)
		}
		for range 500 {
			in := make([]byte, rng.Intn(32))
			for i := range in {
				in[i] = mixed[rng.Intn(len(mixed))]
			}
			got := fm.Contains(in)
			want := bruteContains(keywords, in)
			if got != want {
				t.Fatalf("round %d: Contains(%q) = %v, want %v (keywords=%q)", round, in, got, want, keywords)
			}
		}
	}
}

func TestContainsLargeCSR(t *testing.T) {
	// Build a dictionary exceeding dfaMaxStates (4096) to exercise the CSR backend.
	rng := rand.New(rand.NewSource(999))
	const valid = "abcdefghijklmnopqrstuvwxyz-.^$0123456789_"
	const mixed = valid + "ABCDEFGHIJKLMNOPQRSTUVWXYZ/ \x00!@#"

	keywords := make([][]byte, 600)
	for i := range keywords {
		b := make([]byte, 10+rng.Intn(6))
		for j := range b {
			b[j] = valid[rng.Intn(len(valid))]
		}
		keywords[i] = b
	}
	// Also include short overlapping patterns to exercise fail/suffix links.
	keywords = append(keywords, []byte("abcdef"), []byte("cde"), []byte("google.a"))

	m, err := NewMatcher(keywords)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.dfa) != 0 || len(m.childStart) <= dfaMaxStates {
		t.Fatalf("expected CSR backend (>%d states), got dfa=%d states=%d", dfaMaxStates, len(m.dfa), len(m.childStart)-1)
	}

	// Verify positive matches for every keyword embedded in noise.
	for i, kw := range keywords {
		in := append(append([]byte("XX"), kw...), []byte("YY")...)
		if !m.Contains(in) {
			t.Fatalf("keyword %d (%q) not matched in CSR mode", i, kw)
		}
	}
	// Invalid byte must reset state.
	if m.Contains([]byte("google.X")) || m.Contains([]byte("google.\x00a")) {
		t.Fatal("invalid byte caused false positive in CSR mode")
	}
	// Random queries against brute-force.
	for range 300 {
		in := make([]byte, rng.Intn(40))
		for i := range in {
			in[i] = mixed[rng.Intn(len(mixed))]
		}
		if got, want := m.Contains(in), bruteContains(keywords, in); got != want {
			t.Fatalf("CSR Contains(%q) = %v, want %v", in, got, want)
		}
	}
}
