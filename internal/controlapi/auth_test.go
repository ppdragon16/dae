// SPDX-License-Identifier: AGPL-3.0-only

package controlapi

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestConstEq(t *testing.T) {
	cases := []struct {
		name string
		a, b string
		want bool
	}{
		{"equal", "sekrit", "sekrit", true},
		{"both_empty", "", "", true},
		{"trailing_nul_left", "sekrit\x00", "sekrit", false},
		{"trailing_nul_right", "sekrit", "sekrit\x00", false},
		{"trailing_multi_nul", "sekrit\x00\x00\x00", "sekrit", false},
		{"empty_vs_nul", "", "\x00", false},
		{"nul_vs_empty", "\x00", "", false},
		{"prefix", "sekri", "sekrit", false},
		{"suffix_extra", "sekrit2", "sekrit", false},
		{"same_len_diff", "sekriT", "sekrit", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := &Server{tokenHash: sha256.Sum256([]byte(tc.b))}
			if got := s.matchToken(tc.a); got != tc.want {
				t.Fatalf("matchToken(%q vs %q) = %v, want %v", tc.a, tc.b, got, tc.want)
			}
		})
	}
}

func TestAuthRejectsNullPaddedToken(t *testing.T) {
	s, _, _ := newTestServer(t, "sekrit")

	// Query parameter carrying trailing NUL (%00) must be rejected.
	req := httptest.NewRequest("GET", "/api/status?token=sekrit%00", nil)
	rec := httptest.NewRecorder()
	s.routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("query NUL token = %d, want 401", rec.Code)
	}

	// JSON login payload carrying trailing NUL (\u0000) must be rejected.
	req = httptest.NewRequest("POST", "/api/auth/login", strings.NewReader(`{"token":"sekrit\u0000"}`))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "10.9.9.77:12345"
	rec = httptest.NewRecorder()
	s.routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("login NUL token = %d, want 401", rec.Code)
	}
}

func TestLoginBucketsRefillRate(t *testing.T) {
	b := &loginBuckets{
		byIP:    make(map[string]float64),
		lastTry: make(map[string]time.Time),
	}
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	// Initial burst of loginBurst attempts is allowed; next immediate attempt is denied.
	for i := 0; i < loginBurst; i++ {
		if !b.allow("10.0.0.1", t0) {
			t.Fatalf("burst attempt %d denied, want allowed", i)
		}
	}
	if b.allow("10.0.0.1", t0) {
		t.Fatalf("attempt %d allowed immediately after burst exhausted", loginBurst)
	}

	// After 5s, still less than 1 token refilled -> denied.
	if b.allow("10.0.0.1", t0.Add(5*time.Second)) {
		t.Fatalf("attempt after 5s allowed, want denied (1 token per 6s)")
	}

	// After 6s total, 1 token has accumulated -> allowed, then immediately denied again.
	if !b.allow("10.0.0.1", t0.Add(6*time.Second)) {
		t.Fatalf("attempt after 6s denied, want allowed")
	}
	if b.allow("10.0.0.1", t0.Add(6*time.Second)) {
		t.Fatalf("second immediate attempt at 6s allowed, want denied")
	}

	// Two half-intervals (3s + 3s) accumulate to 1 full token.
	if b.allow("10.0.0.1", t0.Add(9*time.Second)) {
		t.Fatalf("attempt after +3s allowed, want denied")
	}
	if !b.allow("10.0.0.1", t0.Add(12*time.Second)) {
		t.Fatalf("attempt after +6s (via two 3s steps) denied, want allowed")
	}

	// Backward clock jump must not drain tokens negative.
	if b.allow("10.0.0.1", t0.Add(1*time.Second)) {
		t.Fatalf("attempt with backward clock allowed when bucket empty")
	}
	if !b.allow("10.0.0.1", t0.Add(18*time.Second)) {
		t.Fatalf("attempt 6s after last forward timestamp denied after backward jump")
	}

	// Long idle refills up to loginBurst and caps there.
	tIdle := t0.Add(10 * time.Minute)
	for i := 0; i < loginBurst; i++ {
		if !b.allow("10.0.0.1", tIdle) {
			t.Fatalf("post-idle attempt %d denied", i)
		}
	}
	if b.allow("10.0.0.1", tIdle) {
		t.Fatalf("post-idle attempt past burst cap allowed")
	}
}

func TestLoginBucketsEviction(t *testing.T) {
	b := &loginBuckets{
		byIP:    make(map[string]float64),
		lastTry: make(map[string]time.Time),
	}
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	// Fill to capacity with strictly increasing timestamps.
	for i := 0; i < loginBucketCap; i++ {
		ip := fmt.Sprintf("10.0.%d.%d", i/256, i%256)
		if !b.allow(ip, t0.Add(time.Duration(i)*time.Millisecond)) {
			t.Fatalf("initial allow for %s failed", ip)
		}
	}
	if len(b.byIP) != loginBucketCap {
		t.Fatalf("len(byIP) = %d, want %d", len(b.byIP), loginBucketCap)
	}

	// Exhausting an existing IP (even the oldest one) must NOT evict any IP
	// or reset its own bucket.
	oldestIP := "10.0.0.0"
	tRetry := t0.Add(time.Duration(loginBucketCap) * time.Millisecond)
	for i := 1; i < loginBurst; i++ {
		if !b.allow(oldestIP, tRetry) {
			t.Fatalf("existing IP attempt %d denied", i)
		}
	}
	if b.allow(oldestIP, tRetry) {
		t.Fatalf("existing IP should be rate-limited after burst, not evicted/reset")
	}
	if len(b.byIP) != loginBucketCap {
		t.Fatalf("existing IP retry changed len(byIP) to %d, want %d", len(b.byIP), loginBucketCap)
	}
	// Now 10.0.0.1 is the oldest because 10.0.0.0 had its lastTry updated.
	if _, ok := b.byIP["10.0.0.1"]; !ok {
		t.Fatalf("10.0.0.1 was unexpectedly evicted by an existing IP retry")
	}

	// A new IP arriving at capacity must evict the oldest (10.0.0.1) and keep cap.
	if !b.allow("10.1.0.1", tRetry.Add(time.Millisecond)) {
		t.Fatalf("new IP denied")
	}
	if len(b.byIP) != loginBucketCap {
		t.Fatalf("after new IP, len(byIP) = %d, want %d", len(b.byIP), loginBucketCap)
	}
	if _, ok := b.byIP["10.0.0.1"]; ok {
		t.Fatalf("expected oldest IP 10.0.0.1 to be evicted")
	}
	if _, ok := b.byIP[oldestIP]; !ok {
		t.Fatalf("expected recently retried IP %s to remain", oldestIP)
	}

	// Even when all entries have the exact same timestamp >= now, new IPs must
	// still evict an entry so map size stays bounded by loginBucketCap.
	bSame := &loginBuckets{
		byIP:    make(map[string]float64),
		lastTry: make(map[string]time.Time),
	}
	for i := 0; i < loginBucketCap+20; i++ {
		ip := fmt.Sprintf("192.168.%d.%d", i/256, i%256)
		bSame.allow(ip, t0)
		if len(bSame.byIP) > loginBucketCap {
			t.Fatalf("at insert %d, len(byIP) = %d exceeds cap %d", i, len(bSame.byIP), loginBucketCap)
		}
	}
}
