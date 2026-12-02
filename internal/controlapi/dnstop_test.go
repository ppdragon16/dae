// SPDX-License-Identifier: AGPL-3.0-only

package controlapi

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/daeuniverse/dae/internal/dnstop"
)

// TestDnsTopEndpoint covers GET /api/dns: the ranking, the window validation and
// the "not configured" answer.
func TestDnsTopEndpoint(t *testing.T) {
	rec, err := dnstop.Start(t.TempDir())
	if err != nil {
		t.Fatalf("dnstop.Start: %v", err)
	}
	t.Cleanup(func() {
		rec.Close()
		dnstop.Stop() // leave no global recorder behind for the next test
	})
	// Three generated subdomains of one site, one other domain, one rejected.
	for i := 0; i < 3; i++ {
		dnstop.ObserveDone("a" + string(rune('0'+i)) + ".douyin.com.")
	}
	dnstop.ObserveDone("www.example.com.")
	dnstop.ObserveReject("ads.blocked-test.net.")

	s := New(Config{Listen: "127.0.0.1:0", Token: "k", DnsTop: rec}, nil, nil, nil)
	// The collector aggregates asynchronously: wait for it instead of assuming
	// the table already has the events.
	deadline := time.Now().Add(3 * time.Second)
	for len(rec.Snapshot(time.Hour, 10).Domains) < 2 {
		if time.Now().After(deadline) {
			t.Fatal("collector did not aggregate the queued observations")
		}
		time.Sleep(5 * time.Millisecond)
	}

	var rep dnstop.Report
	body := do(t, s, "GET", "/api/dns?window=1h&top=5", "k", "").Body.Bytes()
	if err := json.Unmarshal(body, &rep); err != nil {
		t.Fatalf("decode: %v\n%s", err, body)
	}
	// douyin.com, example.com and the rejected ads.example.com (a rejected name
	// is still a query, so it gets a row of its own).
	if len(rep.Domains) != 3 {
		t.Fatalf("domains = %+v, want 3 rows", rep.Domains)
	}
	if rep.Domains[0].Name != "douyin.com" || rep.Domains[0].Queries != 3 {
		t.Fatalf("top row = %+v, want douyin.com with 3 queries", rep.Domains[0])
	}
	if rep.BucketSeconds != 3600 || rep.Slots != 24 || rep.MaxDomains != 500 {
		t.Fatalf("report header = %+v", rep)
	}
	if rep.Domains[0].Share != 0.6 {
		t.Fatalf("share = %v, want 0.6 (3 of 5 queries)", rep.Domains[0].Share)
	}
	var blocked *dnstop.Domain
	for i := range rep.Domains {
		if rep.Domains[i].Name == "blocked-test.net" {
			blocked = &rep.Domains[i]
		}
	}
	if blocked == nil || blocked.Queries != 1 || blocked.Rejected != 1 {
		t.Fatalf("rejected row = %+v, want blocked-test.net queries=1 rejected=1", blocked)
	}

	// Default window is one hour; top is clamped.
	var small dnstop.Report
	body = do(t, s, "GET", "/api/dns?top=1", "k", "").Body.Bytes()
	if err := json.Unmarshal(body, &small); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if small.WindowSeconds != 3600 || len(small.Domains) != 1 {
		t.Fatalf("default window/top = %+v", small)
	}

	// Hours only: the collector aggregates hourly, so 5m must be refused rather
	// than answered as "this hour so far".
	if rec := do(t, s, "GET", "/api/dns?window=5m", "k", ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("window=5m = %d, want 400", rec.Code)
	}
	if rec := do(t, s, "GET", "/api/dns?window=48h", "k", ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("window=48h = %d, want 400", rec.Code)
	}

	// No recorder wired and none installed: the endpoint says why.
	if rec := do(t, New(Config{Listen: "127.0.0.1:0", Token: "k"}, nil, nil, nil),
		"GET", "/api/dns", "k", ""); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("unconfigured = %d, want 503", rec.Code)
	}
}

// TestDnsTopIsListed keeps /api/status honest about the new endpoint.
func TestDnsTopIsListed(t *testing.T) {
	s, _, _ := newTestServer(t, "k")
	if got := do(t, s, "GET", "/api/status", "k", "").Body.String(); !strings.Contains(got, `"GET /api/dns"`) {
		t.Fatalf("status does not advertise /api/dns: %s", got)
	}
}
