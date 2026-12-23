/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"context"
	"hash/maphash"
	"net/url"
	"testing"
	"time"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/component/dns"
	dnsmessage "github.com/miekg/dns"
)

// TestDnsQtypeLabels pins the bounded qtype set: every label is a column in the
// metrics history, so an unknown type must collapse into OTHER instead of adding
// a series per value.
func TestDnsQtypeLabels(t *testing.T) {
	cases := []struct {
		qtype uint16
		want  string
	}{
		{dnsmessage.TypeA, "A"},
		{dnsmessage.TypeAAAA, "AAAA"},
		{dnsmessage.TypeHTTPS, "HTTPS"},
		{dnsmessage.TypePTR, "PTR"},
		{dnsmessage.TypeTXT, "TXT"},
		{65400, "OTHER"},
	}
	for _, tc := range cases {
		if got := dnsQtypeLabel(tc.qtype); got != tc.want {
			t.Errorf("dnsQtypeLabel(%d) = %q, want %q", tc.qtype, got, tc.want)
		}
	}
}

// TestDnsUpstreamLabels pins the metric label of every kind of upstream. The
// label is precomputed on the Upstream so a per-query gauge update allocates
// nothing, and it must stay bounded for as-is upstreams (one per client-chosen
// resolver otherwise).
func TestDnsUpstreamLabels(t *testing.T) {
	up, err := dns.NewUpstream(context.Background(), mustURL(t, "udp://1.1.1.1:53"), "udp")
	if err != nil {
		t.Fatalf("NewUpstream: %v", err)
	}
	if got := dnsUpstreamLabel(up); got != "udp://1.1.1.1:53" {
		t.Fatalf("static upstream label = %q", got)
	}

	race := &dns.Upstream{Scheme: dns.UpstreamScheme_Race, Hostname: "cn", Label: "race:cn"}
	if got := dnsUpstreamLabel(race); got != "race:cn" {
		t.Fatalf("race label = %q", got)
	}
	asis := &dns.Upstream{Scheme: "udp", Hostname: "8.8.8.8", Port: 53, IsAsIs: true, Label: "asis"}
	if got := dnsUpstreamLabel(asis); got != "asis" {
		t.Fatalf("as-is label = %q", got)
	}
	if got := dnsUpstreamLabel(nil); got != "unknown" {
		t.Fatalf("nil label = %q", got)
	}
	if got := dnsUpstreamLabel(&dns.Upstream{}); got != "unknown" {
		t.Fatalf("unlabelled upstream = %q", got)
	}
}

func TestDnsUpstreamMetricKeepLabelsAsIsCapability(t *testing.T) {
	withAsIs := mustDNS(t, `
dns {
  upstream {
    u: 'udp://1.1.1.1:53'
  }
  routing {
    request {
      fallback: asis
    }
    response {
      fallback: accept
    }
  }
}`)
	keep := make(map[string]struct{})
	populateDNSUpstreamMetricKeepLabels(&DnsController{routing: withAsIs}, keep)
	for _, label := range []string{"asis", "udp://1.1.1.1:53"} {
		if _, ok := keep[label]; !ok {
			t.Fatalf("label %q missing from keep set: %v", label, keep)
		}
	}
	if _, ok := keep["unknown"]; ok {
		t.Fatalf("unknown fallback must not be kept: %v", keep)
	}

	withoutAsIs := mustDNS(t, `
dns {
  upstream {
    u: 'udp://1.1.1.1:53'
  }
  routing {
    request {
      fallback: reject
    }
    response {
      fallback: accept
    }
  }
}`)
	populateDNSUpstreamMetricKeepLabels(&DnsController{routing: withoutAsIs}, keep)
	if _, ok := keep["asis"]; ok {
		t.Fatalf("asis must be dropped when request routing cannot select it: %v", keep)
	}
}

// TestDnsCacheLookupCounters drives forwardDNSSingle over a fresh entry and an
// expired one and checks that the cache-outcome counter distinguishes them. The
// expired entry has its refresh postponed so the background refresh (which would
// dial a real upstream) never starts.
func TestDnsCacheLookupCounters(t *testing.T) {
	common.InitMetrics()
	c := &DnsController{
		enableCache:      true,
		dnsCache:         NewCommonDnsCache(),
		optimisticCache:  true,
		cacheStaleWindow: time.Hour,
		minSaveTtl:       15 * time.Second,
		dnsCacheHashSeed: maphash.MakeSeed(),
		// The cache paths never consult the chooser; only the forwarding path does.
		bestDialerChooser: func(*dnsRequest, *dns.Upstream, *dialArgument) error { return nil },
	}
	t.Cleanup(func() { _ = c.dnsCache.Close() })

	query := buildCacheableResponse(t) // any well-formed message works as the query blob
	dialArg := &dialArgument{}
	qi := queryInfo{qname: "backoff.example.com.", qtype: dnsmessage.TypeA}

	read := func(result string) int64 {
		return queriedSeries(t, "dae_dns_cache_lookups_total", result)
	}
	before := read("hit")

	// Fresh entry: served as a hit, no forwarding.
	key := c.GetHashKey(qi.qname, qi.qtype, nil, nil)
	c.dnsCache.Save(key, buildCacheableResponse(t), dnsCacheSaveOptions{})
	if _, err := c.forwardDNSSingle(query, &dnsRequest{}, qi, nil, &dnsResponseData{}, dialArg); err != nil {
		t.Fatalf("forwardDNSSingle(fresh): %v", err)
	}
	if got := read("hit") - before; got != 1 {
		t.Fatalf("hit counter moved by %d, want 1", got)
	}

	// Expired entry: age the stored FetchedAt past the record's TTL. Postpone the
	// refresh too, so the stale path does not spawn a real background dial.
	staleBefore := read("stale")
	c.dnsCache.Save(key, buildCacheableResponse(t), dnsCacheSaveOptions{})
	entry, ok := c.dnsCache.cache.Get(key)
	if !ok {
		t.Fatal("entry missing right after Save")
	}
	entry.FetchedAt = time.Now().Add(-time.Hour)
	c.dnsCache.PostponeRefresh(key, time.Now())
	if _, err := c.forwardDNSSingle(query, &dnsRequest{}, qi, nil, &dnsResponseData{}, dialArg); err != nil {
		t.Fatalf("forwardDNSSingle(stale): %v", err)
	}
	if got := read("stale") - staleBefore; got != 1 {
		t.Fatalf("stale counter moved by %d, want 1", got)
	}
}

// TestDnsRejectAAAAcounter pins that an AAAA rejection shows up in the rejects
// counter: a dashboard showing only query rate would read it as a healthy answer.
func TestDnsRejectAAAAcounter(t *testing.T) {
	common.InitMetrics()
	before := queriedSeries(t, "dae_dns_rejects_total", "aaaa")
	c := &DnsController{}
	c.rejectAAAA(queryInfo{qname: "v6.example.com.", qtype: dnsmessage.TypeAAAA}, buildCacheableResponse(t), &dnsResponseData{})
	if got := queriedSeries(t, "dae_dns_rejects_total", "aaaa") - before; got != 1 {
		t.Fatalf("reject counter moved by %d, want 1", got)
	}
}

// queriedSeries reads one labelled series back from the registry.
func queriedSeries(t *testing.T, gauge, label string) int64 {
	t.Helper()
	idents, values := common.Snapshot()
	want := gauge + `{` + labelKeyOf(gauge) + `="` + label + `"}`
	for i, id := range idents {
		if id == want {
			return values[i]
		}
	}
	return 0
}

// labelKeyOf returns the first (and only) label key of these gauges.
func labelKeyOf(gauge string) string {
	switch gauge {
	case "dae_dns_cache_lookups_total":
		return "result"
	case "dae_dns_rejects_total":
		return "reason"
	default:
		return "qtype"
	}
}

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse %q: %v", raw, err)
	}
	return u
}
