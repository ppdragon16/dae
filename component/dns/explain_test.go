/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package dns

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/config"
	"github.com/daeuniverse/dae/pkg/config_parser"
	dnsmessage "github.com/miekg/dns"
)

// explainTestRule builds a routing rule from a textual condition list, using
// the same parser the config uses so the tests exercise real syntax.
func explainTestRule(t *testing.T, line string) *config_parser.RoutingRule {
	t.Helper()
	sections, err := config_parser.Parse("routing {\n" + line + "\n}\n")
	if err != nil {
		t.Fatalf("parse %q: %v", line, err)
	}
	var routing config.Routing
	for _, sec := range sections {
		if sec.Name != "routing" {
			continue
		}
		if err := config.SectionParser(reflect.ValueOf(&routing), sec); err != nil {
			t.Fatalf("SectionParser %q: %v", line, err)
		}
	}
	if len(routing.Rules) != 1 {
		t.Fatalf("parse %q: got %d rules", line, len(routing.Rules))
	}
	return routing.Rules[0]
}

var explainTestUpstreams = map[string]uint8{
	"cn_dns":    0,
	"cf_dns":    1,
	"local_nas": 2, // a static entry appears as a virtual upstream
}

// explainTestDns builds the smallest Dns the explain path reads: the two
// matchers and the published snapshot.
func explainTestDns(t *testing.T, requestLines, responseLines []string, requestFallback, responseFallback string) *Dns {
	t.Helper()
	reqRules := make([]*config_parser.RoutingRule, 0, len(requestLines))
	for _, line := range requestLines {
		reqRules = append(reqRules, explainTestRule(t, line))
	}
	respRules := make([]*config_parser.RoutingRule, 0, len(responseLines))
	for _, line := range responseLines {
		respRules = append(respRules, explainTestRule(t, line))
	}
	s := &Dns{hasResponseRules: len(respRules) > 0}
	reqBuilder, err := NewRequestMatcherBuilder(reqRules, explainTestUpstreams, requestFallback)
	if err != nil {
		t.Fatalf("NewRequestMatcherBuilder: %v", err)
	}
	if s.reqMatcher, err = reqBuilder.Build(); err != nil {
		t.Fatalf("request Build: %v", err)
	}
	respBuilder, err := NewResponseMatcherBuilder(respRules, explainTestUpstreams, responseFallback, nil)
	if err != nil {
		t.Fatalf("NewResponseMatcherBuilder: %v", err)
	}
	if s.respMatcher, err = respBuilder.Build(); err != nil {
		t.Fatalf("response Build: %v", err)
	}
	s.publishExplain(
		config.DnsRequestRouting{Rules: reqRules, Fallback: requestFallback},
		config.DnsResponseRouting{Rules: respRules, Fallback: responseFallback},
		explainTestUpstreams,
	)
	return s
}

// TestExplainRequestPicksTheRuleAndShowsItsTrace pins the request-routing
// explanation: which upstream answers, which rule decided it, and what the
// conditions did, including the client identity the request rules can match.
func TestExplainRequestPicksTheRuleAndShowsItsTrace(t *testing.T) {
	s := explainTestDns(t, []string{
		"qname(suffix:cn.example) -> cn_dns",
		"qtype(aaaa) && mac('11:22:33:44:55:66') -> reject",
		"qname(suffix:nas.lan) -> static(local_nas)",
	}, nil, "asis", "accept")

	mac := [6]byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66}
	out, err := s.ExplainRequest("www.cn.example.", uint16(dnsmessage.TypeA), mac, netip.MustParseAddr("10.0.0.5"))
	if err != nil {
		t.Fatalf("ExplainRequest: %v", err)
	}
	if out.Kind != "dns-request" || out.Verdict != "upstream" || out.Upstream != "cn_dns" {
		t.Fatalf("got kind=%q verdict=%q upstream=%q", out.Kind, out.Verdict, out.Upstream)
	}
	if out.Rule == nil || out.Rule.Index != 0 || out.Rule.Fallback {
		t.Fatalf("rule = %+v, want the qname rule at index 0", out.Rule)
	}
	if !strings.Contains(out.Rule.Text, "suffix: cn.example") {
		t.Fatalf("rule text = %q", out.Rule.Text)
	}
	if len(out.Steps) != 1 || !out.Steps[0].Matched {
		t.Fatalf("steps = %+v, want one matched step", out.Steps)
	}
	if cond := out.Steps[0].Conditions; len(cond) != 1 || !cond[0].Evaluated || !cond[0].Hit {
		t.Fatalf("conditions = %+v, want one hit", cond)
	}
	if !strings.HasPrefix(out.Steps[0].Conditions[0].Expression, "qname_set(#") {
		t.Fatalf("condition text = %q", out.Steps[0].Conditions[0].Expression)
	}

	// The second rule matches on qtype + client MAC and rejects.
	out, err = s.ExplainRequest("exact.example.", uint16(dnsmessage.TypeAAAA), mac, netip.MustParseAddr("10.0.0.5"))
	if err != nil {
		t.Fatalf("ExplainRequest(aaaa): %v", err)
	}
	if out.Verdict != "reject" || out.Upstream != "reject" {
		t.Fatalf("verdict = %q/%q, want reject", out.Verdict, out.Upstream)
	}
	if out.Rule == nil || out.Rule.Index != 1 {
		t.Fatalf("rule = %+v, want index 1", out.Rule)
	}
	// The rule stopped at its first conditions: every one is reported, and the
	// unmatched qtype is visible.
	var sawQType, sawMac bool
	for _, step := range out.Steps {
		if step.Rule != 1 {
			continue
		}
		for _, cond := range step.Conditions {
			switch {
			case strings.HasPrefix(cond.Expression, "qtype("):
				sawQType = sawQType || (cond.Evaluated && cond.Hit)
			case strings.HasPrefix(cond.Expression, "mac_set(#"):
				sawMac = sawMac || (cond.Evaluated && cond.Hit)
			}
		}
	}
	if !sawQType || !sawMac {
		t.Fatalf("conditions did not show both hits (qtype=%v mac=%v): %+v", sawQType, sawMac, out.Steps)
	}
	// Per-step upstream names follow the request matcher's reserved values:
	// 0xFC is "reject" here, while the same byte means "accept" for responses.
	for _, step := range out.Steps {
		if step.Rule == 1 && step.Upstream != "reject" {
			t.Fatalf("rule 1 step upstream = %q, want reject", step.Upstream)
		}
	}

	// A static() action resolves to the static entry's virtual upstream.
	out, err = s.ExplainRequest("nas.lan.", uint16(dnsmessage.TypeA), mac, netip.MustParseAddr("10.0.0.5"))
	if err != nil {
		t.Fatalf("ExplainRequest(static): %v", err)
	}
	if out.Upstream != "local_nas" {
		t.Fatalf("upstream = %q, want local_nas", out.Upstream)
	}
	if out.Rule == nil || !strings.Contains(out.Rule.Text, "static(local_nas)") {
		t.Fatalf("rule = %+v", out.Rule)
	}

	// Nothing matches: the fallback decides, and is reported as such.
	out, err = s.ExplainRequest("other.example.", uint16(dnsmessage.TypeA), mac, netip.MustParseAddr("10.0.0.5"))
	if err != nil {
		t.Fatalf("ExplainRequest(fallback): %v", err)
	}
	if out.Verdict != "asis" || out.Upstream != "asis" {
		t.Fatalf("verdict = %q/%q, want asis", out.Verdict, out.Upstream)
	}
	if out.Rule == nil || !out.Rule.Fallback || !strings.Contains(out.Rule.Text, "fallback") {
		t.Fatalf("rule = %+v, want the fallback", out.Rule)
	}
	// The rules that did not match are still reported.
	if len(out.Steps) != 4 {
		t.Fatalf("steps = %d, want every rule plus the fallback", len(out.Steps))
	}
}

// TestExplainResponseDecisions pins the response-routing explanation: accept,
// reject on an empty answer, and a re-route that names the next upstream.
func TestExplainResponseDecisions(t *testing.T) {
	s := explainTestDns(t, nil, []string{
		"qtype(aaaa) && !ip(empty) && upstream(cn_dns) -> cf_dns",
		"rcode(nxdomain) -> accept",
		"ip(empty) -> reject",
	}, "asis", "accept")

	cn := consts.DnsRequestOutboundIndex(0) // cn_dns

	// A foreign answer from cn_dns for an AAAA query is asked again at cf_dns.
	out, err := s.ExplainResponse("www.example.com.", uint16(dnsmessage.TypeAAAA),
		[]netip.Addr{netip.MustParseAddr("2001:db8::1")}, cn, [6]byte{}, netip.Addr{}, uint16(dnsmessage.RcodeSuccess))
	if err != nil {
		t.Fatalf("ExplainResponse: %v", err)
	}
	if out.Kind != "dns-response" || out.Verdict != "reroute" || out.Upstream != "cf_dns" {
		t.Fatalf("got kind=%q verdict=%q upstream=%q", out.Kind, out.Verdict, out.Upstream)
	}
	if out.FromUpstream != "cn_dns" {
		t.Fatalf("from = %q, want cn_dns", out.FromUpstream)
	}
	texts := make([]string, 0, 8)
	for _, step := range out.Steps[0].Conditions {
		texts = append(texts, step.Expression)
	}
	joined := strings.Join(texts, " | ")
	for _, want := range []string{"qtype(aaaa)", "!ip_empty()", "upstream(cn_dns)"} {
		if !strings.Contains(joined, strings.TrimPrefix(want, "!")) {
			t.Fatalf("conditions = %q, want %q in them", joined, want)
		}
	}

	// NXDOMAIN is accepted by the second rule; the rcode is reported.
	out, err = s.ExplainResponse("nope.example.", uint16(dnsmessage.TypeA), nil, cn,
		[6]byte{}, netip.Addr{}, uint16(dnsmessage.RcodeNameError))
	if err != nil {
		t.Fatalf("ExplainResponse(nxdomain): %v", err)
	}
	if out.Verdict != "accept" || out.Rule == nil || out.Rule.Index != 1 {
		t.Fatalf("verdict=%q rule=%+v, want accept by rule 1", out.Verdict, out.Rule)
	}
	// The accept rule's step must name "accept", not the request matcher's
	// reading of that byte.
	for _, step := range out.Steps {
		if step.Matched && step.Upstream != "accept" {
			t.Fatalf("matched step upstream = %q, want accept", step.Upstream)
		}
	}

	// An empty answer (NODATA) is rejected by the last rule.
	out, err = s.ExplainResponse("www.example.com.", uint16(dnsmessage.TypeAAAA), nil, cn,
		[6]byte{}, netip.Addr{}, uint16(dnsmessage.RcodeSuccess))
	if err != nil {
		t.Fatalf("ExplainResponse(empty): %v", err)
	}
	if out.Verdict != "reject" || out.Rule == nil || out.Rule.Index != 2 {
		t.Fatalf("verdict=%q rule=%+v, want reject by rule 2", out.Verdict, out.Rule)
	}
	if !strings.Contains(strings.Join(condTexts(out.Steps), " | "), "rcode(nxdomain)") {
		t.Fatalf("conditions = %v, want the rcode condition", condTexts(out.Steps))
	}
}

func condTexts(steps []ExplainStep) []string {
	var out []string
	for _, step := range steps {
		for _, cond := range step.Conditions {
			out = append(out, cond.Expression)
		}
	}
	return out
}

// TestExplainRequestNeedsASnapshot pins that a Dns without a published snapshot
// refuses to explain instead of reporting an empty decision (which would look
// like "nothing matches").
func TestExplainRequestNeedsASnapshot(t *testing.T) {
	s := explainTestDns(t, []string{"qtype(ptr) -> reject"}, nil, "asis", "accept")
	s.explain.Store(nil)
	if _, err := s.ExplainRequest("example.com.", uint16(dnsmessage.TypeA), [6]byte{}, netip.Addr{}); err == nil {
		t.Fatal("ExplainRequest worked without a snapshot")
	}
	if _, err := s.ExplainResponse("example.com.", uint16(dnsmessage.TypeA), nil,
		consts.DnsRequestOutboundIndex_AsIs, [6]byte{}, netip.Addr{}, 0); err == nil {
		t.Fatal("ExplainResponse worked without a snapshot")
	}
}

// TestUpstreamIndexResolvesNames pins the name->index lookup the endpoint uses
// to turn "from_upstream: cn_dns" into the value the matcher compares.
func TestUpstreamIndexResolvesNames(t *testing.T) {
	s := explainTestDns(t, []string{"qtype(ptr) -> reject"}, nil, "asis", "accept")
	for name, want := range map[string]consts.DnsRequestOutboundIndex{
		"cn_dns": 0,
		"cf_dns": 1,
		"asis":   consts.DnsRequestOutboundIndex_AsIs,
		"ASIS":   consts.DnsRequestOutboundIndex_AsIs,
		"reject": consts.DnsRequestOutboundIndex_Reject,
	} {
		got, ok := s.UpstreamIndex(name)
		if !ok || got != want {
			t.Fatalf("UpstreamIndex(%q) = %v, %v; want %v", name, got, ok, want)
		}
	}
	if _, ok := s.UpstreamIndex("nope_dns"); ok {
		t.Fatal("UpstreamIndex accepted an unknown name")
	}
}

// TestExplainFromConfigWiring pins that New() publishes the snapshot, so a real
// daemon's DNS routing is explainable without any extra setup.
func TestExplainFromConfigWiring(t *testing.T) {
	sections, err := config_parser.Parse(`
dns {
  upstream {
    cn_dns: 'udp://223.5.5.5:53'
    cf_dns: 'udp://1.1.1.1:53'
  }
  routing {
    request {
      qtype(ptr, https) -> reject
      qname(suffix: cn.example) -> cn_dns
      fallback: cf_dns
    }
    response {
      rcode(nxdomain) -> accept
      ip(empty) -> reject
      fallback: accept
    }
  }
}
`)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	var dnsCfg config.Dns
	found := false
	for _, sec := range sections {
		if sec.Name != "dns" {
			continue
		}
		if err := config.SectionParser(reflect.ValueOf(&dnsCfg), sec); err != nil {
			t.Fatalf("SectionParser: %v", err)
		}
		found = true
	}
	if !found {
		t.Fatal("no dns section")
	}
	s, err := New(&dnsCfg, &NewOption{UpstreamReadyCallback: func(*Upstream) {}}, map[string]uint8{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	out, err := s.ExplainRequest("www.cn.example.", uint16(dnsmessage.TypeA), [6]byte{}, netip.Addr{})
	if err != nil {
		t.Fatalf("ExplainRequest: %v", err)
	}
	if out.Verdict != "upstream" || out.Upstream != "cn_dns" {
		t.Fatalf("verdict=%q upstream=%q, want cn_dns", out.Verdict, out.Upstream)
	}
	if out.Generation == 0 {
		t.Fatal("generation was not published")
	}
	if !strings.Contains(out.Rule.Text, "qname(suffix: cn.example)") {
		t.Fatalf("rule text = %q, want the config line", out.Rule.Text)
	}

	if _, ok := s.UpstreamIndex("cf_dns"); !ok {
		t.Fatal("the configured upstream names were not published")
	}
	if !s.HasResponseRules() {
		t.Fatal("response rules were not compiled")
	}
	out, err = s.ExplainResponse("www.cn.example.", uint16(dnsmessage.TypeA),
		[]netip.Addr{netip.MustParseAddr("93.184.216.34")}, consts.DnsRequestOutboundIndex(0),
		[6]byte{}, netip.Addr{}, uint16(dnsmessage.RcodeSuccess))
	if err != nil {
		t.Fatalf("ExplainResponse: %v", err)
	}
	if out.Verdict != "accept" || out.Upstream != "accept" {
		t.Fatalf("verdict=%q upstream=%q, want accept", out.Verdict, out.Upstream)
	}
}
