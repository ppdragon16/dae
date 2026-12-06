/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"net/netip"
	"reflect"
	"testing"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/config"
	"github.com/daeuniverse/dae/pkg/config_parser"
)

// buildExplainMatcher compiles a routing section into a userspace matcher. It
// passes a nil *bpfState on purpose: the explain path must never need the
// kernel side, and BuildUserspace reads only the simulated sets.
func buildExplainMatcher(t *testing.T, routingText string) *RoutingMatcher {
	t.Helper()
	sections, err := config_parser.Parse(routingText)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	var routingCfg config.Routing
	found := false
	for _, sec := range sections {
		if sec.Name != "routing" {
			continue
		}
		if err := config.SectionParser(reflect.ValueOf(&routingCfg), sec); err != nil {
			t.Fatalf("SectionParser: %v", err)
		}
		found = true
	}
	if !found {
		t.Fatal("no routing section in fixture")
	}
	outboundName2Id := map[string]uint8{
		"direct": uint8(consts.OutboundDirect),
		"block":  uint8(consts.OutboundBlock),
		"proxy":  2,
		"other":  3,
	}
	builder, err := NewRoutingMatcherBuilder(routingCfg.Rules, outboundName2Id, nil, routingCfg.Fallback, nil)
	if err != nil {
		t.Fatalf("NewRoutingMatcherBuilder: %v", err)
	}
	matcher, err := builder.BuildUserspace()
	if err != nil {
		t.Fatalf("BuildUserspace: %v", err)
	}
	t.Cleanup(matcher.Release)
	return matcher
}

func explainMatch(t *testing.T, matcher *RoutingMatcher, dst, domain string, port uint16, l4 consts.L4ProtoType) (consts.OutboundIndex, []MatchStep) {
	t.Helper()
	addr := netip.MustParseAddr(dst)
	outbound, _, _, steps, err := matcher.MatchExplain(
		netip.MustParseAddr("192.168.1.5").As16(),
		addr.As16(),
		40000,
		port,
		consts.IpVersionFromAddr(addr),
		l4,
		domain,
		[16]uint8{},
		0,
		0,
		[16]byte{},
	)
	if err != nil {
		t.Fatalf("MatchExplain: %v", err)
	}
	return outbound, steps
}

// tailStep returns the last tail of the trace, which is the rule that decided
// the flow.
func tailStep(t *testing.T, steps []MatchStep) MatchStep {
	t.Helper()
	for i := len(steps) - 1; i >= 0; i-- {
		if steps[i].Tail {
			return steps[i]
		}
	}
	t.Fatal("trace has no rule tail")
	return MatchStep{}
}

// TestMatchExplainReportsTheDecidingRule pins the contract the explain endpoint
// depends on: the trace names the rule that decided the flow, and the rule
// index counts config lines (the fallback is one past the last rule).
func TestMatchExplainReportsTheDecidingRule(t *testing.T) {
	matcher := buildExplainMatcher(t, `
routing {
    domain(suffix: example.com) && port(443) -> proxy
    domain(suffix: direct.example) -> direct
    fallback: direct
}
`)

	outbound, steps := explainMatch(t, matcher, "93.184.216.34", "api.example.com", 443, consts.L4ProtoType_TCP)
	if outbound != 2 {
		t.Fatalf("outbound = %v, want proxy (index 2)", outbound)
	}
	tail := tailStep(t, steps)
	if tail.RuleIndex != 0 {
		t.Fatalf("deciding rule = %d, want 0", tail.RuleIndex)
	}
	if !tail.RuleMatched {
		t.Fatal("deciding rule reported as unmatched")
	}

	// The first rule's conditions must be recorded as evaluated hits.
	var sawDomain, sawPort bool
	for _, s := range steps {
		if !s.Evaluated {
			continue
		}
		switch consts.MatchType(s.Type) {
		case consts.MatchType_DomainSet:
			sawDomain = true
			if !s.Hit {
				t.Fatal("domain condition did not hit for api.example.com")
			}
		case consts.MatchType_Port:
			sawPort = true
			if !s.Hit {
				t.Fatal("port 443 condition did not hit")
			}
		}
	}
	if !sawDomain || !sawPort {
		t.Fatalf("trace did not evaluate both conditions (domain=%v port=%v)", sawDomain, sawPort)
	}
}

// TestMatchExplainMarksUnmatchedRules pins that the rules skipped before the
// match are still reported, so a panel can show "these did not match".
func TestMatchExplainMarksUnmatchedRules(t *testing.T) {
	matcher := buildExplainMatcher(t, `
routing {
    domain(suffix: example.com) && port(443) -> proxy
    domain(suffix: other.example) -> block
    fallback: direct
}
`)

	outbound, steps := explainMatch(t, matcher, "93.184.216.34", "other.example", 80, consts.L4ProtoType_TCP)
	if outbound != consts.OutboundBlock {
		t.Fatalf("outbound = %v, want block", outbound)
	}
	tail := tailStep(t, steps)
	if tail.RuleIndex != 1 {
		t.Fatalf("deciding rule = %d, want 1", tail.RuleIndex)
	}

	// Rule 0 was not matched: it must appear with Matched=false.
	var first *MatchStep
	for i := range steps {
		if steps[i].Tail && steps[i].RuleIndex == 0 {
			first = &steps[i]
			break
		}
	}
	if first == nil {
		t.Fatal("rule 0 is missing from the trace")
	}
	if first.RuleMatched {
		t.Fatal("rule 0 reported as matched")
	}
}

// TestMatchExplainFallsBack pins the fallback's index: it is not a config rule,
// so it sits one past the last rule and is reported separately.
func TestMatchExplainFallsBack(t *testing.T) {
	matcher := buildExplainMatcher(t, `
routing {
    domain(suffix: example.com) -> proxy
    fallback: direct
}
`)
	outbound, steps := explainMatch(t, matcher, "10.0.0.1", "", 53, consts.L4ProtoType_UDP)
	if outbound != consts.OutboundDirect {
		t.Fatalf("outbound = %v, want direct", outbound)
	}
	tail := tailStep(t, steps)
	if tail.RuleIndex != 1 {
		t.Fatalf("fallback rule index = %d, want 1 (one past the single rule)", tail.RuleIndex)
	}
	if !tail.RuleMatched {
		t.Fatal("fallback rule reported as unmatched")
	}
	// With no domain the domain rule cannot hit; its condition must be
	// evaluated (and miss) rather than skipped silently.
	for _, s := range steps {
		if consts.MatchType(s.Type) == consts.MatchType_DomainSet {
			if !s.Evaluated {
				t.Fatal("domain condition was not evaluated for an empty domain")
			}
			if s.Hit {
				t.Fatal("domain condition hit for an empty domain")
			}
		}
	}
}

// TestMatchExplainMatchesMatch pins that the traced path takes exactly the same
// decision as the plain path the dialer uses.
func TestMatchExplainMatchesMatch(t *testing.T) {
	matcher := buildExplainMatcher(t, `
routing {
    ip(192.168.0.0/16) -> direct
    domain(suffix: example.com) -> proxy
    fallback: block
}
`)
	for _, tc := range []struct{ dst, domain string }{
		{"192.168.1.1", "anything.example"},
		{"93.184.216.34", "www.example.com"},
		{"1.1.1.1", ""},
	} {
		addr := netip.MustParseAddr(tc.dst)
		plain, plainMark, plainMust, err := matcher.Match(
			netip.MustParseAddr("192.168.1.5").As16(), addr.As16(), 40000, 443,
			consts.IpVersionFromAddr(addr), consts.L4ProtoType_TCP, tc.domain, [16]uint8{}, 0, 0, [16]byte{})
		if err != nil {
			t.Fatalf("%v: Match: %v", tc, err)
		}
		traced, tracedMark, tracedMust, steps, err := matcher.MatchExplain(
			netip.MustParseAddr("192.168.1.5").As16(), addr.As16(), 40000, 443,
			consts.IpVersionFromAddr(addr), consts.L4ProtoType_TCP, tc.domain, [16]uint8{}, 0, 0, [16]byte{})
		if err != nil {
			t.Fatalf("%v: MatchExplain: %v", tc, err)
		}
		if traced != plain || tracedMark != plainMark || tracedMust != plainMust {
			t.Fatalf("%v: traced (%v,%d,%v) != plain (%v,%d,%v)",
				tc, traced, tracedMark, tracedMust, plain, plainMark, plainMust)
		}
		if tail := tailStep(t, steps); !tail.RuleMatched {
			t.Fatalf("%v: deciding rule reported as unmatched", tc)
		}
	}
}

// TestMatchEmptyDomainIgnoresStaleBitmap is a regression test for a real
// misrouting bug found while building the explain endpoint: the domain bitmap
// comes from a pool that does not zero on recycle, and match() opted out of
// fetching it when the domain was empty. A flow with no verified domain then
// matched whatever domain rule the previous evaluation on that goroutine had
// set -- typically sending a flow to direct or block for no reason.
//
// The dial path does pass an empty domain: RouteDialOption clears the sniffed
// domain when VerifySniff did not accept it.
func TestMatchEmptyDomainIgnoresStaleBitmap(t *testing.T) {
	matcher := buildExplainMatcher(t, `
routing {
    domain(suffix: direct.example) -> direct
    fallback: proxy
}
`)
	addr := netip.MustParseAddr("1.2.3.4")
	match := func(domain string) consts.OutboundIndex {
		out, _, _, err := matcher.Match(addr.As16(), addr.As16(), 1, 443,
			consts.IpVersion_4, consts.L4ProtoType_TCP, domain, [16]uint8{}, 0, 0, [16]byte{})
		if err != nil {
			t.Fatalf("Match(%q): %v", domain, err)
		}
		return out
	}

	// Dirty the pooled bitmap with a domain that hits the first rule...
	if got := match("direct.example"); got != consts.OutboundDirect {
		t.Fatalf("domain match = %v, want direct", got)
	}
	// ...then evaluate a flow with no domain evidence: it must fall through to
	// the fallback instead of inheriting the previous call's bits.
	for i := 0; i < 8; i++ {
		if got := match(""); got == consts.OutboundDirect {
			t.Fatalf("iteration %d: empty domain matched the domain rule (stale bitmap)", i)
		}
	}
}
