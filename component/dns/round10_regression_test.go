package dns

import (
	"fmt"
	"net/netip"
	"testing"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/pkg/config_parser"
)

func makeQNameRule(outbound, domain string) *config_parser.RoutingRule {
	return &config_parser.RoutingRule{
		Outbound: config_parser.Function{Name: outbound},
		AndFunctions: []*config_parser.Function{
			{
				Name:   "qname",
				Params: []*config_parser.Param{{Key: "full", Val: domain}},
			},
		},
	}
}

func TestRequestMatcher_Over1024MatchSets(t *testing.T) {
	const totalDomainRules = consts.MaxMatchSetLen + 40
	rules := make([]*config_parser.RoutingRule, 0, totalDomainRules)
	for i := range totalDomainRules {
		rules = append(rules, makeQNameRule("upA", fmt.Sprintf("d%d.example.test", i)))
	}
	upstreams := map[string]uint8{"upA": 0, "upB": 1}
	builder, err := NewRequestMatcherBuilder(rules, upstreams, "upB")
	if err != nil {
		t.Fatalf("NewRequestMatcherBuilder: %v", err)
	}
	matcher, err := builder.Build()
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	defer matcher.Release()

	if len(matcher.matches) <= consts.MaxMatchSetLen {
		t.Fatalf("expected > %d match sets, got %d", consts.MaxMatchSetLen, len(matcher.matches))
	}

	// Rule beyond bit 1024 must match cleanly without panic.
	got, err := matcher.Match(fmt.Sprintf("d%d.example.test", totalDomainRules-1), 1, [6]byte{}, netip.MustParseAddr("192.0.2.1"))
	if err != nil {
		t.Fatalf("Match high index: %v", err)
	}
	if got != 0 {
		t.Fatalf("high-index domain matched upstream %d, want 0", got)
	}

	// Rule in low range must still match cleanly.
	got, err = matcher.Match("d5.example.test", 1, [6]byte{}, netip.MustParseAddr("192.0.2.1"))
	if err != nil {
		t.Fatalf("Match low index: %v", err)
	}
	if got != 0 {
		t.Fatalf("low-index domain matched upstream %d, want 0", got)
	}

	// Non-matching domain must hit fallback (no stale bitmap pollution).
	got, err = matcher.Match("unmatched.example.test", 1, [6]byte{}, netip.MustParseAddr("192.0.2.1"))
	if err != nil {
		t.Fatalf("Match fallback: %v", err)
	}
	if got != 1 {
		t.Fatalf("unmatched domain matched upstream %d, want fallback 1", got)
	}
}

func TestResponseMatcher_Over1024MatchSets(t *testing.T) {
	const totalDomainRules = consts.MaxMatchSetLen + 40
	rules := make([]*config_parser.RoutingRule, 0, totalDomainRules)
	for i := range totalDomainRules {
		rules = append(rules, makeQNameRule("reject", fmt.Sprintf("r%d.example.test", i)))
	}
	builder, err := NewResponseMatcherBuilder(rules, map[string]uint8{"upA": 0}, "accept", nil)
	if err != nil {
		t.Fatalf("NewResponseMatcherBuilder: %v", err)
	}
	matcher, err := builder.Build()
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	defer matcher.Release()

	if len(matcher.matches) <= consts.MaxMatchSetLen {
		t.Fatalf("expected > %d match sets, got %d", consts.MaxMatchSetLen, len(matcher.matches))
	}

	ips := []netip.Addr{netip.MustParseAddr("198.51.100.1")}
	got, err := matcher.Match(fmt.Sprintf("r%d.example.test", totalDomainRules-1), 1, ips, 0, [6]byte{}, netip.MustParseAddr("192.0.2.1"), 0)
	if err != nil {
		t.Fatalf("Match high index: %v", err)
	}
	if got != consts.DnsResponseOutboundIndex_Reject {
		t.Fatalf("high-index domain got %v, want reject", got)
	}

	got, err = matcher.Match("unmatched.example.test", 1, ips, 0, [6]byte{}, netip.MustParseAddr("192.0.2.1"), 0)
	if err != nil {
		t.Fatalf("Match fallback: %v", err)
	}
	if got != consts.DnsResponseOutboundIndex_Accept {
		t.Fatalf("unmatched domain got %v, want accept", got)
	}
}
