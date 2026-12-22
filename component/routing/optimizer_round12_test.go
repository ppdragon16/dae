package routing

import (
	"testing"

	"github.com/daeuniverse/dae/pkg/config_parser"
)

func TestMergeAndSortRulesOptimizerDoesNotMergeNegatedRules(t *testing.T) {
	outbound := config_parser.Function{Name: "direct"}
	rules := []*config_parser.RoutingRule{
		{
			AndFunctions: []*config_parser.Function{
				{Name: "domain", Not: true, Params: []*config_parser.Param{{Val: "a.example"}}},
			},
			Outbound: outbound,
		},
		{
			AndFunctions: []*config_parser.Function{
				{Name: "domain", Not: true, Params: []*config_parser.Param{{Val: "b.example"}}},
			},
			Outbound: outbound,
		},
	}

	opt := &MergeAndSortRulesOptimizer{}
	got, err := opt.Optimize(rules)
	if err != nil {
		t.Fatalf("Optimize: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("negated singleton rules were merged into %d rule(s), violating De Morgan's law", len(got))
	}

	// Non-negated singleton rules with identical function and outbound should still merge.
	posRules := []*config_parser.RoutingRule{
		{
			AndFunctions: []*config_parser.Function{
				{Name: "domain", Not: false, Params: []*config_parser.Param{{Val: "a.example"}}},
			},
			Outbound: outbound,
		},
		{
			AndFunctions: []*config_parser.Function{
				{Name: "domain", Not: false, Params: []*config_parser.Param{{Val: "b.example"}}},
			},
			Outbound: outbound,
		},
	}
	gotPos, err := opt.Optimize(posRules)
	if err != nil {
		t.Fatalf("Optimize(pos): %v", err)
	}
	if len(gotPos) != 1 || len(gotPos[0].AndFunctions[0].Params) != 2 {
		t.Fatalf("expected non-negated singleton rules to merge, got %d rules", len(gotPos))
	}
}
