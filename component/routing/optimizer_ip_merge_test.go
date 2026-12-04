/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package routing

import (
	"testing"

	"github.com/daeuniverse/dae/pkg/config_parser"
)

// TestMergeAndSortRulesFoldsIpEmptyWithCidrs pins the contract between the rule
// merge and the DNS response ip() parser: adjacent singleton ip rules with the
// same outbound are folded into one rule, so ip(empty) ends up next to CIDRs
// (this is also the shape a geoip: expansion takes). The parser must treat the
// operands as a union instead of rejecting the mix.
func TestMergeAndSortRulesFoldsIpEmptyWithCidrs(t *testing.T) {
	mk := func(name, out string, vals ...string) *config_parser.RoutingRule {
		params := make([]*config_parser.Param, 0, len(vals))
		for _, v := range vals {
			params = append(params, &config_parser.Param{Val: v})
		}
		return &config_parser.RoutingRule{
			AndFunctions: []*config_parser.Function{{Name: name, Params: params}},
			Outbound:     config_parser.Function{Name: out},
		}
	}

	merged, err := (&MergeAndSortRulesOptimizer{}).Optimize([]*config_parser.RoutingRule{
		mk("ip", "accept", "empty"),
		mk("ip", "accept", "1.0.1.0/24", "1.0.2.0/23"),
	})
	if err != nil {
		t.Fatalf("Optimize: %v", err)
	}
	if len(merged) != 1 {
		t.Fatalf("got %d rules, want the pair folded into 1", len(merged))
	}
	params := merged[0].AndFunctions[0].Params
	if len(params) != 3 || params[2].Val != "empty" {
		t.Fatalf("folded params = %v, want the two CIDRs and empty", params)
	}
}
