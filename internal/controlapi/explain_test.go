// SPDX-License-Identifier: AGPL-3.0-only

package controlapi

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestExplainWireShape pins the JSON field names of the explain response. The
// panel renders this tree without a schema library, so a rename here is a
// breaking change even when the Go types still compile.
func TestExplainWireShape(t *testing.T) {
	res := ExplainResult{
		Schema:     ExplainSchemaVersion,
		Generation: 12,
		Context: []ExplainField{
			{Name: "destination.ip", Value: "93.184.216.34", Source: "request"},
			{Name: "domain", Value: "", Source: "unknown"},
		},
		Decision: ExplainDecision{
			Verdict:           "userspace",
			Outbound:          "proxy",
			EffectiveOutbound: "sg",
			Mark:              256,
			Must:              true,
			Rule:              &ExplainRuleRef{Index: 3, Text: "domain(suffix: example.com) -> proxy"},
		},
		Steps: []ExplainStep{{
			Rule:       3,
			Expression: "domain(suffix: example.com) -> proxy",
			Outbound:   "proxy",
			Matched:    true,
			Conditions: []ExplainCondition{
				{Expression: "domain_set(#1)", Evaluated: true, Hit: true},
				{Expression: "port(443)", Evaluated: true, Hit: false, Negated: true},
			},
		}},
		Notes: []string{"a runtime redirect applies"},
	}
	raw, err := json.Marshal(res)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	body := string(raw)
	for _, want := range []string{
		`"schema":1`,
		`"generation":12`,
		`"context":[`,
		`"name":"destination.ip"`,
		`"source":"request"`,
		`"decision":{`,
		`"verdict":"userspace"`,
		`"effective_outbound":"sg"`,
		`"rule":{"index":3`,
		`"steps":[`,
		`"matched":true`,
		`"conditions":[`,
		`"negated":true`,
		`"notes":[`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("response is missing %s:\n%s", want, body)
		}
	}
	// An unknown-input field must still be reported, with its source, so the
	// panel can show "not known" instead of silently omitting the row.
	if !strings.Contains(body, `"source":"unknown"`) {
		t.Fatalf("unknown inputs are not reported:\n%s", body)
	}
}
