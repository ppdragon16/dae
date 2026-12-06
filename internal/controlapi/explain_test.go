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
		Decision: &ExplainDecision{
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
		Notes: []ExplainNote{{Code: "RUNTIME_REDIRECT", Args: map[string]string{"from": "win10", "to": "mix"}}},
	}
	raw, err := json.Marshal(res)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	body := string(raw)
	for _, want := range []string{
		`"schema":1`,
		`"notes":[{"code":"RUNTIME_REDIRECT","args":{"from":"win10","to":"mix"}}]`,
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

// TestExplainWireShapeDNSKinds pins the JSON of the DNS kinds: the request
// carries a `dns` block, the answer is nested under `dns` (so it cannot be
// confused with the traffic `decision` and `steps`), and the kind is echoed.
func TestExplainWireShapeDNSKinds(t *testing.T) {
	req := ExplainRequest{
		Kind: "dns-response",
		DNS: &ExplainDNS{
			QName:        "www.example.com",
			QType:        "AAAA",
			Answers:      []string{"2001:db8::1"},
			FromUpstream: "cn_dns",
			RCode:        json.RawMessage(`"NXDOMAIN"`),
		},
	}
	raw, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("marshal request: %v", err)
	}
	body := string(raw)
	for _, want := range []string{
		`"kind":"dns-response"`,
		`"dns":{`,
		`"qname":"www.example.com"`,
		`"qtype":"AAAA"`,
		`"answers":["2001:db8::1"]`,
		`"from_upstream":"cn_dns"`,
		`"rcode":"NXDOMAIN"`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("request is missing %s:\n%s", want, body)
		}
	}

	res := ExplainResult{
		Schema:     ExplainSchemaVersion,
		Kind:       "dns-response",
		Generation: 3,
		Context:    []ExplainField{{Name: "dns.qname", Value: "www.example.com", Source: "request"}},
		DNS: &ExplainDNSDecision{
			Verdict:      "reroute",
			Upstream:     "cf_dns",
			FromUpstream: "cn_dns",
			Rule:         &ExplainRuleRef{Index: 0, Text: "qtype(aaaa) && upstream(cn_dns) -> cf_dns"},
			Steps: []ExplainStep{{
				Rule:       0,
				Expression: "qtype(aaaa) && upstream(cn_dns) -> cf_dns",
				Upstream:   "cf_dns",
				Matched:    true,
				Conditions: []ExplainCondition{
					{Expression: "qtype(aaaa)", Evaluated: true, Hit: true},
					{Expression: "upstream(cn_dns)", Evaluated: true, Hit: true},
				},
			}},
		},
	}
	raw, err = json.Marshal(res)
	if err != nil {
		t.Fatalf("marshal result: %v", err)
	}
	body = string(raw)
	for _, want := range []string{
		`"kind":"dns-response"`,
		`"dns":{`,
		`"verdict":"reroute"`,
		`"upstream":"cf_dns"`,
		`"from_upstream":"cn_dns"`,
		`"steps":[`,
		`"expression":"upstream(cn_dns)"`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("result is missing %s:\n%s", want, body)
		}
	}
	// A DNS answer has no traffic decision, so the field must be absent rather
	// than an empty object that a panel would try to render.
	if strings.Contains(body, `"decision"`) {
		t.Fatalf("a DNS answer carries a traffic decision:\n%s", body)
	}
}

// TestExplainWireShapeDNSLookup pins the chain fields: stages, the assumed
// reroute and the transport members, which is what tells "why did this DNS
// query go through that outbound" apart from "which upstream was chosen".
func TestExplainWireShapeDNSLookup(t *testing.T) {
	res := ExplainResult{
		Schema:     ExplainSchemaVersion,
		Kind:       "dns-lookup",
		Generation: 4,
		DNS: &ExplainDNSDecision{
			Verdict: "reroute", Upstream: "race_dns",
			Stages: []ExplainDNSStage{
				{Stage: "request", Verdict: "upstream", Upstream: "cn_dns",
					Rule: &ExplainRuleRef{Index: 11, Text: "fallback -> cn_dns", Fallback: true}},
				{Stage: "response", Verdict: "reroute", Upstream: "race_dns", FromUpstream: "cn_dns"},
			},
			Reroute: &ExplainDNSReroute{From: "cn_dns", To: "race_dns", Assumed: true},
			Transport: &ExplainDNSTransport{Upstream: "race_dns", Members: []ExplainDNSTransportTarget{
				{Server: "1.1.1.1:53", Member: "cf_dns", Verdict: "userspace", Outbound: "mix", Observed: true},
				{Server: "8.8.8.8:53", Member: "g_dns", Verdict: "userspace", Outbound: "mix"},
			}},
		},
	}
	raw, err := json.Marshal(res)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	body := string(raw)
	for _, want := range []string{
		`"kind":"dns-lookup"`,
		`"stages":[`,
		`"stage":"request"`,
		`"stage":"response"`,
		`"reroute":{`,
		`"assumed":true`,
		`"transport":{`,
		`"members":[`,
		`"server":"1.1.1.1:53"`,
		`"member":"cf_dns"`,
		`"observed":true`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("result is missing %s:\n%s", want, body)
		}
	}
}
