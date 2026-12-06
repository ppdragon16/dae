/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"fmt"
	"strings"
	"testing"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/internal/controlapi"
	"github.com/daeuniverse/dae/pkg/config_parser"
)

// explainPlane builds the smallest ControlPlane the explain path reads: a
// userspace matcher, the rule texts published with it, and the outbound names.
// No DNS controller, no dialers, no eBPF: the endpoint must not need them for a
// flow whose destination IP is supplied.
func explainPlane(t *testing.T, routingText string, ruleTexts []string, fallback string, outboundNames ...string) *ControlPlane {
	t.Helper()
	groups := make([]*outbound.DialerGroup, 0, len(outboundNames))
	for _, name := range outboundNames {
		groups = append(groups, &outbound.DialerGroup{Name: name})
	}
	c := &ControlPlane{
		routingMatcher: buildExplainMatcher(t, routingText),
		outbounds:      groups,
	}
	c.publishRoutingTexts(ruleTexts, fallback)
	return c
}

func explainReq(ip, domain string, port int, protocol string) controlapi.ExplainRequest {
	return controlapi.ExplainRequest{
		Context: controlapi.ExplainContext{
			SourceIP:   "192.168.1.5",
			SourcePort: intPtr(40000),
			MAC:        "aa:bb:cc:dd:ee:ff",
			IfIndex:    uint32Ptr(7),
		},
		Flow: controlapi.ExplainFlow{
			Protocol:    protocol,
			Domain:      domain,
			Destination: controlapi.ExplainTarget{IP: ip, Port: port},
		},
	}
}

func intPtr(v int) *int          { return &v }
func uint32Ptr(v uint32) *uint32 { return &v }

// TestExplainProxiedFlow pins the whole answer for a proxied flow: the verdict,
// the deciding rule, the step tree and the provenance of every input.
func TestExplainProxiedFlow(t *testing.T) {
	c := explainPlane(t, `
routing {
    domain(suffix: example.com) && port(443) -> proxy
    fallback: direct
}
`, []string{"domain(suffix: example.com) && port(443) -> proxy"}, "direct",
		"direct", "block", "proxy")

	res, err := c.Explain(explainReq("93.184.216.34", "api.example.com", 443, "tcp"))
	if err != nil {
		t.Fatalf("Explain: %v", err)
	}
	if res.Schema != controlapi.ExplainSchemaVersion {
		t.Fatalf("schema = %d, want %d", res.Schema, controlapi.ExplainSchemaVersion)
	}
	if res.Generation != 1 {
		t.Fatalf("generation = %d, want 1 after one publish", res.Generation)
	}
	if res.Decision.Verdict != "userspace" {
		t.Fatalf("verdict = %q, want userspace", res.Decision.Verdict)
	}
	if res.Decision.Outbound != "proxy" {
		t.Fatalf("outbound = %q, want proxy", res.Decision.Outbound)
	}
	if res.Decision.Rule == nil || res.Decision.Rule.Index != 0 {
		t.Fatalf("deciding rule = %+v, want rule 0", res.Decision.Rule)
	}
	if !strings.Contains(res.Decision.Rule.Text, "example.com") {
		t.Fatalf("rule text = %q, want the config expression", res.Decision.Rule.Text)
	}
	if len(res.Steps) != 1 || !res.Steps[0].Matched {
		t.Fatalf("steps = %+v, want one matched step", res.Steps)
	}
	if len(res.Steps[0].Conditions) != 2 {
		t.Fatalf("conditions = %+v, want domain + port", res.Steps[0].Conditions)
	}

	// Every input reports where it came from.
	sources := map[string]string{}
	for _, f := range res.Context {
		sources[f.Name] = f.Source
	}
	for _, name := range []string{"destination.ip", "destination.port", "source.ip", "mac", "ifindex", "domain"} {
		if sources[name] != "request" {
			t.Fatalf("%s source = %q, want request", name, sources[name])
		}
	}
}

// TestExplainDirectAndBlockVerdicts pins the mapping from the matched outbound
// onto what the datapath does.
func TestExplainDirectAndBlockVerdicts(t *testing.T) {
	for _, tc := range []struct {
		name        string
		routing     string
		rules       []string
		dst         string
		domain      string
		wantOut     string
		wantVerdict string
	}{
		{
			name: "direct rule", routing: `
routing {
    domain(suffix: direct.example) -> direct
    fallback: proxy
}
`, rules: []string{"domain(suffix: direct.example) -> direct"},
			dst: "1.2.3.4", domain: "direct.example", wantOut: "direct", wantVerdict: "kernel_direct",
		},
		{
			name: "block rule", routing: `
routing {
    domain(suffix: ads.example) -> block
    fallback: proxy
}
`, rules: []string{"domain(suffix: ads.example) -> block"},
			dst: "1.2.3.4", domain: "ads.example", wantOut: "block", wantVerdict: "drop",
		},
		{
			name: "fallback", routing: `
routing {
    domain(suffix: direct.example) -> direct
    fallback: proxy
}
`, rules: []string{"domain(suffix: direct.example) -> direct"},
			dst: "1.2.3.4", domain: "", wantOut: "proxy", wantVerdict: "userspace",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := explainPlane(t, tc.routing, tc.rules, "proxy", "direct", "block", "proxy")
			res, err := c.Explain(explainReq(tc.dst, tc.domain, 443, "tcp"))
			if err != nil {
				t.Fatalf("Explain: %v", err)
			}
			if testing.Verbose() {
				t.Logf("outbound=%q verdict=%q steps=%d", res.Decision.Outbound, res.Decision.Verdict, len(res.Steps))
				for _, st := range res.Steps {
					t.Logf("  rule %d matched=%v expr=%q out=%q conds=%d", st.Rule, st.Matched, st.Expression, st.Outbound, len(st.Conditions))
				}
			}
			if res.Decision.Outbound != tc.wantOut || res.Decision.Verdict != tc.wantVerdict {
				t.Fatalf("decision = %s/%s, want %s/%s",
					res.Decision.Outbound, res.Decision.Verdict, tc.wantOut, tc.wantVerdict)
			}
		})
	}
}

// TestExplainReportsRuntimeRedirect pins that the answer separates the rule's
// outbound from the outbound the connection would really use after a runtime
// redirect, and says so in the notes.
func TestExplainReportsRuntimeRedirect(t *testing.T) {
	c := explainPlane(t, `
routing {
    fallback: proxy
}
`, nil, "proxy", "direct", "block", "proxy", "other")
	c.outboundRedirects = map[consts.OutboundIndex]consts.OutboundIndex{
		2: 3, // proxy -> other
	}
	res, err := c.Explain(explainReq("1.2.3.4", "", 443, "tcp"))
	if err != nil {
		t.Fatalf("Explain: %v", err)
	}
	if res.Decision.Outbound != "proxy" {
		t.Fatalf("outbound = %q, want the rule's proxy", res.Decision.Outbound)
	}
	if res.Decision.EffectiveOutbound != "other" {
		t.Fatalf("effective outbound = %q, want other", res.Decision.EffectiveOutbound)
	}
	if res.Decision.Verdict != "userspace" {
		t.Fatalf("verdict = %q, want userspace for a redirect to a group", res.Decision.Verdict)
	}
	if len(res.Notes) == 0 || !strings.Contains(strings.Join(res.Notes, " "), "redirect") {
		t.Fatalf("notes = %v, want a redirect note", res.Notes)
	}

	// A redirect to direct changes what the flow really does, so the verdict
	// must follow the effective target rather than the matched rule.
	c.outboundRedirects = map[consts.OutboundIndex]consts.OutboundIndex{2: consts.OutboundDirect}
	res, err = c.Explain(explainReq("1.2.3.4", "", 443, "tcp"))
	if err != nil {
		t.Fatalf("Explain: %v", err)
	}
	if res.Decision.Verdict != "kernel_direct" {
		t.Fatalf("verdict = %q, want kernel_direct after a redirect to direct", res.Decision.Verdict)
	}
	if res.Decision.EffectiveOutbound != "direct" {
		t.Fatalf("effective outbound = %q, want direct", res.Decision.EffectiveOutbound)
	}
}

// TestExplainNeedsADestinationIP pins that the endpoint never guesses an
// address: rules match on addresses (dip(), ip(), geoip datasets), so an
// explanation built from a made-up address would be confidently wrong.
func TestExplainNeedsADestinationIP(t *testing.T) {
	c := explainPlane(t, `
routing {
    fallback: proxy
}
`, nil, "proxy", "direct", "block", "proxy")

	if _, err := c.Explain(explainReq("", "", 443, "tcp")); err == nil {
		t.Fatal("Explain accepted a request with no destination IP")
	}
	// A domain alone is not enough: resolving it is the caller's job, and the
	// refusal says so instead of staying silent.
	_, err := c.Explain(explainReq("", "example.com", 443, "tcp"))
	if err == nil {
		t.Fatal("Explain accepted a domain without an IP")
	}
	if !strings.Contains(err.Error(), "flow.destination.ip is required") {
		t.Fatalf("error = %v, want it to name the missing field", err)
	}
	if !strings.Contains(err.Error(), "resolve") {
		t.Fatalf("error = %v, want it to say resolving is the caller's job", err)
	}
}

// TestExplainValidatesInputs pins the rejected shapes, so the panel gets a
// usable message instead of a zero-valued explanation.
func TestExplainValidatesInputs(t *testing.T) {
	c := explainPlane(t, `
routing {
    fallback: proxy
}
`, nil, "proxy", "direct", "block", "proxy")

	for _, tc := range []struct {
		name string
		mut  func(*controlapi.ExplainRequest)
		want string
	}{
		{"bad port", func(r *controlapi.ExplainRequest) { r.Flow.Destination.Port = 0 }, "port"},
		{"bad protocol", func(r *controlapi.ExplainRequest) { r.Flow.Protocol = "icmp" }, "protocol"},
		{"bad ip", func(r *controlapi.ExplainRequest) { r.Flow.Destination.IP = "nope" }, "destination.ip"},
		{"bad mac", func(r *controlapi.ExplainRequest) { r.Context.MAC = "zz:zz" }, "mac"},
		{"bad dscp", func(r *controlapi.ExplainRequest) { r.Context.DSCP = intPtr(200) }, "dscp"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := explainReq("1.2.3.4", "", 443, "tcp")
			tc.mut(&req)
			_, err := c.Explain(req)
			if err == nil {
				t.Fatalf("%s was accepted", tc.name)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want it to mention %q", err, tc.want)
			}
		})
	}
}

// TestMatchSetExpression pins how a condition is rendered: the rule text holds
// the config expression, so the per-condition line must at least name the
// matcher and its value.
func TestMatchSetExpression(t *testing.T) {
	port := MatchStep{Type: uint8(consts.MatchType_Port)}
	port.Value[0], port.Value[1] = 0x50, 0x00 // 80
	port.Value[2], port.Value[3] = 0x50, 0x00 // 80
	if got := matchSetExpression(port); got != "port(80)" {
		t.Fatalf("port expression = %q", got)
	}

	span := MatchStep{Type: uint8(consts.MatchType_Port)}
	span.Value[0], span.Value[1] = 0xe8, 0x03 // 1000
	span.Value[2], span.Value[3] = 0x10, 0x27 // 10000
	if got := matchSetExpression(span); got != "port(1000-10000)" {
		t.Fatalf("port range expression = %q", got)
	}

	proto := MatchStep{Type: uint8(consts.MatchType_L4Proto)}
	proto.Value[0] = uint8(consts.L4ProtoType_TCP | consts.L4ProtoType_UDP)
	if got := matchSetExpression(proto); got != "l4proto(tcp|udp)" {
		t.Fatalf("l4proto expression = %q", got)
	}

	set := MatchStep{Type: uint8(consts.MatchType_DomainSet)}
	set.Value[0] = 3
	if got := matchSetExpression(set); got != "domain_set(#3)" {
		t.Fatalf("domain set expression = %q", got)
	}

	if got := matchSetExpression(MatchStep{Type: uint8(consts.MatchType_Fallback)}); got != "fallback" {
		t.Fatalf("fallback expression = %q", got)
	}
}

// TestExplainReportsRuleParameters pins that the deciding rule is rendered with
// its parameters. A rule shown as "mac([n = 4]) -> work" hides the one MAC that
// made it match, which is the answer the endpoint exists to give.
func TestExplainReportsRuleParameters(t *testing.T) {
	c := explainPlane(t, `
routing {
    mac('84:2f:57:96:08:94', '24:29:34:80:2f:4b') -> proxy
    fallback: direct
}
`, nil, "direct", "block", "proxy")
	defer func() {
		c.muUpdateRouting.Lock()
		c.routingRuleTexts.Store(nil)
		c.muUpdateRouting.Unlock()
	}()
	// Publish the texts the same way the plane does at build time.
	c.publishRoutingTexts([]string{"mac(84:2f:57:96:08:94, 24:29:34:80:2f:4b) -> proxy"}, "direct")

	req := explainReq("1.2.3.4", "", 443, "tcp")
	req.Context.MAC = "84:2f:57:96:08:94"
	res, err := c.Explain(req)
	if err != nil {
		t.Fatalf("Explain: %v", err)
	}
	if res.Decision.Rule == nil {
		t.Fatal("no deciding rule reported")
	}
	if strings.Contains(res.Decision.Rule.Text, "[n =") {
		t.Fatalf("rule text = %q, want the parameters rendered", res.Decision.Rule.Text)
	}
	if !strings.Contains(res.Decision.Rule.Text, "84:2f:57:96:08:94") {
		t.Fatalf("rule text = %q, want it to name the matching MAC", res.Decision.Rule.Text)
	}
}

// TestRenderRuleCapsDatasetRules pins the payload bound: the loader expands a
// dataset rule into thousands of CIDRs, and a rule text with all of them would
// be repeated in every step of every response.
func TestRenderRuleCapsDatasetRules(t *testing.T) {
	params := make([]*config_parser.Param, 0, 40)
	for i := 0; i < 40; i++ {
		params = append(params, &config_parser.Param{Val: fmt.Sprintf("10.%d.0.0/16", i)})
	}
	rule := &config_parser.RoutingRule{
		AndFunctions: []*config_parser.Function{{
			Name:   "ip",
			Params: params,
		}},
		Outbound: config_parser.Function{Name: "direct"},
	}
	text := renderRule(rule)
	if !strings.Contains(text, "...") {
		t.Fatalf("renderRule = %q, want a truncation marker", text)
	}
	if strings.Count(text, "/16") > 6 {
		t.Fatalf("renderRule = %q, want at most a handful of params", text)
	}
	if !strings.HasSuffix(text, " -> direct") {
		t.Fatalf("renderRule = %q, want the outbound", text)
	}

	// A small rule is rendered in full, parameters included.
	small := &config_parser.RoutingRule{
		AndFunctions: []*config_parser.Function{{
			Name:   "mac",
			Params: []*config_parser.Param{{Val: "84:2f:57:96:08:94"}},
		}},
		Outbound: config_parser.Function{Name: "work"},
	}
	if got := renderRule(small); got != "mac(84:2f:57:96:08:94) -> work" {
		t.Fatalf("renderRule = %q", got)
	}
}
