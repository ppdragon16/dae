/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"encoding/json"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/dns"
	"github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/dae/config"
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
	c := &ControlPlane{}
	c.routingMatcher.Store(buildExplainMatcher(t, routingText))
	c.outbounds.Store(testOutboundTable(groups))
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
	if !hasNote(res.Notes, "RUNTIME_REDIRECT") {
		t.Fatalf("notes = %v, want a runtime_redirect note", res.Notes)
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

// mustDNS builds a Dns from config text, the way the daemon loads it.
func mustDNS(t *testing.T, text string) *dns.Dns {
	t.Helper()
	sections, err := config_parser.Parse(text)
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
		t.Fatal("config has no dns section")
	}
	d, err := dns.New(&dnsCfg, &dns.NewOption{UpstreamReadyCallback: func(*dns.Upstream) {}}, map[string]uint8{})
	if err != nil {
		t.Fatalf("dns.New: %v", err)
	}
	return d
}

const dnsExplainConfig = `
dns {
  upstream {
    cn_dns: 'udp://223.5.5.5:53'
    cf_dns: 'udp://1.1.1.1:53'
  }
  routing {
    request {
      qtype(ptr) -> reject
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
`

func dnsExplainPlane(t *testing.T) *ControlPlane {
	t.Helper()
	c := &ControlPlane{}
	c.dnsController.Store(&DnsController{routing: mustDNS(t, dnsExplainConfig)})
	return c
}

// TestExplainDNSRequest pins the DNS request kind end to end through Explain:
// the kind dispatch, the upstream, the deciding rule, the trace and where each
// input came from.
func TestExplainDNSRequest(t *testing.T) {
	c := dnsExplainPlane(t)
	req := controlapi.ExplainRequest{
		Kind: "dns-request",
		Context: controlapi.ExplainContext{
			MAC:      "84:2f:57:96:08:94",
			SourceIP: "192.168.16.5",
		},
		DNS: &controlapi.ExplainDNS{QName: "www.cn.example", QType: "a"},
	}
	res, err := c.Explain(req)
	if err != nil {
		t.Fatalf("Explain: %v", err)
	}
	if res.Kind != "dns-request" {
		t.Fatalf("kind = %q", res.Kind)
	}
	if res.DNS == nil || res.DNS.Verdict != "upstream" || res.DNS.Upstream != "cn_dns" {
		t.Fatalf("dns decision = %+v, want upstream cn_dns", res.DNS)
	}
	if res.DNS.Rule == nil || !strings.Contains(res.DNS.Rule.Text, "qname(suffix: cn.example)") {
		t.Fatalf("rule = %+v, want the qname rule", res.DNS.Rule)
	}
	// The trace stops at the rule that decided: the ptr rule was evaluated and
	// missed, the qname rule matched, and the fallback was never reached.
	if len(res.DNS.Steps) != 2 {
		t.Fatalf("steps = %d, want the two rules up to the match", len(res.DNS.Steps))
	}
	if last := res.DNS.Steps[len(res.DNS.Steps)-1]; !last.Matched || last.Fallback {
		t.Fatalf("last step = %+v, want the matched qname rule", last)
	}
	if res.Generation == 0 {
		t.Fatal("generation is not set")
	}
	fields := map[string]controlapi.ExplainField{}
	for _, f := range res.Context {
		fields[f.Name] = f
	}
	if fields["dns.qname"].Value != "www.cn.example" || fields["dns.qname"].Source != "request" {
		t.Fatalf("qname field = %+v", fields["dns.qname"])
	}
	if fields["dns.qtype"].Value != "a" || fields["dns.qtype"].Source != "request" {
		t.Fatalf("qtype field = %+v", fields["dns.qtype"])
	}
	if fields["client.mac"].Source != "request" || fields["client.source_ip"].Source != "request" {
		t.Fatalf("client fields = %+v", fields)
	}

	// A reject rule is reported with the verdict word, not an upstream.
	req.DNS.QName = "1.0.0.127.in-addr.arpa."
	req.DNS.QType = "PTR" // name form: the pointer record type
	res, err = c.Explain(req)
	if err != nil {
		t.Fatalf("Explain(ptr): %v", err)
	}
	if res.DNS.Verdict != "reject" || res.DNS.Upstream != "reject" {
		t.Fatalf("dns decision = %+v, want reject", res.DNS)
	}
	if len(res.DNS.Steps) == 0 || !res.DNS.Steps[len(res.DNS.Steps)-1].Matched {
		t.Fatalf("steps = %+v, want the deciding rule matched", res.DNS.Steps)
	}
}

// TestExplainDNSResponse pins the response kind: an answer can be accepted,
// rejected or sent to another upstream, and the answer's inputs are reported.
func TestExplainDNSResponse(t *testing.T) {
	c := dnsExplainPlane(t)
	base := controlapi.ExplainRequest{
		Kind:    "dns-response",
		Context: controlapi.ExplainContext{MAC: "84:2f:57:96:08:94", SourceIP: "192.168.16.5"},
		DNS: &controlapi.ExplainDNS{
			QName:        "www.example.com",
			QType:        "AAAA",
			Answers:      []string{"2001:db8::1"},
			FromUpstream: "cn_dns",
		},
	}
	res, err := c.Explain(base)
	if err != nil {
		t.Fatalf("Explain: %v", err)
	}
	if res.Kind != "dns-response" || res.DNS.Verdict != "accept" {
		t.Fatalf("kind=%q dns=%+v", res.Kind, res.DNS)
	}
	if res.DNS.FromUpstream != "cn_dns" {
		t.Fatalf("from = %q, want cn_dns", res.DNS.FromUpstream)
	}
	// The rule that accepted is reported with its conditions.
	conds := strings.Join(condExpressions(res.DNS.Steps), " ")
	if !strings.Contains(conds, "qtype(aaaa)") && !strings.Contains(conds, "ip_empty()") {
		t.Fatalf("conditions = %v, want the evaluated conditions", condExpressions(res.DNS.Steps))
	}

	// NXDOMAIN is accepted by the first response rule.
	base.DNS.Answers = nil
	base.DNS.RCode = json.RawMessage(`"NXDOMAIN"`)
	res, err = c.Explain(base)
	if err != nil {
		t.Fatalf("Explain(nxdomain): %v", err)
	}
	if res.DNS.Verdict != "accept" || res.DNS.Rule.Index != 0 {
		t.Fatalf("dns decision = %+v, want accept by rule 0", res.DNS)
	}

	// An empty non-NXDOMAIN answer is rejected.
	base.DNS.RCode = nil
	res, err = c.Explain(base)
	if err != nil {
		t.Fatalf("Explain(empty): %v", err)
	}
	if res.DNS.Verdict != "reject" || res.DNS.Rule.Index != 1 {
		t.Fatalf("dns decision = %+v, want reject by rule 1", res.DNS)
	}
}

func condExpressions(steps []controlapi.ExplainStep) []string {
	var out []string
	for _, step := range steps {
		for _, cond := range step.Conditions {
			out = append(out, cond.Expression)
		}
	}
	return out
}

// TestExplainDNSValidation pins the rejected DNS requests: the endpoint must
// name what is missing instead of explaining the wrong table.
func TestExplainDNSValidation(t *testing.T) {
	c := dnsExplainPlane(t)
	cases := []struct {
		name string
		req  controlapi.ExplainRequest
		want string
	}{
		{
			name: "unknown kind",
			req:  controlapi.ExplainRequest{Kind: "dns"},
			want: "kind must be",
		},
		{
			name: "missing dns block",
			req:  controlapi.ExplainRequest{Kind: "dns-request"},
			want: "dns is required",
		},
		{
			name: "missing qname",
			req:  controlapi.ExplainRequest{Kind: "dns-request", DNS: &controlapi.ExplainDNS{QName: " . "}},
			want: "dns.qname is required",
		},
		{
			name: "bad qtype",
			req:  controlapi.ExplainRequest{Kind: "dns-request", DNS: &controlapi.ExplainDNS{QName: "a.example", QType: "nope"}},
			want: "dns.qtype",
		},
		{
			name: "response without from_upstream",
			req: controlapi.ExplainRequest{Kind: "dns-response",
				DNS: &controlapi.ExplainDNS{QName: "a.example", QType: "A"}},
			want: "dns.from_upstream is required",
		},
		{
			name: "response with unknown from_upstream",
			req: controlapi.ExplainRequest{Kind: "dns-response",
				DNS: &controlapi.ExplainDNS{QName: "a.example", FromUpstream: "nope_dns"}},
			want: "is not a dns.upstream tag",
		},
		{
			name: "bad answer",
			req: controlapi.ExplainRequest{Kind: "dns-response",
				DNS: &controlapi.ExplainDNS{QName: "a.example", FromUpstream: "cn_dns", Answers: []string{"not-an-ip"}}},
			want: "dns.answers",
		},
		{
			name: "bad rcode",
			req: controlapi.ExplainRequest{Kind: "dns-response",
				DNS: &controlapi.ExplainDNS{QName: "a.example", FromUpstream: "cn_dns", RCode: json.RawMessage(`"NOPE"`)}},
			want: "dns.rcode",
		},
		{
			name: "bad mac",
			req: controlapi.ExplainRequest{Kind: "dns-request", Context: controlapi.ExplainContext{MAC: "zz"},
				DNS: &controlapi.ExplainDNS{QName: "a.example"}},
			want: "context.mac",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := c.Explain(tc.req)
			if err == nil {
				t.Fatalf("%s was accepted", tc.name)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want it to mention %q", err, tc.want)
			}
		})
	}
}

// TestExplainTrafficKindIsTheDefault pins that omitting kind keeps the traffic
// behaviour, so the panel that predates the DNS kinds is unaffected.
func TestExplainTrafficKindIsTheDefault(t *testing.T) {
	c := explainPlane(t, `
routing {
    fallback: direct
}
`, nil, "direct", "direct", "block", "proxy")
	res, err := c.Explain(explainReq("1.2.3.4", "", 443, "tcp"))
	if err != nil {
		t.Fatalf("Explain: %v", err)
	}
	if res.Kind != "traffic" || res.Decision == nil || res.Decision.Verdict != "kernel_direct" {
		t.Fatalf("kind=%q decision=%+v", res.Kind, res.Decision)
	}
}

// explainPlaneWithDNS builds a plane that can explain both kinds.
func explainPlaneWithDNS(t *testing.T) *ControlPlane {
	t.Helper()
	c := explainPlane(t, `
routing {
    domain(suffix: example.com) && port(443) -> proxy
    fallback: direct
}
`, []string{"domain(suffix: example.com) && port(443) -> proxy"}, "direct",
		"direct", "block", "proxy")
	d := mustDNS(t, dnsExplainConfig)
	// Simulate a daemon that has used its upstreams: the transport explanation
	// deliberately never resolves an upstream itself (that would send a query),
	// so addresses are only known once something dialed them.
	for i := uint8(0); i < 2; i++ {
		if _, err := d.GetUpstream(consts.DnsRequestOutboundIndex(i)); err != nil {
			t.Fatalf("GetUpstream(%d): %v", i, err)
		}
	}
	c.dnsController.Store(&DnsController{routing: d})
	return c
}

// TestExplainDNSLookupChain pins the whole lookup: request routing, the answer's
// response stage, and the transport that carries the query to the upstream.
func TestExplainDNSLookupChain(t *testing.T) {
	c := explainPlaneWithDNS(t)
	base := controlapi.ExplainRequest{
		Kind:    "dns-lookup",
		Context: controlapi.ExplainContext{MAC: "84:2f:57:96:08:94", SourceIP: "192.168.16.5"},
		DNS:     &controlapi.ExplainDNS{QName: "www.cn.example", QType: "A"},
	}

	// Without the answer only the request stage runs, and the transport shows
	// how the chosen upstream is dialed (traffic routing here: direct).
	res, err := c.Explain(base)
	if err != nil {
		t.Fatalf("Explain: %v", err)
	}
	if res.Kind != "dns-lookup" {
		t.Fatalf("kind = %q", res.Kind)
	}
	if len(res.DNS.Stages) != 1 || res.DNS.Stages[0].Stage != "request" {
		t.Fatalf("stages = %+v, want just the request stage", res.DNS.Stages)
	}
	if res.DNS.Upstream != "cn_dns" {
		t.Fatalf("upstream = %q, want cn_dns", res.DNS.Upstream)
	}
	if res.DNS.Transport == nil || len(res.DNS.Transport.Members) != 1 {
		t.Fatalf("transport = %+v, want one server", res.DNS.Transport)
	}
	member := res.DNS.Transport.Members[0]
	if member.Server != "223.5.5.5:53" {
		t.Fatalf("transport server = %q, want 223.5.5.5:53", member.Server)
	}
	if member.Outbound != "direct" || member.Verdict != "kernel_direct" {
		t.Fatalf("transport = %+v, want direct", member)
	}
	if member.Rule == nil || !strings.Contains(member.Rule.Text, "fallback") {
		t.Fatalf("transport rule = %+v, want the traffic fallback", member.Rule)
	}
	if !hasNote(res.Notes, "RESPONSE_ROUTING_NOT_EVAL") {
		t.Fatalf("notes = %v, want the response_not_evaluated note", res.Notes)
	}

	// With the answer the response stage runs; this fixture's fallback accepts.
	withAnswer := base
	withAnswer.DNS = &controlapi.ExplainDNS{QName: "www.cn.example", QType: "A", Answers: []string{"1.2.3.4"}}
	res, err = c.Explain(withAnswer)
	if err != nil {
		t.Fatalf("Explain(answer): %v", err)
	}
	if len(res.DNS.Stages) != 2 || res.DNS.Stages[1].Stage != "response" {
		t.Fatalf("stages = %+v, want request + response", res.DNS.Stages)
	}
	if res.DNS.Stages[1].Verdict != "accept" || res.DNS.Stages[1].FromUpstream != "cn_dns" {
		t.Fatalf("response stage = %+v, want accept from cn_dns", res.DNS.Stages[1])
	}
	// Accepted answer: the transport still describes the upstream that answered.
	if res.DNS.Transport == nil || res.DNS.Transport.Upstream != "cn_dns" {
		t.Fatalf("transport = %+v, want cn_dns", res.DNS.Transport)
	}

	// The observed server proves a re-query: request routing picked cn_dns, the
	// query went to cf_dns's 1.1.1.1, so a response rule rerouted it.
	observed := base
	observed.DNS = &controlapi.ExplainDNS{QName: "www.cn.example", QType: "A", ObservedServer: "1.1.1.1:53"}
	res, err = c.Explain(observed)
	if err != nil {
		t.Fatalf("Explain(observed): %v", err)
	}
	if res.DNS.Reroute == nil || !res.DNS.Reroute.Assumed {
		t.Fatalf("reroute = %+v, want an assumed reroute", res.DNS.Reroute)
	}
	if res.DNS.Reroute.From != "cn_dns" || res.DNS.Reroute.To != "cf_dns" {
		t.Fatalf("reroute = %+v, want cn_dns -> cf_dns", res.DNS.Reroute)
	}
	if res.DNS.Transport == nil || res.DNS.Transport.Upstream != "cf_dns" {
		t.Fatalf("transport = %+v, want cf_dns", res.DNS.Transport)
	}
	if got := res.DNS.Transport.Members[0].Server; got != "1.1.1.1:53" {
		t.Fatalf("transport server = %q, want the observed one", got)
	}
	if !res.DNS.Transport.Members[0].Observed {
		t.Fatal("the observed server is not marked")
	}

	// A rejected request has no transport at all.
	reject := base
	reject.DNS = &controlapi.ExplainDNS{QName: "1.0.0.127.in-addr.arpa", QType: "PTR"}
	res, err = c.Explain(reject)
	if err != nil {
		t.Fatalf("Explain(reject): %v", err)
	}
	if res.DNS.Verdict != "reject" || res.DNS.Transport != nil {
		t.Fatalf("decision = %+v, want reject without transport", res.DNS)
	}
}

// TestExplainDNSLookupValidation pins the lookup-only input checks.
func TestExplainDNSLookupValidation(t *testing.T) {
	c := explainPlaneWithDNS(t)
	_, err := c.Explain(controlapi.ExplainRequest{
		Kind: "dns-lookup",
		DNS:  &controlapi.ExplainDNS{QName: "a.example", ObservedServer: "not-an-address"},
	})
	if err == nil || !strings.Contains(err.Error(), "dns.observed_server") {
		t.Fatalf("error = %v, want it to reject the observed server", err)
	}
}

// TestExplainDNSLookupTransportProtocol pins that the transport stage evaluates
// the traffic routing for the protocol the DNS query used: a tcp-only rule must
// not apply to a udp query, and vice versa.
func TestExplainDNSLookupTransportProtocol(t *testing.T) {
	c := explainPlane(t, `
routing {
    l4proto(udp) -> proxy
    fallback: direct
}
`, []string{"l4proto(udp) -> proxy"}, "direct", "direct", "block", "proxy")
	d := mustDNS(t, dnsExplainConfig)
	for i := uint8(0); i < 2; i++ {
		if _, err := d.GetUpstream(consts.DnsRequestOutboundIndex(i)); err != nil {
			t.Fatalf("GetUpstream(%d): %v", i, err)
		}
	}
	c.dnsController.Store(&DnsController{routing: d})

	base := controlapi.ExplainRequest{
		Kind:    "dns-lookup",
		Context: controlapi.ExplainContext{MAC: "84:2f:57:96:08:94", SourceIP: "192.168.16.5"},
		DNS:     &controlapi.ExplainDNS{QName: "www.cn.example", QType: "A"},
	}
	udpRes, err := c.Explain(base)
	if err != nil {
		t.Fatalf("Explain(udp): %v", err)
	}
	if got := udpRes.DNS.Transport.Members[0].Outbound; got != "proxy" {
		t.Fatalf("udp transport outbound = %q, want proxy (l4proto(udp) rule)", got)
	}

	tcp := base
	tcp.DNS = &controlapi.ExplainDNS{QName: "www.cn.example", QType: "A", Protocol: "tcp"}
	tcpRes, err := c.Explain(tcp)
	if err != nil {
		t.Fatalf("Explain(tcp): %v", err)
	}
	if got := tcpRes.DNS.Transport.Members[0].Outbound; got != "direct" {
		t.Fatalf("tcp transport outbound = %q, want direct (udp rule must not apply)", got)
	}

	bad := base
	bad.DNS = &controlapi.ExplainDNS{QName: "www.cn.example", Protocol: "icmp"}
	if _, err := c.Explain(bad); err == nil || !strings.Contains(err.Error(), "dns.protocol") {
		t.Fatalf("error = %v, want it to reject the protocol", err)
	}
}

// TestExplainStaticUpstreamTransport pins that a static entry is reported as
// such: its answer is generated in process, so there is no outbound or dialer
// to explain and saying "not resolved yet" would be wrong.
func TestExplainStaticUpstreamTransport(t *testing.T) {
	d := mustDNS(t, `
dns {
  upstream {
    cn_dns: 'udp://223.5.5.5:53'
  }
  static {
    nas {
      a: '192.168.16.42'
    }
  }
  routing {
    request {
      qname(suffix: nas.lan) -> static(nas)
      fallback: cn_dns
    }
    response {
      fallback: accept
    }
  }
}
`)
	c := &ControlPlane{}
	c.dnsController.Store(&DnsController{routing: d})
	res, err := c.Explain(controlapi.ExplainRequest{
		Kind: "dns-lookup",
		DNS:  &controlapi.ExplainDNS{QName: "x.nas.lan", QType: "A"},
	})
	if err != nil {
		t.Fatalf("Explain: %v", err)
	}
	if res.DNS.Verdict != "upstream" || res.DNS.Upstream != "nas" {
		t.Fatalf("decision = %+v, want the static entry", res.DNS)
	}
	if res.DNS.Transport == nil || len(res.DNS.Transport.Members) != 1 {
		t.Fatalf("transport = %+v, want one member", res.DNS.Transport)
	}
	member := res.DNS.Transport.Members[0]
	if member.Verdict != "static" || member.Note == nil || member.Note.Code != "STATIC_ANSWER" {
		t.Fatalf("member = %+v, want the static answer explained by code", member)
	}
}

// TestExplainStaticWinnerDoesNotInferReroute pins that an observed server never
// turns into a reroute claim when the chosen upstream is a static entry: the
// static answer is generated in process, so a forwarded query for the same name
// was not "re-routed from" it (and the log line of a static answer used to
// carry a recycled upstream address, which is how this was first reported).
func TestExplainStaticWinnerDoesNotInferReroute(t *testing.T) {
	d := mustDNS(t, `
dns {
  upstream {
    cn_dns: 'udp://223.5.5.5:53'
  }
  static {
    nas {
      a: '192.168.16.42'
    }
  }
  routing {
    request {
      qname(suffix: nas.lan) -> static(nas)
      fallback: cn_dns
    }
    response {
      fallback: accept
    }
  }
}
`)
	if _, err := d.GetUpstream(consts.DnsRequestOutboundIndex(0)); err != nil { // cn_dns
		t.Fatalf("GetUpstream: %v", err)
	}
	c := &ControlPlane{}
	c.dnsController.Store(&DnsController{routing: d})
	res, err := c.Explain(controlapi.ExplainRequest{
		Kind: "dns-lookup",
		DNS:  &controlapi.ExplainDNS{QName: "x.nas.lan", QType: "A", ObservedServer: "223.5.5.5:53"},
	})
	if err != nil {
		t.Fatalf("Explain: %v", err)
	}
	if res.DNS.Upstream != "nas" {
		t.Fatalf("upstream = %q, want nas", res.DNS.Upstream)
	}
	if res.DNS.Reroute != nil {
		t.Fatalf("reroute = %+v, want none for a static winner", res.DNS.Reroute)
	}
	if !hasNote(res.Notes, "OBSERVED_NOT_COMPARED") {
		t.Fatalf("notes = %v, want the observed_not_compared note", res.Notes)
	}
}

// TestChooseBestDnsDialerStaticEntry pins what a static answer leaves in the
// pooled dial argument: no target (nothing is dialed) and the entry name, which
// is what the log line reports instead of an address. The previous values must
// not survive, or a forwarded query would be labelled with them.
func TestChooseBestDnsDialerStaticEntry(t *testing.T) {
	c := &ControlPlane{}
	c.outbounds.Store(testOutboundTable([]*outbound.DialerGroup{{
		Name:    "direct",
		Dialers: []*dialer.Dialer{{}},
	}}))
	out := &dialArgument{
		Target:      netip.MustParseAddrPort("1.1.1.1:53"),
		staticEntry: "stale",
	}
	static := &dns.Upstream{Scheme: dns.UpstreamScheme_Static, Hostname: "nas"}
	if err := c.chooseBestDnsDialer(nil, static, out); err != nil {
		t.Fatalf("chooseBestDnsDialer: %v", err)
	}
	if out.staticEntry != "nas" {
		t.Fatalf("staticEntry = %q, want nas", out.staticEntry)
	}
	if out.Target.IsValid() {
		t.Fatalf("target = %v, want zero for a static answer", out.Target)
	}
}

// hasNote reports whether the explanation carries a note with that code.
func hasNote(notes []controlapi.ExplainNote, code string) bool {
	for _, n := range notes {
		if n.Code == code {
			return true
		}
	}
	return false
}
