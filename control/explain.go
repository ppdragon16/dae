// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/dns"
	"github.com/daeuniverse/dae/config"
	"github.com/daeuniverse/dae/internal/controlapi"
	"github.com/daeuniverse/dae/pkg/config_parser"
	dnsmessage "github.com/miekg/dns"
)

// routingTexts renders the routing rules and the fallback into the form the
// explain endpoint reports. The matcher frees the rule AST after building to
// save memory, so the texts are captured here at build time.
//
// The parameters are rendered, not replaced by "[n = 4]": answering "which rule
// matched" is useless when the rule hides the very MAC, domain or IP that made
// it match. Function.String still truncates a list at five values, which bounds
// the payload for a rule with hundreds of addresses.
func routingTexts(rules []*config_parser.RoutingRule, fallback config.FunctionOrString) ([]string, string) {
	texts := make([]string, len(rules))
	for i, rule := range rules {
		texts[i] = rule.DisplayString()
	}
	fb := ""
	if f := config.FunctionOrStringToFunction(fallback); f != nil {
		fb = f.String(false, false, true)
	}
	return texts, fb
}

// publishRoutingSnapshot stores what the explain endpoint needs to describe the
// matcher that is about to become live. It must be called together with the
// matcher swap so a rule text can never be paired with a decision from a
// different generation.
func (c *ControlPlane) publishRoutingSnapshot(rules []*config_parser.RoutingRule, fallback config.FunctionOrString) {
	texts, fb := routingTexts(rules, fallback)
	c.publishRoutingTexts(texts, fb)
}

// publishRoutingTexts is publishRoutingSnapshot for callers that already
// rendered the rules (the initial build renders before the plane exists).
func (c *ControlPlane) publishRoutingTexts(texts []string, fallbackText string) {
	c.routingRuleTexts.Store(&texts)
	c.routingFallbackText.Store(&fallbackText)
	c.routingGeneration.Add(1)
}

// Explain answers a routing question by kind: the traffic routing table, the
// DNS request routing, or the DNS response routing. All three are read-only:
// the matchers are consulted the same way their live callers consult them, but
// no dial, cache write, health report or kernel map is touched.
func (c *ControlPlane) Explain(req controlapi.ExplainRequest) (controlapi.ExplainResult, error) {
	switch kind := strings.ToLower(strings.TrimSpace(req.Kind)); kind {
	case "", "traffic":
		return c.explainTraffic(req)
	case "dns-request":
		return c.explainDNSRequest(req)
	case "dns-response":
		return c.explainDNSResponse(req)
	default:
		return controlapi.ExplainResult{}, fmt.Errorf(
			"kind must be traffic, dns-request or dns-response, got %q", req.Kind)
	}
}

// explainTraffic answers "why does this flow take this outbound".
func (c *ControlPlane) explainTraffic(req controlapi.ExplainRequest) (controlapi.ExplainResult, error) {
	res := controlapi.ExplainResult{Schema: controlapi.ExplainSchemaVersion, Kind: "traffic"}

	// DNS cache lookups (domain -> IP) and the matcher snapshot are both read
	// under their own guards; nothing below mutates plane state.
	fields := make([]controlapi.ExplainField, 0, 8)
	addField := func(name, value, source string) {
		fields = append(fields, controlapi.ExplainField{Name: name, Value: value, Source: source})
	}

	// Destination.
	dstPort := req.Flow.Destination.Port
	if dstPort <= 0 || dstPort > 65535 {
		return res, fmt.Errorf("flow.destination.port must be 1-65535, got %d", dstPort)
	}
	dstAddr, err := c.explainDestination(req)
	if err != nil {
		return res, err
	}
	addField("destination.ip", dstAddr.String(), "request")
	addField("destination.port", fmt.Sprint(dstPort), "request")

	// Protocol.
	l4proto := consts.L4ProtoType_TCP
	switch strings.ToLower(req.Flow.Protocol) {
	case "", "tcp":
	case "udp":
		l4proto = consts.L4ProtoType_UDP
	default:
		return res, fmt.Errorf("flow.protocol must be tcp or udp, got %q", req.Flow.Protocol)
	}
	addField("l4proto", l4ProtoText(uint8(l4proto)), "request")

	// Client side.
	var srcAddr netip.Addr
	srcPort := 0
	if req.Context.SourceIP != "" {
		srcAddr, err = netip.ParseAddr(req.Context.SourceIP)
		if err != nil {
			return res, fmt.Errorf("context.source_ip: %w", err)
		}
		addField("source.ip", srcAddr.String(), "request")
	} else {
		addField("source.ip", "", "unknown")
	}
	if req.Context.SourcePort != nil {
		srcPort = *req.Context.SourcePort
		if srcPort <= 0 || srcPort > 65535 {
			return res, fmt.Errorf("context.source_port must be 1-65535, got %d", srcPort)
		}
		addField("source.port", fmt.Sprint(srcPort), "request")
	} else {
		addField("source.port", "", "unknown")
	}

	var bMac [16]byte
	if req.Context.MAC != "" {
		hw, err := net.ParseMAC(req.Context.MAC)
		if err != nil {
			return res, fmt.Errorf("context.mac: %w", err)
		}
		if len(hw) > 6 {
			// The datapath carries a 6-byte MAC at the tail of the 16-byte slot.
			hw = hw[len(hw)-6:]
		}
		copy(bMac[10:], hw)
		addField("mac", req.Context.MAC, "request")
	} else {
		addField("mac", "", "unknown")
	}

	var ifindex uint32
	if req.Context.IfIndex != nil {
		ifindex = *req.Context.IfIndex
		addField("ifindex", fmt.Sprint(ifindex), "request")
	} else {
		addField("ifindex", "", "unknown")
	}

	var dscp uint8
	if req.Context.DSCP != nil {
		if *req.Context.DSCP < 0 || *req.Context.DSCP > 63 {
			return res, fmt.Errorf("context.dscp must be 0-63, got %d", *req.Context.DSCP)
		}
		dscp = uint8(*req.Context.DSCP)
		addField("dscp", fmt.Sprint(dscp), "request")
	} else {
		addField("dscp", "", "unknown")
	}

	var pname [16]uint8
	if req.Context.ProcessName != "" {
		if len(req.Context.ProcessName) > len(pname) {
			return res, fmt.Errorf("context.process_name is longer than %d bytes", len(pname))
		}
		copy(pname[:], req.Context.ProcessName)
		addField("process_name", req.Context.ProcessName, "request")
	} else {
		addField("process_name", "", "unknown")
	}

	domain := req.Flow.Domain
	if domain != "" {
		addField("domain", domain, "request")
	} else {
		addField("domain", "", "unknown")
	}

	// Evaluate. The matcher pointer is swapped by updateRouting under this
	// mutex, so reading it here cannot race with a reload.
	c.muUpdateRouting.Lock()
	matcher := c.routingMatcher
	var ruleTexts []string
	if texts := c.routingRuleTexts.Load(); texts != nil {
		ruleTexts = *texts
	}
	fallbackText := ""
	if fb := c.routingFallbackText.Load(); fb != nil {
		fallbackText = *fb
	}
	generation := c.routingGeneration.Load()
	c.muUpdateRouting.Unlock()

	if matcher == nil {
		return res, fmt.Errorf("routing is not available")
	}
	res.Generation = generation

	outbound, mark, must, steps, err := matcher.MatchExplain(
		srcAddr.As16(),
		dstAddr.As16(),
		uint16(srcPort),
		uint16(dstPort),
		consts.IpVersionFromAddr(dstAddr),
		l4proto,
		domain,
		pname,
		ifindex,
		dscp,
		bMac,
	)
	if err != nil {
		return res, fmt.Errorf("routing matcher: %w", err)
	}

	res.Context = fields
	decision := &controlapi.ExplainDecision{
		Outbound: c.outboundName(outbound),
		Mark:     mark,
		Must:     must,
	}
	res.Decision = decision
	decision.Verdict = explainVerdict(outbound)
	if effective, to, ok := c.effectiveOutbound(outbound); ok {
		decision.EffectiveOutbound = effective
		// A redirect can change what the flow really does (proxy -> direct or
		// proxy -> block), so the verdict follows the effective target.
		decision.Verdict = explainVerdict(to)
	}
	res.Steps = explainSteps(steps, ruleTexts, fallbackText, c)
	if len(res.Steps) > 0 {
		last := res.Steps[len(res.Steps)-1]
		decision.Rule = &controlapi.ExplainRuleRef{
			Index:    last.Rule,
			Text:     last.Expression,
			Fallback: last.Fallback,
		}
	}

	if domain == "" {
		res.Notes = append(res.Notes,
			"no domain evidence: domain rules could not match, so this flow is explained by IP/port/interface rules")
	}
	if decision.EffectiveOutbound != "" {
		res.Notes = append(res.Notes,
			fmt.Sprintf("a runtime redirect (outbound %s -> %s) applies on top of the matched rule",
				decision.Outbound, decision.EffectiveOutbound))
	}
	return res, nil
}

// explainDestination parses the destination address. An IP is required: the
// routing rules are full of address matches (dip(), ip(), geoip datasets), and
// evaluating them with a guessed address would produce a confident wrong
// answer. Resolving a domain is the caller's job -- the connection table always
// has the address, and a caller that only knows a domain can resolve it before
// asking; this endpoint does not send DNS queries.
func (c *ControlPlane) explainDestination(req controlapi.ExplainRequest) (netip.Addr, error) {
	ip := req.Flow.Destination.IP
	if ip == "" {
		if req.Flow.Domain != "" {
			return netip.Addr{}, fmt.Errorf(
				"flow.destination.ip is required: resolve %q first (this endpoint does not send DNS queries)", req.Flow.Domain)
		}
		return netip.Addr{}, fmt.Errorf("flow.destination.ip is required")
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("flow.destination.ip: %w", err)
	}
	return addr, nil
}

// outboundName renders a reserved or user-defined outbound index.
func (c *ControlPlane) outboundName(idx consts.OutboundIndex) string {
	if int(idx) < len(c.outbounds) && idx >= consts.OutboundUserDefinedMin {
		return c.outbounds[idx].Name
	}
	return idx.String()
}

// effectiveOutbound applies the runtime redirect map, reporting the target name
// and index so the caller can explain the difference.
func (c *ControlPlane) effectiveOutbound(idx consts.OutboundIndex) (string, consts.OutboundIndex, bool) {
	c.muOutboundRedirects.RLock()
	to, exists := c.outboundRedirects[idx]
	c.muOutboundRedirects.RUnlock()
	if !exists || to == idx {
		return "", 0, false
	}
	return c.outboundName(to), to, true
}

// explainVerdict maps the matched outbound onto what the datapath does with the
// flow.
func explainVerdict(outbound consts.OutboundIndex) string {
	switch outbound {
	case consts.OutboundDirect:
		return "kernel_direct"
	case consts.OutboundBlock:
		return "drop"
	default:
		// A user-defined outbound, or a group redirect target: the flow goes to
		// the control plane and is dialed there.
		return "userspace"
	}
}

// explainSteps groups the match-set trace into one step per rule. Steps are
// ordered as the matcher evaluated them, so the panel can render them top to
// bottom and highlight the last one.
func explainSteps(steps []MatchStep, ruleTexts []string, fallbackText string, c *ControlPlane) []controlapi.ExplainStep {
	var out []controlapi.ExplainStep
	var conditions []controlapi.ExplainCondition
	for _, step := range steps {
		conditions = append(conditions, controlapi.ExplainCondition{
			Expression: matchSetExpression(step),
			Evaluated:  step.Evaluated,
			Hit:        step.Hit,
			Negated:    step.Not,
		})
		if !step.Tail {
			continue
		}
		// A tail closes the rule that the buffered match sets belong to.
		fallback := step.RuleIndex >= len(ruleTexts)
		out = append(out, controlapi.ExplainStep{
			Rule:       step.RuleIndex,
			Expression: explainRuleText(step.RuleIndex, fallback, ruleTexts, fallbackText),
			Outbound:   c.outboundName(consts.OutboundIndex(step.Outbound)),
			Matched:    step.RuleMatched,
			Fallback:   fallback,
			Conditions: conditions,
		})
		conditions = nil
	}
	return out
}

func explainRuleText(index int, fallback bool, ruleTexts []string, fallbackText string) string {
	if fallback || index >= len(ruleTexts) {
		if fallbackText == "" {
			return "fallback"
		}
		return "fallback -> " + fallbackText
	}
	return ruleTexts[index]
}

// matchSetExpression renders one compiled match set. The rule text already
// carries the real config expression; this is the per-condition detail, so it
// names the matcher and its value (a set id for the set-based matchers).
func matchSetExpression(step MatchStep) string {
	switch consts.MatchType(step.Type) {
	case consts.MatchType_DomainSet:
		return "domain_set(" + setIDText(step) + ")"
	case consts.MatchType_IpSet:
		return "ip_set(" + setIDText(step) + ")"
	case consts.MatchType_SourceIpSet:
		return "source_ip_set(" + setIDText(step) + ")"
	case consts.MatchType_Mac:
		return "mac_set(" + setIDText(step) + ")"
	case consts.MatchType_Port:
		start, end := ParsePortRange(step.Value[:])
		return "port(" + portRangeText(start, end) + ")"
	case consts.MatchType_SourcePort:
		start, end := ParsePortRange(step.Value[:])
		return "source_port(" + portRangeText(start, end) + ")"
	case consts.MatchType_L4Proto:
		return "l4proto(" + l4ProtoText(step.Value[:][0]) + ")"
	case consts.MatchType_IpVersion:
		return "ipversion(" + ipVersionText(step.Value[:][0]) + ")"
	case consts.MatchType_Dscp:
		return fmt.Sprintf("dscp(%d)", step.Value[:][0])
	case consts.MatchType_IfIndex:
		return fmt.Sprintf("ifindex(%d)", binary.LittleEndian.Uint32(step.Value[:]))
	case consts.MatchType_ProcessName:
		return "process_name(" + strings.TrimRight(string(step.Value[:]), "\x00") + ")"
	case consts.MatchType_Fallback:
		return "fallback"
	default:
		return fmt.Sprintf("match_type(%d)", step.Type)
	}
}

func setIDText(step MatchStep) string {
	return fmt.Sprintf("#%d", binary.LittleEndian.Uint16(step.Value[:]))
}

func portRangeText(start, end uint16) string {
	if start == end {
		return fmt.Sprint(start)
	}
	return fmt.Sprintf("%d-%d", start, end)
}

func l4ProtoText(v uint8) string {
	var parts []string
	if consts.L4ProtoType(v)&consts.L4ProtoType_TCP > 0 {
		parts = append(parts, "tcp")
	}
	if consts.L4ProtoType(v)&consts.L4ProtoType_UDP > 0 {
		parts = append(parts, "udp")
	}
	if len(parts) == 0 {
		return fmt.Sprint(v)
	}
	return strings.Join(parts, "|")
}

func ipVersionText(v uint8) string {
	var parts []string
	if consts.IpVersionType(v)&consts.IpVersion_4 > 0 {
		parts = append(parts, "4")
	}
	if consts.IpVersionType(v)&consts.IpVersion_6 > 0 {
		parts = append(parts, "6")
	}
	if len(parts) == 0 {
		return fmt.Sprint(v)
	}
	return strings.Join(parts, "|")
}

// ---- DNS routing ----
//
// dae has two routing tables beyond the traffic one, and they answer different
// questions: dns.routing.request decides which upstream serves a query (or that
// it is rejected / resolved as-is), and dns.routing.response decides what to do
// with an answer (accept it, reject it, or ask another upstream). Both are
// explained here; neither is the traffic routing matcher, and mixing them would
// produce answers about the wrong table.

// dnsExplainInput is the parsed DNS side of an explain request.
type dnsExplainInput struct {
	qname          string
	qtype          uint16
	qtypeDefaulted bool
	mac            [6]byte
	srcIP          netip.Addr
	answers        []netip.Addr
	from           consts.DnsRequestOutboundIndex
	rcode          uint16
	fields         []controlapi.ExplainField
}

func (c *ControlPlane) dnsRouting() *dns.Dns {
	if c.dnsController == nil {
		return nil
	}
	return c.dnsController.routing
}

func (c *ControlPlane) explainDNSRequest(req controlapi.ExplainRequest) (controlapi.ExplainResult, error) {
	res := controlapi.ExplainResult{Schema: controlapi.ExplainSchemaVersion, Kind: "dns-request"}
	routing := c.dnsRouting()
	if routing == nil {
		return res, fmt.Errorf("DNS routing is not available")
	}
	in, err := c.parseDNSInput(req, false)
	if err != nil {
		return res, err
	}
	out, err := routing.ExplainRequest(in.qname, in.qtype, in.mac, in.srcIP)
	if err != nil {
		return res, err
	}
	res.Generation = out.Generation
	res.Context = in.fields
	res.DNS = dnsDecision(out)
	if in.qtypeDefaulted {
		res.Notes = append(res.Notes,
			"dns.qtype was omitted and treated as A; pass it to ask about another type")
	}
	switch out.Verdict {
	case "reject":
		res.Notes = append(res.Notes,
			"the query is rejected locally: no upstream is asked and the client gets an empty answer")
	case "asis":
		res.Notes = append(res.Notes,
			"the query is resolved as-is by the resolver the client chose, bypassing dns.upstream")
	}
	return res, nil
}

func (c *ControlPlane) explainDNSResponse(req controlapi.ExplainRequest) (controlapi.ExplainResult, error) {
	res := controlapi.ExplainResult{Schema: controlapi.ExplainSchemaVersion, Kind: "dns-response"}
	routing := c.dnsRouting()
	if routing == nil {
		return res, fmt.Errorf("DNS routing is not available")
	}
	in, err := c.parseDNSInput(req, true)
	if err != nil {
		return res, err
	}
	out, err := routing.ExplainResponse(in.qname, in.qtype, in.answers, in.from, in.mac, in.srcIP, in.rcode)
	if err != nil {
		return res, err
	}
	res.Generation = out.Generation
	res.Context = in.fields
	res.DNS = dnsDecision(out)
	if in.qtypeDefaulted {
		res.Notes = append(res.Notes,
			"dns.qtype was omitted and treated as A; pass it to ask about another type")
	}
	if !routing.HasResponseRules() {
		res.Notes = append(res.Notes,
			"dns.routing.response has no rules, so the fallback decided this answer")
	}
	switch out.Verdict {
	case "accept":
		res.Notes = append(res.Notes, "the answer is accepted and returned to the client")
	case "reject":
		res.Notes = append(res.Notes,
			"the answer is dropped; the client gets an empty response instead")
	case "reroute":
		res.Notes = append(res.Notes,
			fmt.Sprintf("the answer is not accepted; the query is asked again at upstream %q", out.Upstream))
	}
	return res, nil
}

// parseDNSInput validates and parses the DNS side of a request. The client
// identity (MAC, source address) is shared with the traffic kind, because
// dns.routing can match on it as well.
func (c *ControlPlane) parseDNSInput(req controlapi.ExplainRequest, needAnswer bool) (*dnsExplainInput, error) {
	if req.DNS == nil {
		return nil, fmt.Errorf("dns is required for kind %q", req.Kind)
	}
	qname := strings.TrimSuffix(strings.TrimSpace(req.DNS.QName), ".")
	if qname == "" {
		return nil, fmt.Errorf("dns.qname is required")
	}
	in := &dnsExplainInput{qname: qname, qtype: uint16(dnsmessage.TypeA)}
	in.fields = make([]controlapi.ExplainField, 0, 10)
	in.fields = append(in.fields,
		controlapi.ExplainField{Name: "dns.qname", Value: qname, Source: "request"},
		controlapi.ExplainField{Name: "dns.qtype", Value: "A", Source: "default"})
	if qt := strings.TrimSpace(req.DNS.QType); qt != "" {
		qtype, err := parseDNSQType(qt)
		if err != nil {
			return nil, err
		}
		in.qtype = qtype
		in.qtypeDefaulted = false
		in.fields[len(in.fields)-1] = controlapi.ExplainField{Name: "dns.qtype", Value: dnsQTypeText(in.qtype), Source: "request"}
	} else {
		in.qtypeDefaulted = true
	}

	if req.Context.MAC != "" {
		hw, err := net.ParseMAC(req.Context.MAC)
		if err != nil {
			return nil, fmt.Errorf("context.mac: %w", err)
		}
		if len(hw) >= 6 {
			hw = hw[len(hw)-6:]
		}
		copy(in.mac[:], hw)
		in.fields = append(in.fields, controlapi.ExplainField{Name: "client.mac", Value: req.Context.MAC, Source: "request"})
	} else {
		in.fields = append(in.fields, controlapi.ExplainField{Name: "client.mac", Source: "unknown"})
	}
	if req.Context.SourceIP != "" {
		addr, err := netip.ParseAddr(req.Context.SourceIP)
		if err != nil {
			return nil, fmt.Errorf("context.source_ip: %w", err)
		}
		in.srcIP = addr
		in.fields = append(in.fields, controlapi.ExplainField{Name: "client.source_ip", Value: addr.String(), Source: "request"})
	} else {
		in.fields = append(in.fields, controlapi.ExplainField{Name: "client.source_ip", Source: "unknown"})
	}

	if needAnswer {
		routing := c.dnsRouting()
		if strings.TrimSpace(req.DNS.FromUpstream) == "" {
			return nil, fmt.Errorf("dns.from_upstream is required: response rules match the upstream that answered")
		}
		from, ok := routing.UpstreamIndex(req.DNS.FromUpstream)
		if !ok {
			return nil, fmt.Errorf("dns.from_upstream %q is not a dns.upstream tag, a static entry or \"asis\"",
				req.DNS.FromUpstream)
		}
		in.from = from
		in.fields = append(in.fields, controlapi.ExplainField{Name: "dns.from_upstream", Value: req.DNS.FromUpstream, Source: "request"})

		in.answers = make([]netip.Addr, 0, len(req.DNS.Answers))
		var scratch [256]byte
		answersText := scratch[:0]
		for i, raw := range req.DNS.Answers {
			addr, err := netip.ParseAddr(strings.TrimSpace(raw))
			if err != nil {
				return nil, fmt.Errorf("dns.answers: %w", err)
			}
			in.answers = append(in.answers, addr)
			if i > 0 {
				answersText = append(answersText, ", "...)
			}
			answersText = addr.AppendTo(answersText)
		}
		source := "request"
		if len(in.answers) == 0 {
			source = "default"
		}
		in.fields = append(in.fields, controlapi.ExplainField{Name: "dns.answers", Value: string(answersText), Source: source})

		rcode, defaulted, err := parseDNSRCode(req.DNS.RCode)
		if err != nil {
			return nil, err
		}
		in.rcode = rcode
		rcodeSource := "request"
		if defaulted {
			rcodeSource = "default"
		}
		in.fields = append(in.fields, controlapi.ExplainField{Name: "dns.rcode", Value: dnsRcodeText(in.rcode), Source: rcodeSource})
	}
	return in, nil
}

// dnsQTypeText renders a qtype for the context table.
func dnsQTypeText(qtype uint16) string {
	if name, ok := dnsmessage.TypeToString[qtype]; ok {
		return strings.ToLower(name)
	}
	return strconv.Itoa(int(qtype))
}

func parseDNSQType(raw string) (uint16, error) {
	if t, ok := dnsmessage.StringToType[strings.ToUpper(raw)]; ok {
		return t, nil
	}
	if v, err := strconv.ParseUint(raw, 0, 16); err == nil {
		return uint16(v), nil
	}
	return 0, fmt.Errorf("dns.qtype %q is not a DNS type name or number", raw)
}

// parseDNSRCode accepts a number or a response-code name. The second return
// value reports that the caller omitted it (NOERROR).
//
// This runs on the explain path, so it parses the raw JSON token instead of
// going through encoding/json (which allocates a Number and reflection state
// per call), and it compares names without allocating.
func parseDNSRCode(raw json.RawMessage) (rcode uint16, defaulted bool, err error) {
	text := strings.TrimSpace(string(raw))
	if text == "" || text == "null" {
		return 0, true, nil
	}
	if v, err := strconv.ParseUint(text, 0, 16); err == nil {
		return uint16(v), false, nil
	}
	if len(text) >= 2 && text[0] == '"' && text[len(text)-1] == '"' {
		name := text[1 : len(text)-1]
		for n, r := range dnsmessage.StringToRcode {
			if strings.EqualFold(n, name) {
				return uint16(r), false, nil
			}
		}
		if v, err := strconv.ParseUint(name, 0, 16); err == nil {
			return uint16(v), false, nil
		}
		return 0, false, fmt.Errorf("dns.rcode %q is not a response-code name or number", name)
	}
	return 0, false, fmt.Errorf("dns.rcode must be a number or a response-code name")
}

func dnsRcodeText(rcode uint16) string {
	if name, ok := dnsmessage.RcodeToString[int(rcode)]; ok {
		return strings.ToLower(name) + " (" + strconv.Itoa(int(rcode)) + ")"
	}
	return strconv.Itoa(int(rcode))
}

// dnsDecision maps the DNS package's explanation onto the wire shape.
func dnsDecision(out *dns.DnsExplain) *controlapi.ExplainDNSDecision {
	d := &controlapi.ExplainDNSDecision{
		Verdict:      out.Verdict,
		Upstream:     out.Upstream,
		FromUpstream: out.FromUpstream,
	}
	if out.Rule != nil {
		d.Rule = &controlapi.ExplainRuleRef{
			Index:    out.Rule.Index,
			Text:     out.Rule.Text,
			Fallback: out.Rule.Fallback,
		}
	}
	d.Steps = make([]controlapi.ExplainStep, 0, len(out.Steps))
	for _, step := range out.Steps {
		conditions := make([]controlapi.ExplainCondition, 0, len(step.Conditions))
		for _, cond := range step.Conditions {
			conditions = append(conditions, controlapi.ExplainCondition{
				Expression: cond.Expression,
				Evaluated:  cond.Evaluated,
				Hit:        cond.Hit,
				Negated:    cond.Negated,
			})
		}
		d.Steps = append(d.Steps, controlapi.ExplainStep{
			Rule:       step.Rule,
			Expression: step.Expression,
			Upstream:   step.Upstream,
			Matched:    step.Matched,
			Fallback:   step.Fallback,
			Conditions: conditions,
		})
	}
	return d
}
