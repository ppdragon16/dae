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
	// The fallback line is stored with its "fallback -> " prefix so an
	// explanation can return it as-is instead of concatenating per request.
	if fallbackText != "" {
		fallbackText = "fallback -> " + fallbackText
	}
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
	case "dns-lookup":
		return c.explainDNSLookup(req)
	default:
		return controlapi.ExplainResult{}, fmt.Errorf(
			"kind must be traffic, dns-request, dns-response or dns-lookup, got %q", req.Kind)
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
	matcher, ruleTexts, fallbackText, generation := c.routingSnapshot()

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

// explainRuleText returns the rendered rule line. The fallback text is rendered
// once when the snapshot is published (with its "fallback -> " prefix), so this
// does not allocate.
func explainRuleText(index int, fallback bool, ruleTexts []string, fallbackText string) string {
	if fallback || index >= len(ruleTexts) {
		if fallbackText == "" {
			return "fallback"
		}
		return fallbackText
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
	bMac           [16]byte // the client MAC in the datapath's 16-byte slot
	srcIP          netip.Addr
	sourcePort     uint16
	ifindex        uint32
	pname          [16]uint8
	dscp           uint8
	answers        []netip.Addr
	answersGiven   bool // the caller supplied dns.answers / dns.rcode
	from           consts.DnsRequestOutboundIndex
	rcode          uint16
	observed       netip.AddrPort     // server a log line showed the query went to
	dnsProto       consts.L4ProtoType // transport of the DNS query (udp by default)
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
	in, err := c.parseDNSInput(req, dnsModeRequest)
	if err != nil {
		return res, err
	}
	out, err := routing.ExplainRequest(in.qname, in.qtype, in.mac, in.srcIP)
	if err != nil {
		return res, err
	}
	res.Generation = out.Generation
	res.Context = in.fields
	decision := dnsDecision(out)
	if out.Verdict == "upstream" {
		servers := routing.ExplainUpstreamServers(out.UpstreamID)
		transport, err := c.dnsTransport(in, servers, out.Upstream, in.observed)
		if err != nil {
			return res, err
		}
		decision.Transport = transport
	}
	res.DNS = decision
	if in.qtypeDefaulted {
		res.Notes = append(res.Notes,
			"dns.qtype was omitted and treated as A; pass it to ask about another type")
	}
	if routing.HasResponseRules() {
		res.Notes = append(res.Notes,
			"this is the request stage only: dns.routing.response can accept the answer or re-query another upstream (use kind=dns-lookup to see that stage)")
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
	in, err := c.parseDNSInput(req, dnsModeResponse)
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
// DNS input modes: what a kind needs parsed from the request.
const (
	dnsModeRequest  = iota // qname/qtype/client only
	dnsModeResponse        // + from_upstream (required) + answers + rcode
	dnsModeLookup          // + answers/rcode when given + observed_server
)

func (c *ControlPlane) parseDNSInput(req controlapi.ExplainRequest, mode int) (*dnsExplainInput, error) {
	if req.DNS == nil {
		return nil, fmt.Errorf("dns is required for kind %q", req.Kind)
	}
	qname := strings.TrimSuffix(strings.TrimSpace(req.DNS.QName), ".")
	if qname == "" {
		return nil, fmt.Errorf("dns.qname is required")
	}
	in := &dnsExplainInput{qname: qname, qtype: uint16(dnsmessage.TypeA), dnsProto: consts.L4ProtoType_UDP}
	in.fields = make([]controlapi.ExplainField, 0, 16)
	switch proto := strings.ToLower(strings.TrimSpace(req.DNS.Protocol)); proto {
	case "", "udp", "udp4", "udp6":
		in.dnsProto = consts.L4ProtoType_UDP
	case "tcp", "tcp4", "tcp6":
		in.dnsProto = consts.L4ProtoType_TCP
	default:
		return nil, fmt.Errorf("dns.protocol must be udp or tcp, got %q", req.DNS.Protocol)
	}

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
		copy(in.bMac[10:], hw)
		in.fields = append(in.fields, controlapi.ExplainField{Name: "client.mac", Value: req.Context.MAC, Source: "request"})
	} else {
		in.fields = append(in.fields, controlapi.ExplainField{Name: "client.mac", Source: "unknown"})
	}
	if req.Context.SourcePort != nil {
		if *req.Context.SourcePort <= 0 || *req.Context.SourcePort > 65535 {
			return nil, fmt.Errorf("context.source_port must be 1-65535, got %d", *req.Context.SourcePort)
		}
		in.sourcePort = uint16(*req.Context.SourcePort)
		in.fields = append(in.fields, controlapi.ExplainField{Name: "client.source_port", Value: strconv.Itoa(*req.Context.SourcePort), Source: "request"})
	} else {
		in.fields = append(in.fields, controlapi.ExplainField{Name: "client.source_port", Source: "unknown"})
	}
	if req.Context.IfIndex != nil {
		in.ifindex = *req.Context.IfIndex
		in.fields = append(in.fields, controlapi.ExplainField{Name: "client.ifindex", Value: strconv.FormatUint(uint64(in.ifindex), 10), Source: "request"})
	} else {
		in.fields = append(in.fields, controlapi.ExplainField{Name: "client.ifindex", Source: "unknown"})
	}
	if req.Context.ProcessName != "" {
		if len(req.Context.ProcessName) > len(in.pname) {
			return nil, fmt.Errorf("context.process_name is longer than %d bytes", len(in.pname))
		}
		copy(in.pname[:], req.Context.ProcessName)
		in.fields = append(in.fields, controlapi.ExplainField{Name: "client.process_name", Value: req.Context.ProcessName, Source: "request"})
	} else {
		in.fields = append(in.fields, controlapi.ExplainField{Name: "client.process_name", Source: "unknown"})
	}
	if req.Context.DSCP != nil {
		if *req.Context.DSCP < 0 || *req.Context.DSCP > 63 {
			return nil, fmt.Errorf("context.dscp must be 0-63, got %d", *req.Context.DSCP)
		}
		in.dscp = uint8(*req.Context.DSCP)
		in.fields = append(in.fields, controlapi.ExplainField{Name: "client.dscp", Value: strconv.Itoa(int(in.dscp)), Source: "request"})
	} else {
		in.fields = append(in.fields, controlapi.ExplainField{Name: "client.dscp", Source: "unknown"})
	}
	in.fields = append(in.fields, controlapi.ExplainField{Name: "dns.protocol", Value: l4ProtoText(uint8(in.dnsProto)), Source: "request"})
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

	if mode == dnsModeResponse {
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
	}

	if mode == dnsModeResponse || req.DNS.Answers != nil || req.DNS.RCode != nil {
		in.answersGiven = true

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
	if strings.TrimSpace(req.DNS.ObservedServer) != "" {
		observed, err := parseObservedServer(req.DNS.ObservedServer)
		if err != nil {
			return nil, err
		}
		in.observed = observed
		in.fields = append(in.fields, controlapi.ExplainField{Name: "dns.observed_server", Value: observed.String(), Source: "request"})
	}
	return in, nil
}

// parseObservedServer parses the DNS server a log line named. A bare address is
// taken as port 53, which is what a resolver is.
func parseObservedServer(raw string) (netip.AddrPort, error) {
	text := strings.TrimSpace(raw)
	if addrPort, err := netip.ParseAddrPort(text); err == nil {
		return addrPort, nil
	}
	if addr, err := netip.ParseAddr(text); err == nil {
		return netip.AddrPortFrom(addr, 53), nil
	}
	return netip.AddrPort{}, fmt.Errorf("dns.observed_server %q is not an address[:port]", raw)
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

// routingSnapshot reads the live matcher and the texts published with it in one
// critical section, so a rule text can never be paired with a decision from a
// different generation.
func (c *ControlPlane) routingSnapshot() (*RoutingMatcher, []string, string, uint32) {
	c.muUpdateRouting.Lock()
	defer c.muUpdateRouting.Unlock()
	matcher := c.routingMatcher
	var ruleTexts []string
	if texts := c.routingRuleTexts.Load(); texts != nil {
		ruleTexts = *texts
	}
	fallbackText := ""
	if fb := c.routingFallbackText.Load(); fb != nil {
		fallbackText = *fb
	}
	return matcher, ruleTexts, fallbackText, c.routingGeneration.Load()
}

// explainDNSLookup explains the whole DNS lookup a query goes through, not one
// table at a time:
//
//  1. dns.routing.request picks the upstream for the query (or rejects it, or
//     leaves it to the client's own resolver);
//  2. if the caller supplied the answer, dns.routing.response judges it: it can
//     accept it, drop it, or ask another upstream -- that is the "upgrade" a
//     log line shows as `(upgrade from udp://223.5.5.5:53)`;
//  3. the chosen upstream is then dialed: through a via() binding, or through
//     the traffic routing -- which is where the outbound and dialer a log line
//     prints come from.
//
// A caller that only knows what a log line shows can pass observed_server: when
// it belongs to another upstream than the chain reached, the query was
// re-routed by the response rules, and that is reported as an assumed reroute
// (the rule itself needs the answer to be evaluated).
func (c *ControlPlane) explainDNSLookup(req controlapi.ExplainRequest) (controlapi.ExplainResult, error) {
	res := controlapi.ExplainResult{Schema: controlapi.ExplainSchemaVersion, Kind: "dns-lookup"}
	routing := c.dnsRouting()
	if routing == nil {
		return res, fmt.Errorf("DNS routing is not available")
	}
	in, err := c.parseDNSInput(req, dnsModeLookup)
	if err != nil {
		return res, err
	}
	reqOut, err := routing.ExplainRequest(in.qname, in.qtype, in.mac, in.srcIP)
	if err != nil {
		return res, err
	}
	stages := make([]controlapi.ExplainDNSStage, 0, 2)
	stages = append(stages, dnsStage("request", "", reqOut))
	last := reqOut

	// Stage 2 runs only when the answer is known; a lookup explain must not
	// pretend the response rules were evaluated.
	if in.answersGiven && reqOut.Verdict == "upstream" {
		respOut, err := routing.ExplainResponse(in.qname, in.qtype, in.answers,
			consts.DnsRequestOutboundIndex(reqOut.UpstreamID), in.mac, in.srcIP, in.rcode)
		if err != nil {
			return res, err
		}
		stages = append(stages, dnsStage("response", reqOut.Upstream, respOut))
		last = respOut
	}

	decision := dnsDecision(last)
	decision.Stages = stages

	// Which upstream do we describe the transport for? The one the chain
	// reached -- unless the caller saw the query going to a different server,
	// in which case the response routing re-queried it and that server's
	// upstream is the one really dialed.
	transportID := last.UpstreamID
	transportName := last.Upstream
	switch last.Verdict {
	case "accept", "reject":
		// No further query happens: the transport belongs to the upstream whose
		// answer was judged.
		transportID, transportName = reqOut.UpstreamID, reqOut.Upstream
	case "asis":
		transportID, transportName = 0, ""
	}
	// Enumerate the transport target's servers once: the observed-server check
	// and the transport table both need them.
	var transportServers []dns.UpstreamServer
	if transportName != "" {
		transportServers = routing.ExplainUpstreamServers(transportID)
	}
	// A reroute can only be *inferred* from the observed server when the chain's
	// own servers are known to compare against: a static entry answers in
	// process (no query is sent anywhere, and its log line has no server), and a
	// hostname upstream that was never dialed has no address yet. Claiming a
	// reroute in those cases would be a guess dressed as a finding.
	canInferReroute := len(transportServers) > 0
	for _, server := range transportServers {
		if server.Static {
			canInferReroute = false
			break
		}
	}
	if !canInferReroute && in.observed.IsValid() && transportName != "" {
		res.Notes = append(res.Notes, fmt.Sprintf(
			"the observed server %s was not compared against the chosen upstream %q: it answers in process or its address is not known yet",
			in.observed, transportName))
	}
	if in.observed.IsValid() && canInferReroute {
		observedUpstreams := routing.ExplainUpstreamsByServer(in.observed)
		switch {
		case len(observedUpstreams) == 0:
			res.Notes = append(res.Notes, fmt.Sprintf(
				"dns.observed_server %s belongs to no configured upstream (the query may have gone to an as-is resolver)",
				in.observed))
		case !dnsServersContain(transportServers, in.observed) && dnsServersResolved(transportServers):
			if len(observedUpstreams) > 1 {
				names := make([]string, 0, len(observedUpstreams))
				for _, up := range observedUpstreams {
					names = append(names, up.Name)
				}
				res.Notes = append(res.Notes, fmt.Sprintf(
					"dns.observed_server %s belongs to several upstreams (%s); the log line cannot say which one, so the first is reported",
					in.observed, strings.Join(names, ", ")))
			}
			decision.Reroute = &controlapi.ExplainDNSReroute{
				From:    transportName,
				To:      observedUpstreams[0].Name,
				Assumed: true,
				Note: "the query was sent to this server, so a dns.routing.response rule re-queried another upstream; " +
					"its answer-based conditions cannot be evaluated without the answer",
			}
			transportName = observedUpstreams[0].Name
			if id, ok := routing.UpstreamIndex(transportName); ok {
				transportID = uint8(id)
				transportServers = routing.ExplainUpstreamServers(transportID)
			}
		}
	}
	if transportName != "" {
		transport, err := c.dnsTransport(in, transportServers, transportName, in.observed)
		if err != nil {
			return res, err
		}
		decision.Transport = transport
	}

	res.Generation = reqOut.Generation
	res.Context = in.fields
	res.DNS = decision
	if !in.answersGiven {
		res.Notes = append(res.Notes,
			"the response routing was not evaluated: pass dns.answers (and dns.rcode) to see whether an answer is accepted or re-queried")
	}
	return res, nil
}

// dnsStage renders one chain stage.
func dnsStage(stage, from string, out *dns.DnsExplain) controlapi.ExplainDNSStage {
	decision := dnsDecision(out)
	return controlapi.ExplainDNSStage{
		Stage:        stage,
		Verdict:      out.Verdict,
		Upstream:     out.Upstream,
		FromUpstream: from,
		Rule:         decision.Rule,
		Steps:        decision.Steps,
	}
}

// dnsServersResolved reports whether at least one server of the upstream has an
// address, i.e. the upstream was dialed and can be compared to an observed one.
func dnsServersResolved(servers []dns.UpstreamServer) bool {
	for _, server := range servers {
		if server.Addr.IsValid() {
			return true
		}
	}
	return false
}

// dnsServersContain reports whether any of the upstream's servers is the address.
func dnsServersContain(servers []dns.UpstreamServer, addrPort netip.AddrPort) bool {
	for _, server := range servers {
		if server.Addr == addrPort {
			return true
		}
	}
	return false
}

// decidingRuleRef renders only the rule that decided a traffic evaluation, for
// cases that need the rule identity but not the whole step tree (the transport
// stage: one entry per upstream server, and the trace there can carry dozens of
// rules).
func decidingRuleRef(steps []MatchStep, ruleTexts []string, fallbackText string) *controlapi.ExplainRuleRef {
	for i := len(steps) - 1; i >= 0; i-- {
		step := steps[i]
		if !step.Tail || !step.RuleMatched {
			continue
		}
		fallback := step.RuleIndex >= len(ruleTexts)
		return &controlapi.ExplainRuleRef{
			Index:    step.RuleIndex,
			Text:     explainRuleText(step.RuleIndex, fallback, ruleTexts, fallbackText),
			Fallback: fallback,
		}
	}
	return nil
}

// dnsTransport explains the segment after routing: how the chosen upstream is
// dialed. A via() binding fixes the outbound; otherwise the traffic routing
// decides for the upstream's address -- the same decision the daemon makes when
// it sends the query, which is where a log line's outbound and dialer come from.
func (c *ControlPlane) dnsTransport(
	in *dnsExplainInput, servers []dns.UpstreamServer, upstreamName string, observed netip.AddrPort,
) (*controlapi.ExplainDNSTransport, error) {
	if len(servers) == 0 {
		return nil, nil
	}
	transport := &controlapi.ExplainDNSTransport{Upstream: upstreamName, Members: make([]controlapi.ExplainDNSTransportTarget, 0, len(servers))}
	for _, server := range servers {
		target := controlapi.ExplainDNSTransportTarget{
			Server:   serverDisplay(server),
			Member:   server.Member,
			Observed: observed.IsValid() && server.Addr == observed,
		}
		if server.Static {
			target.Verdict = "static"
			target.Note = "served from the static entry in process: no query is sent and no dialer is involved"
			transport.Members = append(transport.Members, target)
			continue
		}
		if server.ViaOutbound != 0xFF {
			idx := consts.OutboundIndex(server.ViaOutbound)
			target.Verdict = explainVerdict(idx)
			target.Outbound = c.outboundName(idx)
			if effective, to, ok := c.effectiveOutbound(idx); ok {
				target.EffectiveOutbound = effective
				target.Verdict = explainVerdict(to)
			}
			target.Note = "pinned by a via() binding: the traffic routing is not consulted"
			transport.Members = append(transport.Members, target)
			continue
		}
		if !server.Addr.IsValid() {
			target.Verdict = "unknown"
			target.Note = "the upstream's address is not resolved yet, so the traffic routing cannot be evaluated"
			transport.Members = append(transport.Members, target)
			continue
		}
		matcher, ruleTexts, fallbackText, _ := c.routingSnapshot()
		if matcher == nil {
			target.Verdict = "unknown"
			target.Note = "traffic routing is not available"
			transport.Members = append(transport.Members, target)
			continue
		}
		outbound, mark, must, steps, err := matcher.MatchExplain(
			in.srcIP.As16(),
			server.Addr.Addr().As16(),
			in.sourcePort,
			server.Addr.Port(),
			consts.IpVersionFromAddr(server.Addr.Addr()),
			in.dnsProto,
			server.Hostname,
			in.pname,
			in.ifindex,
			in.dscp,
			in.bMac,
		)
		if err != nil {
			return nil, fmt.Errorf("traffic routing for %s: %w", target.Server, err)
		}
		target.Verdict = explainVerdict(outbound)
		target.Outbound = c.outboundName(outbound)
		target.Mark = mark
		target.Must = must
		if effective, to, ok := c.effectiveOutbound(outbound); ok {
			target.EffectiveOutbound = effective
			target.Verdict = explainVerdict(to)
		}
		target.Rule = decidingRuleRef(steps, ruleTexts, fallbackText)
		transport.Members = append(transport.Members, target)
	}
	return transport, nil
}

func serverDisplay(server dns.UpstreamServer) string {
	if server.Addr.IsValid() {
		return server.Addr.String()
	}
	if server.Member != "" {
		return server.Member
	}
	return server.Name
}
