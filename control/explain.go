// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"strings"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/config"
	"github.com/daeuniverse/dae/internal/controlapi"
	"github.com/daeuniverse/dae/pkg/config_parser"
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
		texts[i] = renderRule(rule)
	}
	fb := ""
	if f := config.FunctionOrStringToFunction(fallback); f != nil {
		fb = f.String(false, false, true)
	}
	return texts, fb
}

// renderRule renders a rule for the endpoint: parameters are shown, but each
// function's list is capped at Function.String's limit with a trailing "...".
// The cap matters after the loader expands datasets -- a single
// `dip(geoip:cn) -> direct` becomes thousands of CIDRs and would otherwise put
// kilobytes of text into every step of every response.
func renderRule(rule *config_parser.RoutingRule) string {
	var b strings.Builder
	for i, f := range rule.AndFunctions {
		if i > 0 {
			b.WriteString(" && ")
		}
		b.WriteString(f.String(false, false, false))
	}
	b.WriteString(" -> ")
	b.WriteString(rule.Outbound.String(false, false, true))
	return b.String()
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

// Explain evaluates the live routing matcher for a described flow. It is
// read-only: the matcher is consulted the same way the dial path consults it,
// but no dial, cache write, health report or kernel map is touched.
func (c *ControlPlane) Explain(req controlapi.ExplainRequest) (controlapi.ExplainResult, error) {
	res := controlapi.ExplainResult{Schema: controlapi.ExplainSchemaVersion}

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
	res.Decision = controlapi.ExplainDecision{
		Outbound: c.outboundName(outbound),
		Mark:     mark,
		Must:     must,
	}
	res.Decision.Verdict = explainVerdict(outbound)
	if effective, to, ok := c.effectiveOutbound(outbound); ok {
		res.Decision.EffectiveOutbound = effective
		// A redirect can change what the flow really does (proxy -> direct or
		// proxy -> block), so the verdict follows the effective target.
		res.Decision.Verdict = explainVerdict(to)
	}
	res.Steps = explainSteps(steps, ruleTexts, fallbackText, c)
	if len(res.Steps) > 0 {
		last := res.Steps[len(res.Steps)-1]
		res.Decision.Rule = &controlapi.ExplainRuleRef{
			Index:    last.Rule,
			Text:     last.Expression,
			Fallback: last.Fallback,
		}
	}

	if domain == "" {
		res.Notes = append(res.Notes,
			"no domain evidence: domain rules could not match, so this flow is explained by IP/port/interface rules")
	}
	if res.Decision.EffectiveOutbound != "" {
		res.Notes = append(res.Notes,
			fmt.Sprintf("a runtime redirect (outbound %s -> %s) applies on top of the matched rule",
				res.Decision.Outbound, res.Decision.EffectiveOutbound))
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
