/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package dns

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/config"
	"github.com/daeuniverse/dae/pkg/config_parser"
	dnsmessage "github.com/miekg/dns"
)

// MatchStep records the evaluation of one compiled match set, so the explain
// endpoint can show why a DNS rule did or did not hit instead of only which
// upstream was chosen. The DNS matchers and the traffic one share the shape:
// a rule (one config line) is a run of match sets that ends at the one whose
// upstream is a real result rather than a logical marker.
type MatchStep struct {
	// Index is the position in the compiled match-set list; for a domain set it
	// is also the bitmap bit that identifies the set.
	Index int
	// Type is a consts.MatchType.
	Type consts.MatchType
	// Not is set for a negated function.
	Not bool
	// Evaluated is false when an earlier condition already decided the rule.
	Evaluated bool
	// Hit is the raw predicate result (before Not is applied).
	Hit bool
	// Tail marks the last match set of a rule.
	Tail bool
	// RuleIndex is the config rule this match set belongs to; valid on Tail.
	RuleIndex int
	// RuleMatched is the rule's verdict; valid on Tail.
	RuleMatched bool
	// Upstream is the value carried by this match set (an upstream index, or
	// reject/asis/accept depending on the matcher).
	Upstream uint8
	// Value is the compared value for the value-carrying types (qtype, rcode,
	// upstream, and the set index for mac/sip/ip).
	Value uint16
	// StaticName is set for a static() match set.
	StaticName string
}

// ExplainCondition is one condition of a DNS rule with its raw result.
type ExplainCondition struct {
	Expression string
	Evaluated  bool
	Hit        bool
	Negated    bool
}

// ExplainStep is the evaluation of one DNS rule (one config line).
type ExplainStep struct {
	Rule       int
	Expression string
	// Upstream is the upstream this rule's action resolves to.
	Upstream   string
	Matched    bool
	Fallback   bool
	Conditions []ExplainCondition
}

// ExplainRule identifies the rule that decided the query.
type ExplainRule struct {
	Index    int
	Text     string
	Fallback bool
}

// DnsExplain is the result of explaining one DNS routing decision.
type DnsExplain struct {
	// Kind is "dns-request" or "dns-response".
	Kind string
	// Verdict is the routing outcome: for a request "upstream", "reject" or
	// "asis"; for a response "accept", "reject" or "reroute".
	Verdict string
	// Upstream is the resolved name of the winner: an upstream tag, a static
	// entry name, or one of the verdict words above.
	Upstream string
	// UpstreamID is the winner's index, so a caller can chain another stage
	// (the response routing needs the upstream that answered).
	UpstreamID uint8
	// FromUpstream names the upstream whose answer was being evaluated; only
	// set for response routing.
	FromUpstream string
	// Rule is the deciding rule, nil when the fallback decided it (Fallback is
	// set on the rule then, and the text is the fallback line).
	Rule *ExplainRule
	// Steps is the full trace, one entry per rule.
	Steps []ExplainStep
	// Generation lets a caller notice that the DNS config was rebuilt.
	Generation uint32
}

// explainSnapshot is what the explain endpoint needs to describe the compiled
// DNS routing. It is published when the matchers are built, because the rule
// AST is not retained after that.
type explainSnapshot struct {
	requestRules     []string
	requestFallback  string
	responseRules    []string
	responseFallback string
	// names maps an upstream index to its config name (a dns.upstream tag or a
	// static entry name).
	names       []string
	nameToIndex map[string]uint8
	generation  uint32
}

// publishExplain renders the DNS rules and the index->name table for the explain
// endpoint. Called from New after both matchers are built.
func (s *Dns) publishExplain(request config.DnsRequestRouting, response config.DnsResponseRouting, upstreamName2Id map[string]uint8) {
	snap := &explainSnapshot{
		requestRules:     renderRules(request.Rules),
		responseRules:    renderRules(response.Rules),
		requestFallback:  renderFallback(request.Fallback),
		responseFallback: renderFallback(response.Fallback),
		names:            make([]string, 0, len(upstreamName2Id)),
		nameToIndex:      upstreamName2Id,
	}
	// Upstream indices are dense from zero, so a slice indexed by id is the
	// natural reverse of the name map.
	maxID := -1
	for _, id := range upstreamName2Id {
		if int(id) > maxID {
			maxID = int(id)
		}
	}
	snap.names = make([]string, maxID+1)
	for name, id := range upstreamName2Id {
		snap.names[id] = name
	}
	snap.generation = s.explainGeneration.Add(1)
	s.explain.Store(snap)
}

func renderRules(rules []*config_parser.RoutingRule) []string {
	out := make([]string, len(rules))
	for i, rule := range rules {
		out[i] = rule.DisplayString()
	}
	return out
}

func renderFallback(fallback config.FunctionOrString) string {
	if f := config.FunctionOrStringToFunction(fallback); f != nil {
		return "fallback -> " + f.String(false, false, true)
	}
	return ""
}

func (s *Dns) explainSnapshot() *explainSnapshot {
	return s.explain.Load()
}

// UpstreamIndex resolves an upstream name (a dns.upstream tag, a static entry
// name, or the reserved "asis") to the index the matchers use.
func (s *Dns) UpstreamIndex(name string) (consts.DnsRequestOutboundIndex, bool) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "asis", "as-is", "as_is":
		return consts.DnsRequestOutboundIndex_AsIs, true
	case "reject":
		return consts.DnsRequestOutboundIndex_Reject, true
	}
	snap := s.explainSnapshot()
	if snap == nil {
		return 0, false
	}
	id, ok := snap.nameToIndex[name]
	if !ok {
		return 0, false
	}
	return consts.DnsRequestOutboundIndex(id), true
}

// ExplainRequest explains which upstream would answer a DNS query, or that it
// would be rejected or resolved as-is. It is read-only: the matcher is evaluated
// the same way RequestSelect evaluates it, but no cache, health or counter is
// touched.
func (s *Dns) ExplainRequest(qname string, qtype uint16, srcMac [6]byte, srcIp netip.Addr) (*DnsExplain, error) {
	snap := s.explainSnapshot()
	if snap == nil {
		return nil, fmt.Errorf("DNS routing is not available")
	}
	index, steps, err := s.reqMatcher.MatchExplain(qname, qtype, srcMac, srcIp)
	if err != nil {
		return nil, fmt.Errorf("DNS request matcher: %w", err)
	}
	out := &DnsExplain{
		Kind:       "dns-request",
		Verdict:    "upstream",
		Upstream:   snap.name(true, uint8(index)),
		UpstreamID: uint8(index),
		Generation: snap.generation,
	}
	switch index {
	case consts.DnsRequestOutboundIndex_Reject:
		out.Verdict, out.Upstream = "reject", "reject"
	case consts.DnsRequestOutboundIndex_AsIs:
		out.Verdict, out.Upstream = "asis", "asis"
	}
	out.Rule, out.Steps = snap.render(true, steps, snap.requestRules, snap.requestFallback)
	return out, nil
}

// ExplainResponse explains what the response routing would do with an answer:
// accept it, reject it, or ask another upstream. from identifies the upstream
// that answered.
func (s *Dns) ExplainResponse(
	qname string, qtype uint16, ips []netip.Addr, from consts.DnsRequestOutboundIndex,
	srcMac [6]byte, srcIp netip.Addr, rcode uint16,
) (*DnsExplain, error) {
	snap := s.explainSnapshot()
	if snap == nil {
		return nil, fmt.Errorf("DNS routing is not available")
	}
	index, steps, err := s.respMatcher.MatchExplain(qname, qtype, ips, from, srcMac, srcIp, rcode)
	if err != nil {
		return nil, fmt.Errorf("DNS response matcher: %w", err)
	}
	out := &DnsExplain{
		Kind:         "dns-response",
		Verdict:      "reroute",
		Upstream:     snap.name(false, uint8(index)),
		UpstreamID:   uint8(index),
		FromUpstream: snap.name(true, uint8(from)),
		Generation:   snap.generation,
	}
	switch index {
	case consts.DnsResponseOutboundIndex_Accept:
		out.Verdict, out.Upstream = "accept", "accept"
	case consts.DnsResponseOutboundIndex_Reject:
		out.Verdict, out.Upstream = "reject", "reject"
	}
	out.Rule, out.Steps = snap.render(false, steps, snap.responseRules, snap.responseFallback)
	return out, nil
}

// name resolves an index to a name for display. request selects the request
// matcher's reserved values (0xFC is reject there and accept for responses).
func (snap *explainSnapshot) name(request bool, index uint8) string {
	if request {
		switch consts.DnsRequestOutboundIndex(index) {
		case consts.DnsRequestOutboundIndex_Reject:
			return "reject"
		case consts.DnsRequestOutboundIndex_AsIs:
			return "asis"
		}
	} else {
		switch consts.DnsResponseOutboundIndex(index) {
		case consts.DnsResponseOutboundIndex_Accept:
			return "accept"
		case consts.DnsResponseOutboundIndex_Reject:
			return "reject"
		}
	}
	if int(index) < len(snap.names) && snap.names[index] != "" {
		return snap.names[index]
	}
	return fmt.Sprintf("#%d", index)
}

// render groups the match-set trace into one step per rule and picks the
// deciding rule (the last one).
func (snap *explainSnapshot) render(request bool, steps []MatchStep, rules []string, fallback string) (*ExplainRule, []ExplainStep) {
	out := make([]ExplainStep, 0, len(steps))
	var conditions []ExplainCondition
	for _, step := range steps {
		conditions = append(conditions, ExplainCondition{
			Expression: snap.conditionText(request, step),
			Evaluated:  step.Evaluated,
			Hit:        step.Hit,
			Negated:    step.Not,
		})
		if !step.Tail {
			continue
		}
		isFallback := step.RuleIndex >= len(rules)
		out = append(out, ExplainStep{
			Rule:       step.RuleIndex,
			Expression: ruleText(step.RuleIndex, isFallback, rules, fallback),
			Upstream:   snap.name(request, step.Upstream),
			Matched:    step.RuleMatched,
			Fallback:   isFallback,
			Conditions: conditions,
		})
		conditions = nil
	}
	if len(out) == 0 {
		return nil, nil
	}
	last := out[len(out)-1]
	return &ExplainRule{Index: last.Rule, Text: last.Expression, Fallback: last.Fallback}, out
}

// ruleText returns the rendered rule line. The fallback text already carries its
// "fallback -> " prefix (rendered once at publish time).
func ruleText(index int, fallback bool, rules []string, fallbackText string) string {
	if fallback || index >= len(rules) {
		if fallbackText == "" {
			return "fallback"
		}
		return fallbackText
	}
	return rules[index]
}

// conditionText renders one compiled match set. The rule text carries the real
// config expression; this names the matcher and the set or value it used.
func (snap *explainSnapshot) conditionText(request bool, step MatchStep) string {
	switch step.Type {
	case consts.MatchType_DomainSet:
		// The bitmap bit is the match-set index, not the Value field.
		return fmt.Sprintf("qname_set(#%d)", step.Index)
	case consts.MatchType_QType:
		return "qtype(" + dnsTypeName(step.Value) + ")"
	case consts.MatchType_Mac:
		return fmt.Sprintf("mac_set(#%d)", step.Value)
	case consts.MatchType_SourceIpSet:
		return fmt.Sprintf("sip_set(#%d)", step.Value)
	case consts.MatchType_IpSet:
		return fmt.Sprintf("ip_set(#%d)", step.Value)
	case consts.MatchType_IpEmpty:
		return "ip_empty()"
	case consts.MatchType_RCode:
		return "rcode(" + dnsRcodeName(step.Value) + ")"
	case consts.MatchType_Upstream:
		return "upstream(" + snap.name(request, uint8(step.Value)) + ")"
	case consts.MatchType_Static:
		return "static(" + step.StaticName + ")"
	case consts.MatchType_Fallback:
		return "fallback"
	default:
		return fmt.Sprintf("match_type(%d)", step.Type)
	}
}

func dnsTypeName(t uint16) string {
	if name, ok := dnsmessage.TypeToString[t]; ok {
		return strings.ToLower(name)
	}
	return fmt.Sprintf("%d", t)
}

func dnsRcodeName(rcode uint16) string {
	if name, ok := dnsmessage.RcodeToString[int(rcode)]; ok {
		return strings.ToLower(name)
	}
	return fmt.Sprintf("%d", rcode)
}

// UpstreamServer is one concrete server an upstream sends queries to, as the
// explain endpoint reports it. A race group has one entry per member.
type UpstreamServer struct {
	// Name is the config tag the query is routed to: the group tag for a race
	// member, the upstream tag otherwise.
	Name string
	// Member is the race member's config tag; empty for a plain upstream.
	Member string
	// Hostname is the upstream's configured host, which is what the traffic
	// routing sees as the domain when dialing it.
	Hostname string
	// Addr is the dialed server, zero while the upstream has not been resolved
	// yet (a hostname upstream resolves on first use).
	Addr netip.AddrPort
	// ViaOutbound is the outbound index of a via() binding, or 0xFF when the
	// traffic routing decides how this server is reached.
	ViaOutbound uint8
	// Static is set for a static entry: the answer is generated in process and
	// no query is sent anywhere.
	Static bool
	// Label is the upstream's own label ("udp://1.1.1.1:53"), the same string a
	// log line prints, so a caller can match them.
	Label string
}

const viaUnbound uint8 = 0xFF

// ExplainUpstreamServers lists the servers the given upstream would be dialed
// as. It never triggers a resolution: an upstream the daemon has not dialed yet
// is reported without an address, because asking a question must not send a DNS
// query.
func (s *Dns) ExplainUpstreamServers(index uint8) []UpstreamServer {
	if int(index) >= len(s.upstream) {
		return nil
	}
	snap := s.explainSnapshot()
	groupTag := upstreamTagAt(snap, index)
	s.raceMu.RLock()
	g := s.raceGroups[index]
	var members []*Upstream
	if g != nil {
		members = g.Members
	}
	s.raceMu.RUnlock()
	if g != nil {
		if members == nil {
			// Not dialed yet: report the member tags without addresses.
			servers := make([]UpstreamServer, 0, len(g.Indices))
			for _, subIdx := range g.Indices {
				servers = append(servers, UpstreamServer{
					Name:        groupTag,
					Member:      upstreamTagAt(snap, subIdx),
					ViaOutbound: viaUnbound,
				})
			}
			return servers
		}
		servers := make([]UpstreamServer, 0, len(members))
		for _, member := range members {
			server := serverOf(member)
			server.Name = groupTag
			server.Member = s.upstreamTag(member, snap)
			servers = append(servers, server)
		}
		return servers
	}
	resolver := s.upstream[index]
	server := UpstreamServer{
		Name:        groupTag,
		Hostname:    resolver.Raw.Hostname(),
		Label:       resolver.Raw.String(),
		ViaOutbound: viaUnbound,
		// A static entry is never dialed, so it never initializes: its scheme is
		// the only clue that no query is sent anywhere.
		Static: resolver.Raw.Scheme == string(UpstreamScheme_Static),
	}
	if up := resolver.peekUpstream(); up != nil {
		server = serverOf(up)
		server.Name = groupTag
	}
	return []UpstreamServer{server}
}

func upstreamTagAt(snap *explainSnapshot, index uint8) string {
	if snap != nil && int(index) < len(snap.names) {
		return snap.names[index]
	}
	return fmt.Sprintf("#%d", index)
}

func serverOf(up *Upstream) UpstreamServer {
	server := UpstreamServer{
		Name:        up.Hostname,
		Hostname:    up.Hostname,
		Label:       up.Label,
		ViaOutbound: viaUnbound,
	}
	if uint8(up.Outbound) != viaUnbound {
		server.ViaOutbound = uint8(up.Outbound)
	}
	server.Static = up.Scheme == UpstreamScheme_Static
	switch {
	case up.Ip4.IsValid():
		server.Addr = netip.AddrPortFrom(up.Ip4, up.Port)
	case up.Ip6.IsValid():
		server.Addr = netip.AddrPortFrom(up.Ip6, up.Port)
	}
	return server
}

// upstreamTag resolves a resolver's config tag through the published snapshot.
func (s *Dns) upstreamTag(up *Upstream, snap *explainSnapshot) string {
	if snap == nil || up == nil {
		return ""
	}
	s.upstream2IndexMu.RLock()
	idx, ok := s.upstream2Index[up]
	s.upstream2IndexMu.RUnlock()
	if !ok || idx < 0 || idx >= len(snap.names) {
		return ""
	}
	return snap.names[idx]
}

// ExplainUpstreamsByServer finds the upstream (or race group) a dialed server
// belongs to. Groups are reported before plain upstreams, so a caller can tell
// "sent to 1.1.1.1" from "sent to cf_dns, a member of race_dns".
func (s *Dns) ExplainUpstreamsByServer(addrPort netip.AddrPort) []UpstreamServer {
	var out []UpstreamServer
	s.raceMu.RLock()
	groups := make([]uint8, 0, len(s.raceGroups))
	for idx := range s.raceGroups {
		groups = append(groups, idx)
	}
	s.raceMu.RUnlock()
	for _, idx := range groups {
		for _, server := range s.ExplainUpstreamServers(idx) {
			if server.Addr == addrPort {
				out = append(out, server)
			}
		}
	}
	snap := s.explainSnapshot()
	for i, resolver := range s.upstream {
		up := resolver.peekUpstream()
		if up == nil || up.RaceGroup != nil {
			continue
		}
		server := serverOf(up)
		if server.Addr != addrPort {
			continue
		}
		covered := false
		for _, prev := range out {
			if prev.Member != "" && prev.Member == s.upstreamTag(up, snap) {
				covered = true
				break
			}
		}
		if covered {
			continue
		}
		if snap != nil && i < len(snap.names) {
			server.Name = snap.names[i]
		}
		out = append(out, server)
	}
	return out
}
