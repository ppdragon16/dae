// SPDX-License-Identifier: AGPL-3.0-only

package controlapi

import "encoding/json"

// ExplainSchemaVersion is the wire version of /api/explain. Bump it whenever a
// field changes meaning, so a panel that renders the step tree can refuse a
// response it does not understand instead of showing a wrong explanation.
const ExplainSchemaVersion = 1

// ExplainRequest asks why a (possibly hypothetical) flow would take the path it
// takes. The caller supplies the inputs it already has -- the connection table
// has source, MAC, destination and domain for a live flow -- and everything it
// leaves empty is reported back as unknown rather than silently defaulted.
type ExplainRequest struct {
	// Kind selects what is being explained:
	//   "" / "traffic"  - the traffic routing table (routing {}), the default
	//   "dns-request"   - which upstream serves a DNS query (dns.routing.request)
	//   "dns-response"  - what happens to an answer (dns.routing.response)
	Kind string `json:"kind,omitempty"`
	// Context and Flow describe a traffic flow (kind traffic).
	Context ExplainContext `json:"context"`
	Flow    ExplainFlow    `json:"flow"`
	// DNS describes a DNS query or answer (kind dns-request / dns-response).
	DNS *ExplainDNS `json:"dns,omitempty"`
}

// ExplainDNS is the DNS side of a query. The client identity (MAC and source
// address) comes from Context, because dns.routing can match on it too.
type ExplainDNS struct {
	// QName is the queried name. The trailing dot is optional and a different
	// case does not matter.
	QName string `json:"qname"`
	// QType is "A" (default), another type name, or its number.
	QType string `json:"qtype,omitempty"`
	// Answers are the addresses an upstream returned; only meaningful for
	// dns-response (an empty list is how an empty answer is explained).
	Answers []string `json:"answers,omitempty"`
	// FromUpstream names the upstream that answered (dns-response only).
	FromUpstream string `json:"from_upstream,omitempty"`
	// RCode is the response code, 0 (NOERROR) when omitted. A name such as
	// "NXDOMAIN" is accepted too.
	RCode json.RawMessage `json:"rcode,omitempty"`
}

// ExplainContext describes the client side and the ingress path. It mirrors the
// fields the datapath gets from eBPF routing results.
type ExplainContext struct {
	SourceIP   string  `json:"source_ip,omitempty"`
	SourcePort *int    `json:"source_port,omitempty"`
	MAC        string  `json:"mac,omitempty"`
	Interface  string  `json:"interface,omitempty"`
	IfIndex    *uint32 `json:"ifindex,omitempty"`
	// ProcessName is the origin process for host-originated flows (pname rules).
	ProcessName string `json:"process_name,omitempty"`
	DSCP        *int   `json:"dscp,omitempty"`
}

// ExplainFlow describes the destination and the protocol.
type ExplainFlow struct {
	// Protocol is "tcp" (default) or "udp".
	Protocol    string        `json:"protocol,omitempty"`
	Destination ExplainTarget `json:"destination"`
	// Domain is the domain evidence for the flow (a sniffed SNI/Host, or the
	// domain the caller already knows). Empty means "only the IP is known",
	// which is reported as a missing input because domain rules cannot match.
	Domain string `json:"domain,omitempty"`
}

// ExplainTarget is the destination. Both are required: the routing rules match
// on addresses, and the endpoint does not resolve a domain itself (it sends no
// DNS queries), so the caller supplies the address the flow would use.
type ExplainTarget struct {
	IP   string `json:"ip,omitempty"`
	Port int    `json:"port"`
}

// ExplainField reports one evaluated input and where its value came from, so a
// panel can say "not known" instead of pretending the caller supplied it.
type ExplainField struct {
	Name   string `json:"name"`
	Value  string `json:"value,omitempty"`
	Source string `json:"source"` // request or unknown
}

// ExplainRuleRef identifies the routing rule that decided the flow.
type ExplainRuleRef struct {
	// Index is the rule's position in the routing section, 0-based.
	Index int `json:"index"`
	// Text is the rule as the daemon parsed it.
	Text string `json:"text,omitempty"`
	// Fallback marks the routing section's `fallback:` line, which is not part
	// of the rule list.
	Fallback bool `json:"fallback,omitempty"`
}

// ExplainDecision is the outcome of the evaluation.
type ExplainDecision struct {
	// Verdict is one of:
	//   kernel_direct - the kernel already sends this flow straight out
	//   userspace     - the flow is handed to dae and dialed through Outbound
	//   drop          - the rule blocks the flow
	Verdict string `json:"verdict"`
	// Outbound is the outbound the matched rule names.
	Outbound string `json:"outbound"`
	// EffectiveOutbound is Outbound after the runtime redirect map
	// (/api/redirects), i.e. what the connection would really use. Empty when
	// no redirect applies.
	EffectiveOutbound string          `json:"effective_outbound,omitempty"`
	Mark              uint32          `json:"mark"`
	Must              bool            `json:"must"`
	Rule              *ExplainRuleRef `json:"rule,omitempty"`
}

// ExplainDNSDecision is the outcome of a DNS routing explanation.
type ExplainDNSDecision struct {
	// Verdict is the routing outcome: for a request "upstream", "reject" or
	// "asis"; for a response "accept", "reject" or "reroute".
	Verdict string `json:"verdict"`
	// Upstream is the resolved winner: an upstream tag, a static entry name, or
	// one of the verdict words.
	Upstream string `json:"upstream,omitempty"`
	// FromUpstream names the upstream whose answer was evaluated (dns-response).
	FromUpstream string `json:"from_upstream,omitempty"`
	// Rule is the deciding rule; Fallback on it is set when the fallback line
	// decided (there is still a rule entry then, carrying the fallback text).
	Rule  *ExplainRuleRef `json:"rule,omitempty"`
	Steps []ExplainStep   `json:"steps,omitempty"`
}

// ExplainCondition is one condition of a rule, with its raw predicate result.
type ExplainCondition struct {
	Expression string `json:"expression"`
	// Evaluated is false when an earlier condition already decided the rule.
	Evaluated bool `json:"evaluated"`
	// Hit is the predicate result before Negated is applied.
	Hit     bool `json:"hit"`
	Negated bool `json:"negated,omitempty"`
}

// ExplainStep is the evaluation of one routing rule (one config line). Steps
// are ordered as the matcher evaluated them; the last one is the match.
type ExplainStep struct {
	Rule       int    `json:"rule"`
	Expression string `json:"expression"`
	// Outbound is the traffic rule's target; Upstream is a DNS rule's target.
	Outbound   string             `json:"outbound,omitempty"`
	Upstream   string             `json:"upstream,omitempty"`
	Matched    bool               `json:"matched"`
	Fallback   bool               `json:"fallback,omitempty"`
	Conditions []ExplainCondition `json:"conditions,omitempty"`
}

// ExplainResult is the answer. Generation lets a panel detect that a reload
// happened between the connection it shows and this explanation.
type ExplainResult struct {
	Schema int `json:"schema"`
	// Kind echoes the request kind: "traffic", "dns-request" or "dns-response".
	Kind string `json:"kind"`
	// Generation counts rebuilds of the routing config that produced this
	// answer, so a caller can notice that the rule set changed.
	Generation uint32         `json:"generation"`
	Context    []ExplainField `json:"context"`
	// Decision is set for kind traffic.
	Decision *ExplainDecision `json:"decision,omitempty"`
	// Steps is the traffic match trace (Decision rules); DNS steps live under
	// DNS so the two cannot be confused.
	Steps []ExplainStep `json:"steps,omitempty"`
	// DNS is set for kind dns-request / dns-response.
	DNS   *ExplainDNSDecision `json:"dns,omitempty"`
	Notes []string            `json:"notes,omitempty"`
}
