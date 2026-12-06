// SPDX-License-Identifier: AGPL-3.0-only

package controlapi

// ExplainSchemaVersion is the wire version of /api/explain. Bump it whenever a
// field changes meaning, so a panel that renders the step tree can refuse a
// response it does not understand instead of showing a wrong explanation.
const ExplainSchemaVersion = 1

// ExplainRequest asks why a (possibly hypothetical) flow would take the path it
// takes. The caller supplies the inputs it already has -- the connection table
// has source, MAC, destination and domain for a live flow -- and everything it
// leaves empty is reported back as unknown rather than silently defaulted.
type ExplainRequest struct {
	Context ExplainContext `json:"context"`
	Flow    ExplainFlow    `json:"flow"`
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
	Rule       int                `json:"rule"`
	Expression string             `json:"expression"`
	Outbound   string             `json:"outbound,omitempty"`
	Matched    bool               `json:"matched"`
	Fallback   bool               `json:"fallback,omitempty"`
	Conditions []ExplainCondition `json:"conditions,omitempty"`
}

// ExplainResult is the answer. Generation lets a panel detect that a reload
// happened between the connection it shows and this explanation.
type ExplainResult struct {
	Schema     int             `json:"schema"`
	Generation uint32          `json:"generation"`
	Context    []ExplainField  `json:"context"`
	Decision   ExplainDecision `json:"decision"`
	Steps      []ExplainStep   `json:"steps"`
	Notes      []string        `json:"notes,omitempty"`
}
