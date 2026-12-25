/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"encoding/binary"
	"fmt"
	"sync/atomic"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/routing"
	"github.com/daeuniverse/dae/pkg/trie"
)

type RoutingMatcher struct {
	lpmMatcher    []*trie.Trie
	domainMatcher routing.DomainMatcher // All domain matchSets use one DomainMatcher.

	matches      []bpfMatchSet
	ifindexAtoms map[uint32]*atomic.Uint32
	cleanup      func()
}

// SetCleanup attaches a release hook (such as unregistering InterfaceManager
// ifname callbacks) invoked when this matcher is replaced or closed.
func (m *RoutingMatcher) SetCleanup(fn func()) {
	m.cleanup = fn
}

// Release frees shared interned structures held by the domain matcher and
// unregisters any associated link callbacks.
func (m *RoutingMatcher) Release() {
	if m.cleanup != nil {
		m.cleanup()
		m.cleanup = nil
	}
	if m.domainMatcher != nil {
		m.domainMatcher.Release()
	}
}

// Match is modified from kern/tproxy.c; please keep sync.
// MatchStep records the evaluation of one compiled match set, so the explain
// endpoint can show why a rule did or did not hit instead of only which
// outbound was chosen. A rule (one config line) is a run of match sets that
// ends at the one whose Outbound is a real outbound rather than a logical
// marker.
type MatchStep struct {
	// Index is the position in the compiled match-set list.
	Index int
	// Type is a consts.MatchType.
	Type uint8
	// Not is set for a negated function.
	Not bool
	// Evaluated is false when an earlier condition already decided the rule,
	// so this one was skipped.
	Evaluated bool
	// Hit is the raw predicate result (before Not is applied).
	Hit bool
	// Tail marks the last match set of a rule.
	Tail bool
	// RuleIndex is the config rule this match set belongs to; valid on Tail.
	RuleIndex int
	// RuleMatched is the rule's verdict; valid on Tail.
	RuleMatched bool
	// Outbound and Mark are the values carried by this match set.
	Outbound uint8
	Mark     uint32
	// Value is the match set's 16-byte payload: a set index for the set
	// matchers, a port range, a proto/version bitmask or a process name.
	Value [16]byte
}

func (m *RoutingMatcher) Match(
	sourceAddr [16]byte,
	destAddr [16]byte,
	sourcePort uint16,
	destPort uint16,
	ipVersion consts.IpVersionType,
	l4proto consts.L4ProtoType,
	domain string,
	processName [16]uint8,
	ifindex uint32,
	tos uint8,
	mac [16]byte,
) (outboundIndex consts.OutboundIndex, mark uint32, must bool, err error) {
	outboundIndex, mark, must, _, err = m.match(sourceAddr, destAddr, sourcePort, destPort,
		ipVersion, l4proto, domain, processName, ifindex, tos, mac, nil)
	return outboundIndex, mark, must, err
}

// MatchExplain is Match plus a per-match-set trace, used by the explain
// endpoint. The decision itself is identical: both go through match().
func (m *RoutingMatcher) MatchExplain(
	sourceAddr [16]byte,
	destAddr [16]byte,
	sourcePort uint16,
	destPort uint16,
	ipVersion consts.IpVersionType,
	l4proto consts.L4ProtoType,
	domain string,
	processName [16]uint8,
	ifindex uint32,
	tos uint8,
	mac [16]byte,
) (outboundIndex consts.OutboundIndex, mark uint32, must bool, steps []MatchStep, err error) {
	// Assign rather than return the call directly: the trace is filled through
	// &steps, and a direct return would overwrite it with match's empty slot.
	outboundIndex, mark, must, _, err = m.match(sourceAddr, destAddr, sourcePort, destPort,
		ipVersion, l4proto, domain, processName, ifindex, tos, mac, &steps)
	return outboundIndex, mark, must, steps, err
}

func (m *RoutingMatcher) match(
	sourceAddr [16]byte,
	destAddr [16]byte,
	sourcePort uint16,
	destPort uint16,
	ipVersion consts.IpVersionType,
	l4proto consts.L4ProtoType,
	domain string,
	processName [16]uint8,
	ifindex uint32,
	tos uint8,
	mac [16]byte,
	trace *[]MatchStep,
) (outboundIndex consts.OutboundIndex, mark uint32, must bool, _ []MatchStep, err error) {
	var bin128s [consts.MatchType_Mac + 1][16]byte
	bin128s[consts.MatchType_IpSet] = destAddr
	bin128s[consts.MatchType_SourceIpSet] = sourceAddr
	bin128s[consts.MatchType_Mac] = mac

	var domainMatchBitmap []uint32
	defer func() {
		if domainMatchBitmap != nil {
			common.RecycleDomainBitmap(domainMatchBitmap)
		}
	}()
	bitmapFetched := false

	goodSubrule := false
	badRule := false
	ruleIndex := -1
	for i, match := range m.matches {
		var step MatchStep
		if trace != nil {
			step = MatchStep{
				Index:    i,
				Type:     match.Type,
				Not:      match.Not,
				Outbound: match.Outbound,
				Mark:     match.Mark,
				Value:    match.Value,
			}
		}
		if badRule || goodSubrule {
			goto beforeNextLoop
		}
		if trace != nil {
			step.Evaluated = true
		}
		switch consts.MatchType(match.Type) {
		case consts.MatchType_IpSet, consts.MatchType_SourceIpSet, consts.MatchType_Mac:
			lpmIndex := binary.NativeEndian.Uint32(match.Value[:])
			m := m.lpmMatcher[lpmIndex]
			if m.HasPrefixAddr(bin128s[match.Type]) {
				goodSubrule = true
			}
		case consts.MatchType_DomainSet:
			if !bitmapFetched {
				domainMatchBitmap = common.ObtainDomainBitmap()
				m.domainMatcher.MatchDomainBitmapInplace(domain, domainMatchBitmap)
				bitmapFetched = true
			}
			if (domainMatchBitmap[i>>5] & (1 << (uint(i) & 31))) != 0 {
				goodSubrule = true
			}
		case consts.MatchType_Port:
			portStart, portEnd := ParsePortRange(match.Value[:])
			if destPort >= portStart &&
				destPort <= portEnd {
				goodSubrule = true
			}
		case consts.MatchType_SourcePort:
			portStart, portEnd := ParsePortRange(match.Value[:])
			if sourcePort >= portStart &&
				sourcePort <= portEnd {
				goodSubrule = true
			}
		case consts.MatchType_IpVersion:
			// Packed 1-byte enum stored at byte 0.
			if ipVersion&consts.IpVersionType(match.Value[0]) > 0 {
				goodSubrule = true
			}
		case consts.MatchType_L4Proto:
			// Packed 1-byte enum stored at byte 0.
			if l4proto&consts.L4ProtoType(match.Value[0]) > 0 {
				goodSubrule = true
			}
		case consts.MatchType_ProcessName:
			if processName[0] != 0 && match.Value == processName {
				goodSubrule = true
			}
		case consts.MatchType_IfIndex:
			expected := binary.NativeEndian.Uint32(match.Value[:])
			if a := m.ifindexAtoms[uint32(i)]; a != nil {
				expected = a.Load()
				if trace != nil {
					binary.NativeEndian.PutUint32(step.Value[:], expected)
				}
			}
			if ifindex != 0 && ifindex == expected {
				goodSubrule = true
			}
		case consts.MatchType_Dscp:
			if tos == match.Value[0] {
				goodSubrule = true
			}
		case consts.MatchType_Fallback:
			goodSubrule = true
		default:
			return 0, 0, false, nil, fmt.Errorf("unknown match type: %v", match.Type)
		}
	beforeNextLoop:
		if trace != nil {
			step.Hit = goodSubrule
		}
		outbound := consts.OutboundIndex(match.Outbound)
		if outbound != consts.OutboundLogicalOr {
			// This match_set reaches the end of subrule.
			// We are now at end of rule, or next match_set belongs to another
			// subrule.

			if goodSubrule == match.Not {
				// This subrule does not hit.
				badRule = true
			}

			// Reset goodSubrule.
			goodSubrule = false
		}

		if outbound&consts.OutboundLogicalMask !=
			consts.OutboundLogicalMask {
			// Tail of a rule (line).
			// Decide whether to hit.
			ruleIndex++
			if trace != nil {
				step.Tail = true
				step.RuleIndex = ruleIndex
				step.RuleMatched = !badRule
			}
			if !badRule {
				if outbound == consts.OutboundControlPlaneRouting {
					if trace != nil {
						*trace = append(*trace, step)
					}
					continue
				}
				if outbound == consts.OutboundMustRules {
					must = true
					if trace != nil {
						*trace = append(*trace, step)
					}
					continue
				}
				if must {
					match.Must = true
				}
				if trace != nil {
					*trace = append(*trace, step)
				}
				return outbound, match.Mark, match.Must, nil, nil
			}
			badRule = false
		}
		if trace != nil {
			*trace = append(*trace, step)
		}
	}
	return 0, 0, false, nil, fmt.Errorf("no match set hit")
}
