/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package dns

import (
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/routing"
	"github.com/daeuniverse/dae/component/routing/domain_matcher"
	"github.com/daeuniverse/dae/config"
	"github.com/daeuniverse/dae/pkg/config_parser"
	"github.com/daeuniverse/dae/pkg/trie"
)

type ResponseMatcherBuilder struct {
	upstreamName2Id map[string]uint8
	// raceMemberIds maps a race group tag (base or via-bound shadow) to the
	// upstream indices of its members. Responses are attributed to the member
	// that answered, never to the group placeholder, so upstream(<tag>) must
	// expand to these ids to be matchable.
	raceMemberIds      map[string][]uint8
	simulatedDomainSet []routing.DomainSet
	ipSet              []*trie.Trie
	macSet             []*trie.Trie
	sourceIpSet        []*trie.Trie
	rules              []responseMatchSet
}

func NewResponseMatcherBuilder(rules []*config_parser.RoutingRule, upstreamName2Id map[string]uint8, fallback config.FunctionOrString, raceMemberIds map[string][]uint8) (b *ResponseMatcherBuilder, err error) {
	b = &ResponseMatcherBuilder{upstreamName2Id: upstreamName2Id, raceMemberIds: raceMemberIds}
	rulesBuilder := routing.NewRulesBuilder()
	rulesBuilder.RegisterFunctionParser(consts.Function_QName, routing.PlainParserFactory(b.addQName))
	rulesBuilder.RegisterFunctionParser(consts.Function_QType, TypeParserFactory(b.addQType))
	rulesBuilder.RegisterFunctionParser(consts.Function_RCode, RCodeParserFactory(b.addRCode))
	rulesBuilder.RegisterFunctionParser(consts.Function_Ip, b.ipParser())
	rulesBuilder.RegisterFunctionParser(consts.Function_Upstream, routing.EmptyKeyPlainParserFactory(b.addUpstream))
	rulesBuilder.RegisterFunctionParser(consts.Function_Mac, routing.MacParserFactory(b.addSourceMac))
	rulesBuilder.RegisterFunctionParser(consts.Function_SourceIp, routing.IpParserFactory(b.addSourceIp))
	if err = rulesBuilder.Apply(rules); err != nil {
		return nil, err
	}

	if err = b.addFallback(fallback); err != nil {
		return nil, err
	}

	return b, nil
}

func (b *ResponseMatcherBuilder) upstreamToId(upstream string) (upstreamId consts.DnsResponseOutboundIndex, err error) {
	switch upstream {
	case consts.DnsResponseOutboundIndex_Accept.String():
		upstreamId = consts.DnsResponseOutboundIndex_Accept
	case consts.DnsResponseOutboundIndex_Reject.String():
		upstreamId = consts.DnsResponseOutboundIndex_Reject
	case consts.DnsResponseOutboundIndex_LogicalAnd.String():
		upstreamId = consts.DnsResponseOutboundIndex_LogicalAnd
	case consts.DnsResponseOutboundIndex_LogicalOr.String():
		upstreamId = consts.DnsResponseOutboundIndex_LogicalOr
	default:
		_upstreamId, ok := b.upstreamName2Id[upstream]
		if !ok {
			return 0, fmt.Errorf("upstream %v not found; please define it in \"dns.upstream\"", strconv.Quote(upstream))
		}
		upstreamId = consts.DnsResponseOutboundIndex(_upstreamId)
	}
	return upstreamId, nil
}

// idsForName resolves an upstream reference to every concrete upstream id it
// denotes: the exact name if defined, plus any via-desugared virtual name
// "name(<outbound>)" that dns.New registers for race targets. A response rule
// written with the bare upstream name therefore also covers the virtual entries
// that race(via:) responses are attributed to. Unknown names keep the
// "not found" error.
func (b *ResponseMatcherBuilder) idsForName(name string) (ids []consts.DnsResponseOutboundIndex, err error) {
	// A race group is never the answering upstream: upstream2Index reports the
	// member that answered. Expand the tag to its member ids so that
	// upstream(race_dns) means "answered by any member of the group" - the
	// group placeholder id itself would never match at query time.
	if memberIds, isRace := b.raceMemberIds[name]; isRace {
		for _, id := range memberIds {
			ids = append(ids, consts.DnsResponseOutboundIndex(id))
		}
	} else if id, err := b.upstreamToId(name); err == nil {
		ids = append(ids, id)
	}
	prefix := name + "("
	for key, id := range b.upstreamName2Id {
		if key == name || !strings.HasPrefix(key, prefix) || !strings.HasSuffix(key, ")") {
			continue
		}
		// via-bound shadow of the named upstream: a shadow race group expands
		// to its members, a shadow upstream contributes its own id.
		if memberIds, isRace := b.raceMemberIds[key]; isRace {
			for _, memberId := range memberIds {
				ids = append(ids, consts.DnsResponseOutboundIndex(memberId))
			}
			continue
		}
		ids = append(ids, consts.DnsResponseOutboundIndex(id))
	}
	if len(ids) == 0 {
		return nil, fmt.Errorf("upstream %v not found; please define it in \"dns.upstream\"", strconv.Quote(name))
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	return ids, nil
}

func (b *ResponseMatcherBuilder) addIp(f *config_parser.Function, cidrs []netip.Prefix, upstream *routing.Outbound) (err error) {
	upstreamId, err := b.upstreamToId(upstream.Name)
	if err != nil {
		return err
	}
	rule := responseMatchSet{
		Value:    uint16(len(b.ipSet)),
		Type:     consts.MatchType_IpSet,
		Not:      f.Not,
		Upstream: uint8(upstreamId),
	}
	t, err := trie.NewTrieFromPrefixes(cidrs)
	if err != nil {
		return err
	}
	b.ipSet = append(b.ipSet, t)
	b.rules = append(b.rules, rule)
	return nil
}

func (b *ResponseMatcherBuilder) addSourceMac(f *config_parser.Function, macAddrs [][6]byte, upstream *routing.Outbound) (err error) {
	upstreamId, err := b.upstreamToId(upstream.Name)
	if err != nil {
		return err
	}
	var addr16 [16]byte
	values := make([]netip.Prefix, 0, len(macAddrs))
	for _, mac := range macAddrs {
		copy(addr16[10:], mac[:])
		values = append(values, netip.PrefixFrom(netip.AddrFrom16(addr16), 128))
	}
	t, err := trie.NewTrieFromPrefixes(values)
	if err != nil {
		return err
	}
	rule := responseMatchSet{
		Value:    uint16(len(b.macSet)),
		Type:     consts.MatchType_Mac,
		Not:      f.Not,
		Upstream: uint8(upstreamId),
	}
	b.macSet = append(b.macSet, t)
	b.rules = append(b.rules, rule)
	return nil
}

func (b *ResponseMatcherBuilder) addSourceIp(f *config_parser.Function, cidrs []netip.Prefix, upstream *routing.Outbound) (err error) {
	upstreamId, err := b.upstreamToId(upstream.Name)
	if err != nil {
		return err
	}
	t, err := trie.NewTrieFromPrefixes(cidrs)
	if err != nil {
		return err
	}
	rule := responseMatchSet{
		Value:    uint16(len(b.sourceIpSet)),
		Type:     consts.MatchType_SourceIpSet,
		Not:      f.Not,
		Upstream: uint8(upstreamId),
	}
	b.sourceIpSet = append(b.sourceIpSet, t)
	b.rules = append(b.rules, rule)
	return nil
}

func (b *ResponseMatcherBuilder) addQName(f *config_parser.Function, key string, values []string, upstream *routing.Outbound) (err error) {
	switch consts.RoutingDomainKey(key) {
	case consts.RoutingDomainKey_Regex,
		consts.RoutingDomainKey_Full,
		consts.RoutingDomainKey_Keyword,
		consts.RoutingDomainKey_Suffix:
	default:
		return fmt.Errorf("addQName: unsupported key: %v", key)
	}
	b.simulatedDomainSet = append(b.simulatedDomainSet, routing.DomainSet{
		Key:       consts.RoutingDomainKey(key),
		RuleIndex: len(b.rules),
		Domains:   values,
	})
	upstreamId, err := b.upstreamToId(upstream.Name)
	if err != nil {
		return err
	}
	b.rules = append(b.rules, responseMatchSet{
		Type:     consts.MatchType_DomainSet,
		Not:      f.Not,
		Upstream: uint8(upstreamId),
	})
	return nil
}

func (b *ResponseMatcherBuilder) addUpstream(f *config_parser.Function, values []string, upstream *routing.Outbound) (err error) {
	for i, value := range values {
		ids, err := b.idsForName(value)
		if err != nil {
			return err
		}
		for j, id := range ids {
			// Sets of one value chain with OR; only the very last set of the
			// rule carries its target.
			upstreamName := consts.OutboundLogicalOr.String()
			if i == len(values)-1 && j == len(ids)-1 {
				upstreamName = upstream.Name
			}
			upstreamId, err := b.upstreamToId(upstreamName)
			if err != nil {
				return err
			}
			b.rules = append(b.rules, responseMatchSet{
				Type:     consts.MatchType_Upstream,
				Value:    uint16(id),
				Not:      f.Not,
				Upstream: uint8(upstreamId),
			})
		}
	}
	return nil
}

func (b *ResponseMatcherBuilder) addQType(f *config_parser.Function, values []uint16, upstream *routing.Outbound) (err error) {
	for i, value := range values {
		upstreamName := consts.OutboundLogicalOr.String()
		if i == len(values)-1 {
			upstreamName = upstream.Name
		}
		upstreamId, err := b.upstreamToId(upstreamName)
		if err != nil {
			return err
		}
		b.rules = append(b.rules, responseMatchSet{
			Type:     consts.MatchType_QType,
			Value:    uint16(value),
			Not:      f.Not,
			Upstream: uint8(upstreamId),
		})
	}
	return nil
}

func (b *ResponseMatcherBuilder) addRCode(f *config_parser.Function, values []uint16, upstream *routing.Outbound) (err error) {
	for i, value := range values {
		upstreamName := consts.OutboundLogicalOr.String()
		if i == len(values)-1 {
			upstreamName = upstream.Name
		}
		upstreamId, err := b.upstreamToId(upstreamName)
		if err != nil {
			return err
		}
		b.rules = append(b.rules, responseMatchSet{
			Type:     consts.MatchType_RCode,
			Value:    value,
			Not:      f.Not,
			Upstream: uint8(upstreamId),
		})
	}
	return nil
}

// ipParser handles ip(<cidr>, ...) and the special operand ip(empty), which
// matches a response with no answer addresses at all (NODATA / an emptied
// reject). The operands form a union, so ip(empty, <cidr>, ...) matches an
// empty answer or one carrying an address in the CIDRs. That shape is also
// what the rule merge produces when adjacent ip() rules share their outbound,
// and what a geoip: expansion looks like next to ip(empty).
func (b *ResponseMatcherBuilder) ipParser() routing.FunctionParser {
	inner := routing.IpParserFactory(b.addIp)
	return func(f *config_parser.Function, key string, paramValueGroup []string, overrideOutbound *routing.Outbound) (err error) {
		hasEmpty := false
		cidrs := make([]string, 0, len(paramValueGroup))
		for _, v := range paramValueGroup {
			if strings.EqualFold(v, "empty") {
				hasEmpty = true
				continue
			}
			cidrs = append(cidrs, v)
		}
		if !hasEmpty {
			return inner(f, key, paramValueGroup, overrideOutbound)
		}
		if len(cidrs) == 0 {
			return b.addIpEmpty(f, overrideOutbound)
		}
		// Two matchsets joined by OR: the empty one must not terminate the
		// subrule, exactly like qtype(a, aaaa) is encoded.
		orOutbound := *overrideOutbound
		orOutbound.Name = consts.OutboundLogicalOr.String()
		if err := b.addIpEmpty(f, &orOutbound); err != nil {
			return err
		}
		return inner(f, key, cidrs, overrideOutbound)
	}
}

// addIpEmpty appends a matchset matching an answer with zero address records.
// With Not (i.e. !ip(empty)) it matches answers carrying at least one address.
func (b *ResponseMatcherBuilder) addIpEmpty(f *config_parser.Function, upstream *routing.Outbound) (err error) {
	upstreamId, err := b.upstreamToId(upstream.Name)
	if err != nil {
		return err
	}
	b.rules = append(b.rules, responseMatchSet{
		Type:     consts.MatchType_IpEmpty,
		Not:      f.Not,
		Upstream: uint8(upstreamId),
	})
	return nil
}

func (b *ResponseMatcherBuilder) addFallback(fallbackOutbound config.FunctionOrString) (err error) {
	upstream, err := routing.ParseOutbound(config.FunctionOrStringToFunction(fallbackOutbound))
	if err != nil {
		return err
	}
	if upstream.Must {
		return fmt.Errorf("unsupported param: must")
	}
	if upstream.Mark != 0 {
		return fmt.Errorf("unsupported param: mark")
	}
	upstreamId, err := b.upstreamToId(upstream.Name)
	if err != nil {
		return err
	}
	b.rules = append(b.rules, responseMatchSet{
		Type:     consts.MatchType_Fallback,
		Upstream: uint8(upstreamId),
	})
	return nil
}

func (b *ResponseMatcherBuilder) Build() (matcher *ResponseMatcher, err error) {
	// Validate fallback before building domainMatcher so invalid rule lists
	// never allocate/leak interned domain matcher structures.
	if len(b.rules) == 0 || b.rules[len(b.rules)-1].Type != consts.MatchType_Fallback {
		return nil, fmt.Errorf("fallback rule MUST be the last")
	}
	var m ResponseMatcher
	// Build domainMatcher, sized to the actual rule count.
	bitLength := routing.MaxRuleIndex(b.simulatedDomainSet) + 1
	if bitLength <= 0 {
		bitLength = 1
	}
	m.domainMatcher = domain_matcher.NewAhocorasickSlimtrie(bitLength)
	for _, domains := range b.simulatedDomainSet {
		m.domainMatcher.AddSet(domains.RuleIndex, domains.Domains, domains.Key)
	}
	if err = m.domainMatcher.Build(); err != nil {
		return nil, err
	}
	// IpSet.
	m.ipSet = b.ipSet
	// MacSet and SourceIpSet.
	m.macSet = b.macSet
	m.sourceIpSet = b.sourceIpSet
	m.matches = b.rules

	return &m, nil
}

type ResponseMatcher struct {
	domainMatcher routing.DomainMatcher // All domain matchSets use one DomainMatcher.
	ipSet         []*trie.Trie
	macSet        []*trie.Trie
	sourceIpSet   []*trie.Trie

	matches []responseMatchSet
}

// Release frees shared interned structures held by the domain matcher.
func (m *ResponseMatcher) Release() {
	if m.domainMatcher != nil {
		m.domainMatcher.Release()
	}
}

type responseMatchSet struct {
	Value    uint16
	Not      bool
	Type     consts.MatchType
	Upstream uint8
}

// matchIpSet reports whether any resolved address of the response is in the set.
//
// The set is built from 128-bit keys (addIp passes /128-shaped prefixes, IPv4
// widened into 4-in-6 form), so walking the trie with the 16 raw address bytes
// is equivalent to walking it with the 128-character bit string Prefix2bin128
// used to produce, and it skips both the per-address string and the []string
// holding them.
func matchIpSet(set *trie.Trie, ips []netip.Addr) bool {
	for _, ip := range ips {
		if set.HasPrefixAddr(ip.As16()) {
			return true
		}
	}
	return false
}

func (m *ResponseMatcher) Match(
	qName string,
	qType uint16,
	ips []netip.Addr,
	upstream consts.DnsRequestOutboundIndex,
	srcMac [6]byte,
	srcIp netip.Addr,
	rcode uint16,
) (upstreamIndex consts.DnsResponseOutboundIndex, err error) {
	return m.match(qName, qType, ips, upstream, srcMac, srcIp, rcode, nil)
}

// MatchExplain is Match plus a per-match-set trace for the explain endpoint.
// The decision itself is identical: both go through match().
func (m *ResponseMatcher) MatchExplain(
	qName string,
	qType uint16,
	ips []netip.Addr,
	upstream consts.DnsRequestOutboundIndex,
	srcMac [6]byte,
	srcIp netip.Addr,
	rcode uint16,
) (upstreamIndex consts.DnsResponseOutboundIndex, steps []MatchStep, err error) {
	steps = make([]MatchStep, 0, len(m.matches))
	upstreamIndex, err = m.match(qName, qType, ips, upstream, srcMac, srcIp, rcode, &steps)
	return upstreamIndex, steps, err
}

func (m *ResponseMatcher) match(
	qName string,
	qType uint16,
	ips []netip.Addr,
	upstream consts.DnsRequestOutboundIndex,
	srcMac [6]byte,
	srcIp netip.Addr,
	rcode uint16,
	trace *[]MatchStep,
) (upstreamIndex consts.DnsResponseOutboundIndex, err error) {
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
				Upstream: match.Upstream,
				Value:    match.Value,
			}
		}
		if badRule || goodSubrule {
			goto beforeNextLoop
		}
		if trace != nil {
			step.Evaluated = true
		}
		switch match.Type {
		case consts.MatchType_DomainSet:
			if !bitmapFetched {
				domainMatchBitmap = common.ObtainDomainBitmapFor(len(m.matches))
				m.domainMatcher.MatchDomainBitmapInplace(qName, domainMatchBitmap)
				bitmapFetched = true
			}
			if (domainMatchBitmap[i>>5] & (1 << (uint(i) & 31))) != 0 {
				goodSubrule = true
			}
		case consts.MatchType_IpSet:
			if matchIpSet(m.ipSet[match.Value], ips) {
				goodSubrule = true
			}
		case consts.MatchType_IpEmpty:
			if len(ips) == 0 {
				goodSubrule = true
			}
		case consts.MatchType_QType:
			if qType == uint16(match.Value) {
				goodSubrule = true
			}
		case consts.MatchType_RCode:
			if rcode == uint16(match.Value) {
				goodSubrule = true
			}
		case consts.MatchType_Upstream:
			if upstream == consts.DnsRequestOutboundIndex(match.Value) {
				goodSubrule = true
			}
		case consts.MatchType_Mac:
			if m.macSet[match.Value].HasPrefixMac(srcMac) {
				goodSubrule = true
			}
		case consts.MatchType_SourceIpSet:
			if srcIp.IsValid() && matchSourceIpSet(m.sourceIpSet[match.Value], srcIp) {
				goodSubrule = true
			}
		case consts.MatchType_Fallback:
			goodSubrule = true
		default:
			return 0, fmt.Errorf("unknown match type: %v", match.Type)
		}
	beforeNextLoop:
		if trace != nil {
			step.Hit = goodSubrule
		}
		upstream := consts.DnsResponseOutboundIndex(match.Upstream)
		if upstream != consts.DnsResponseOutboundIndex_LogicalOr {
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

		if upstream&consts.DnsResponseOutboundIndex_LogicalMask !=
			consts.DnsResponseOutboundIndex_LogicalMask {
			// Tail of a rule (line).
			// Decide whether to hit.
			ruleIndex++
			if trace != nil {
				step.Tail = true
				step.RuleIndex = ruleIndex
				step.RuleMatched = !badRule
				*trace = append(*trace, step)
			}
			if !badRule {
				return upstream, nil
			}
			badRule = false
			continue
		}
		if trace != nil {
			*trace = append(*trace, step)
		}
	}
	return 0, fmt.Errorf("no match set hit")
}
