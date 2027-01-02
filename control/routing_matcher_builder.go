/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"strconv"
	"sync/atomic"

	"github.com/daeuniverse/dae/component"
	log "github.com/daeuniverse/dae/pkg/logger"
	"github.com/daeuniverse/dae/pkg/trie"

	"github.com/cilium/ebpf"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/routing"
	"github.com/daeuniverse/dae/component/routing/domain_matcher"
	"github.com/daeuniverse/dae/config"
	"github.com/daeuniverse/dae/pkg/config_parser"
	"github.com/vishvananda/netlink"
)

type ifnameBinding struct {
	ifname string
	index  uint32
	set    bpfMatchSet
	atom   *atomic.Uint32
}

type RoutingMatcherBuilder struct {
	outboundName2Id    map[string]uint8
	ifmgr              *component.InterfaceManager
	bpf                *bpfState
	rules              []bpfMatchSet
	ifnameBindings     []ifnameBinding
	ifindexAtoms       map[uint32]*atomic.Uint32
	ifnameUnregisters  []func()
	simulatedLpmTries  [][]netip.Prefix
	simulatedDomainSet []routing.DomainSet
}

func NewRoutingMatcherBuilder(rules []*config_parser.RoutingRule, outboundName2Id map[string]uint8, bpf *bpfState, fallback config.FunctionOrString, ifmgr *component.InterfaceManager) (b *RoutingMatcherBuilder, err error) {
	b = &RoutingMatcherBuilder{outboundName2Id: outboundName2Id, ifmgr: ifmgr, bpf: bpf}
	rulesBuilder := routing.NewRulesBuilder()
	rulesBuilder.RegisterFunctionParser(consts.Function_Domain, routing.PlainParserFactory(b.addDomain))
	rulesBuilder.RegisterFunctionParser(consts.Function_Ip, routing.IpParserFactory(b.addIp))
	rulesBuilder.RegisterFunctionParser(consts.Function_SourceIp, routing.IpParserFactory(b.addSourceIp))
	rulesBuilder.RegisterFunctionParser(consts.Function_Port, routing.PortRangeParserFactory(b.addPort))
	rulesBuilder.RegisterFunctionParser(consts.Function_SourcePort, routing.PortRangeParserFactory(b.addSourcePort))
	rulesBuilder.RegisterFunctionParser(consts.Function_L4Proto, routing.L4ProtoParserFactory(b.addL4Proto))
	rulesBuilder.RegisterFunctionParser(consts.Function_Mac, routing.MacParserFactory(b.addSourceMac))
	rulesBuilder.RegisterFunctionParser(consts.Function_ProcessName, routing.ProcessNameParserFactory(b.addProcessName))
	rulesBuilder.RegisterFunctionParser(consts.Function_IfIndex, routing.UintParserFactory(b.addIfIndex))
	rulesBuilder.RegisterFunctionParser(consts.Function_IfName, routing.EmptyKeyPlainParserFactory(b.addIfName))
	rulesBuilder.RegisterFunctionParser(consts.Function_Dscp, routing.UintParserFactory(b.addDscp))
	rulesBuilder.RegisterFunctionParser(consts.Function_IpVersion, routing.IpVersionParserFactory(b.addIpVersion))
	if err = rulesBuilder.Apply(rules); err != nil {
		return nil, err
	}

	if err = b.addFallback(fallback); err != nil {
		return nil, err
	}

	return b, nil
}

func (b *RoutingMatcherBuilder) outboundToId(outbound string) (uint8, error) {
	var outboundId uint8
	switch outbound {
	case consts.OutboundLogicalOr.String():
		outboundId = uint8(consts.OutboundLogicalOr)
	case consts.OutboundLogicalAnd.String():
		outboundId = uint8(consts.OutboundLogicalAnd)
	case consts.OutboundMustRules.String():
		outboundId = uint8(consts.OutboundMustRules)
	case consts.OutboundControlPlaneRouting.String():
		outboundId = uint8(consts.OutboundControlPlaneRouting)
	default:
		var ok bool
		outboundId, ok = b.outboundName2Id[outbound]
		if !ok {
			return 0, fmt.Errorf("outbound (group) %v not found; please define it in section \"group\"", strconv.Quote(outbound))
		}
	}
	return outboundId, nil
}

func (b *RoutingMatcherBuilder) addDomain(f *config_parser.Function, key string, values []string, outbound *routing.Outbound) (err error) {
	switch consts.RoutingDomainKey(key) {
	case consts.RoutingDomainKey_Regex,
		consts.RoutingDomainKey_Full,
		consts.RoutingDomainKey_Keyword,
		consts.RoutingDomainKey_Suffix:
	default:
		return fmt.Errorf("addDomain: unsupported key: %v", key)
	}
	b.simulatedDomainSet = append(b.simulatedDomainSet, routing.DomainSet{
		Key:       consts.RoutingDomainKey(key),
		RuleIndex: len(b.rules),
		Domains:   values,
	})
	outboundId, err := b.outboundToId(outbound.Name)
	if err != nil {
		return err
	}
	b.rules = append(b.rules, bpfMatchSet{
		Type:     uint8(consts.MatchType_DomainSet),
		Not:      f.Not,
		Outbound: outboundId,
		Mark:     outbound.Mark,
		Must:     outbound.Must,
	})
	return nil
}

func (b *RoutingMatcherBuilder) addLpmSet(matchType consts.MatchType, f *config_parser.Function, values []netip.Prefix, outbound *routing.Outbound) error {
	lpmTrieIndex := len(b.simulatedLpmTries)
	b.simulatedLpmTries = append(b.simulatedLpmTries, values)
	outboundId, err := b.outboundToId(outbound.Name)
	if err != nil {
		return err
	}
	set := bpfMatchSet{
		Type:     uint8(matchType),
		Not:      f.Not,
		Outbound: outboundId,
		Mark:     outbound.Mark,
		Must:     outbound.Must,
	}
	binary.NativeEndian.PutUint32(set.Value[:], uint32(lpmTrieIndex))
	b.rules = append(b.rules, set)
	return nil
}

func (b *RoutingMatcherBuilder) addSourceMac(f *config_parser.Function, macAddrs [][6]byte, outbound *routing.Outbound) error {
	var addr16 [16]byte
	values := make([]netip.Prefix, 0, len(macAddrs))
	for _, mac := range macAddrs {
		copy(addr16[10:], mac[:])
		values = append(values, netip.PrefixFrom(netip.AddrFrom16(addr16), 128))
	}
	return b.addLpmSet(consts.MatchType_Mac, f, values, outbound)
}

func (b *RoutingMatcherBuilder) addIp(f *config_parser.Function, values []netip.Prefix, outbound *routing.Outbound) error {
	return b.addLpmSet(consts.MatchType_IpSet, f, values, outbound)
}

func (b *RoutingMatcherBuilder) addSourceIp(f *config_parser.Function, values []netip.Prefix, outbound *routing.Outbound) error {
	return b.addLpmSet(consts.MatchType_SourceIpSet, f, values, outbound)
}

func addOrChain[T any](b *RoutingMatcherBuilder, matchType consts.MatchType, f *config_parser.Function, values []T, outbound *routing.Outbound, fill func(set *bpfMatchSet, v T)) error {
	if len(values) == 0 {
		return nil
	}
	finalId, err := b.outboundToId(outbound.Name)
	if err != nil {
		return err
	}
	for i, value := range values {
		outboundId := uint8(consts.OutboundLogicalOr)
		if i == len(values)-1 {
			outboundId = finalId
		}
		set := bpfMatchSet{
			Type:     uint8(matchType),
			Not:      f.Not,
			Outbound: outboundId,
			Mark:     outbound.Mark,
			Must:     outbound.Must,
		}
		fill(&set, value)
		b.rules = append(b.rules, set)
	}
	return nil
}

func (b *RoutingMatcherBuilder) addPortRanges(matchType consts.MatchType, f *config_parser.Function, values [][2]uint16, outbound *routing.Outbound) error {
	return addOrChain(b, matchType, f, values, outbound, func(set *bpfMatchSet, v [2]uint16) {
		set.Value = _bpfPortRange{PortStart: v[0], PortEnd: v[1]}.Encode()
	})
}

func (b *RoutingMatcherBuilder) addPort(f *config_parser.Function, values [][2]uint16, outbound *routing.Outbound) error {
	return b.addPortRanges(consts.MatchType_Port, f, values, outbound)
}

func (b *RoutingMatcherBuilder) addSourcePort(f *config_parser.Function, values [][2]uint16, outbound *routing.Outbound) error {
	return b.addPortRanges(consts.MatchType_SourcePort, f, values, outbound)
}

func (b *RoutingMatcherBuilder) addByteMask(matchType consts.MatchType, f *config_parser.Function, mask byte, outbound *routing.Outbound) error {
	outboundId, err := b.outboundToId(outbound.Name)
	if err != nil {
		return err
	}
	b.rules = append(b.rules, bpfMatchSet{
		Value:    [16]byte{mask},
		Type:     uint8(matchType),
		Not:      f.Not,
		Outbound: outboundId,
		Mark:     outbound.Mark,
		Must:     outbound.Must,
	})
	return nil
}

func (b *RoutingMatcherBuilder) addL4Proto(f *config_parser.Function, values consts.L4ProtoType, outbound *routing.Outbound) error {
	return b.addByteMask(consts.MatchType_L4Proto, f, byte(values), outbound)
}

func (b *RoutingMatcherBuilder) addIpVersion(f *config_parser.Function, values consts.IpVersionType, outbound *routing.Outbound) error {
	return b.addByteMask(consts.MatchType_IpVersion, f, byte(values), outbound)
}

func (b *RoutingMatcherBuilder) addProcessName(f *config_parser.Function, values [][consts.TaskCommLen]byte, outbound *routing.Outbound) error {
	return addOrChain(b, consts.MatchType_ProcessName, f, values, outbound, func(set *bpfMatchSet, v [consts.TaskCommLen]byte) {
		copy(set.Value[:], v[:])
	})
}

func (b *RoutingMatcherBuilder) addIfIndex(f *config_parser.Function, values []uint32, outbound *routing.Outbound) error {
	return addOrChain(b, consts.MatchType_IfIndex, f, values, outbound, func(set *bpfMatchSet, v uint32) {
		binary.NativeEndian.PutUint32(set.Value[:], v)
	})
}

func (b *RoutingMatcherBuilder) addIfName(f *config_parser.Function, values []string, outbound *routing.Outbound) error {
	if len(values) == 0 {
		return nil
	}
	finalId, err := b.outboundToId(outbound.Name)
	if err != nil {
		return err
	}
	for i, value := range values {
		outboundId := uint8(consts.OutboundLogicalOr)
		if i == len(values)-1 {
			outboundId = finalId
		}
		set := bpfMatchSet{
			Type:     uint8(consts.MatchType_IfIndex),
			Not:      f.Not,
			Outbound: outboundId,
			Mark:     outbound.Mark,
			Must:     outbound.Must,
		}
		var initIfindex uint32
		if link, lerr := netlink.LinkByName(value); lerr == nil {
			initIfindex = uint32(link.Attrs().Index)
			binary.NativeEndian.PutUint32(set.Value[:], initIfindex)
		}
		index := uint32(len(b.rules))
		atom := &atomic.Uint32{}
		atom.Store(initIfindex)
		if b.ifindexAtoms == nil {
			b.ifindexAtoms = make(map[uint32]*atomic.Uint32)
		}
		b.ifindexAtoms[index] = atom
		// Defer InterfaceManager registration and live BPF updates until
		// BuildKernspace so candidate construction has zero kernel side effects.
		b.ifnameBindings = append(b.ifnameBindings, ifnameBinding{
			ifname: value,
			index:  index,
			set:    set,
			atom:   atom,
		})
		b.rules = append(b.rules, set)
	}
	return nil
}

func (b *RoutingMatcherBuilder) addDscp(f *config_parser.Function, values []uint8, outbound *routing.Outbound) error {
	return addOrChain(b, consts.MatchType_Dscp, f, values, outbound, func(set *bpfMatchSet, v uint8) {
		set.Value[0] = v
	})
}

func (b *RoutingMatcherBuilder) addFallback(fallbackOutbound config.FunctionOrString) (err error) {
	outbound, err := routing.ParseOutbound(config.FunctionOrStringToFunction(fallbackOutbound))
	if err != nil {
		return err
	}
	outboundId, err := b.outboundToId(outbound.Name)
	if err != nil {
		return err
	}
	b.rules = append(b.rules, bpfMatchSet{
		Type:     uint8(consts.MatchType_Fallback),
		Outbound: outboundId,
		Mark:     outbound.Mark,
		Must:     outbound.Must,
	})
	return nil
}

func (b *RoutingMatcherBuilder) validateRules() error {
	if len(b.rules) == 0 {
		return fmt.Errorf("routing rules cannot be empty")
	}
	if len(b.rules) > consts.MaxMatchSetLen {
		return fmt.Errorf("routing match set length %d exceeds maximum %d", len(b.rules), consts.MaxMatchSetLen)
	}
	// Fallback rule MUST be the last.
	if b.rules[len(b.rules)-1].Type != uint8(consts.MatchType_Fallback) {
		return fmt.Errorf("fallback rule MUST be the last")
	}
	return nil
}

func (b *RoutingMatcherBuilder) BuildKernspace() (err error) {
	// Validate everything that can reject the rule set before mutating any live
	// BPF map (LpmArrayMap, RoutingMap, ActiveRoutingEpochMap) or advancing routingGen.
	if err = b.validateRules(); err != nil {
		return err
	}
	if b.bpf == nil || b.bpf.bpfObjects == nil || b.bpf.LpmArrayMap == nil || b.bpf.UnusedLpmType == nil || b.bpf.RoutingMap == nil || b.bpf.RoutingMetaMap == nil || b.bpf.ActiveRoutingEpochMap == nil {
		return fmt.Errorf("BPF routing maps are not initialized")
	}
	if len(b.simulatedLpmTries) > consts.MaxMatchSetLen {
		return fmt.Errorf("LPM trie count %d exceeds per-slot limit %d", len(b.simulatedLpmTries), consts.MaxMatchSetLen)
	}
	if maxLpm := b.bpf.LpmArrayMap.MaxEntries(); maxLpm < consts.RoutingEpochSlots*consts.MaxMatchSetLen {
		return fmt.Errorf("LpmArrayMap max entries %d is smaller than required %d", maxLpm, consts.RoutingEpochSlots*consts.MaxMatchSetLen)
	}
	if maxRouting := b.bpf.RoutingMap.MaxEntries(); maxRouting < consts.RoutingEpochSlots*consts.MaxMatchSetLen {
		return fmt.Errorf("RoutingMap max entries %d is smaller than required %d", maxRouting, consts.RoutingEpochSlots*consts.MaxMatchSetLen)
	}
	if maxMeta := b.bpf.RoutingMetaMap.MaxEntries(); maxMeta < consts.RoutingEpochSlots {
		return fmt.Errorf("RoutingMetaMap max entries %d is smaller than required %d", maxMeta, consts.RoutingEpochSlots)
	}

	// Pre-build all inner LPM trie maps before mutating any live BPF map so a
	// mid-build failure leaves the active routing table untouched.
	newLpmMaps := make([]*ebpf.Map, 0, len(b.simulatedLpmTries))
	defer func() {
		for _, m := range newLpmMaps {
			m.Close()
		}
	}()
	for _, cidrs := range b.simulatedLpmTries {
		keys := make([]_bpfLpmKey, len(cidrs))
		values := make([]uint32, len(cidrs))
		for j, cidr := range cidrs {
			keys[j] = cidrToBpfLpmKey(cidr)
			values[j] = 1
		}
		m, err := b.bpf.newLpmMap(keys, values)
		if err != nil {
			return fmt.Errorf("newLpmMap: %w", err)
		}
		newLpmMaps = append(newLpmMaps, m)
	}

	// Serialize epoch selection, inactive-slot writes, publish, and drain on
	// bpfState; released before RegisterHandle so routingBuildMu never nests
	// with ifmgr.mu.
	b.bpf.routingBuildMu.Lock()
	buildLocked := true
	unlockBuild := func() {
		if buildLocked {
			buildLocked = false
			b.bpf.routingBuildMu.Unlock()
		}
	}
	defer unlockBuild()

	nextSlot, prevSlot, hasPrev := b.bpf.nextRoutingEpochSlot()
	resetLpmSlot := func(mapKey uint32) error {
		return b.bpf.LpmArrayMap.Update(mapKey, b.bpf.UnusedLpmType, ebpf.UpdateAny)
	}
	// If a previous rebuild failed to drain or clean the inactive slot, wait
	// for an RCU grace period and clear any leftover LPM tries before reusing it.
	if b.bpf.slotNeedsGrace[nextSlot] || b.bpf.slotLpmTrieCount[nextSlot] > 0 {
		if err = b.bpf.drainAndClearEpochSlot(nextSlot, resetLpmSlot); err != nil {
			return fmt.Errorf("clear leftover inactive epoch LPM slots: %w", err)
		}
	}

	committed := false
	writtenLpm := uint32(0)
	defer func() {
		if committed || writtenLpm == 0 {
			return
		}
		var failedEnd uint32
		for i := uint32(0); i < writtenLpm; i++ {
			mapKey := nextSlot*consts.MaxMatchSetLen + i
			if rerr := resetLpmSlot(mapKey); rerr != nil {
				log.Warnf("Failed to roll back inactive epoch %d LPM slot %d: %v", nextSlot, mapKey, rerr)
				failedEnd = i + 1
			}
		}
		if failedEnd > 0 {
			b.bpf.slotLpmTrieCount[nextSlot] = failedEnd
		}
	}()

	// Populate the inactive epoch slot completely before flipping
	// ActiveRoutingEpochMap[0] so in-flight BPF readers never observe a
	// half-written RoutingMap or mismatched LpmArrayMap.
	for i, m := range newLpmMaps {
		mapKey := nextSlot*consts.MaxMatchSetLen + uint32(i)
		// We cannot invoke BpfMapBatchUpdate when value is ebpf.Map.
		if err = b.bpf.LpmArrayMap.Update(mapKey, m, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("update LpmArrayMap: %w", err)
		}
		writtenLpm++
	}
	routingsLen := uint32(len(b.rules))
	routingsKeys := make([]uint32, routingsLen)
	for i := range routingsKeys {
		routingsKeys[i] = nextSlot*consts.MaxMatchSetLen + uint32(i)
	}
	if _, err = BpfMapBatchUpdate(b.bpf.RoutingMap, routingsKeys, b.rules, &ebpf.BatchOptions{
		ElemFlags: uint64(ebpf.UpdateAny),
	}); err != nil {
		return fmt.Errorf("BpfMapBatchUpdate: %w", err)
	}
	if err = b.bpf.RoutingMetaMap.Update(nextSlot, routingsLen, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("update RoutingMetaMap: %w", err)
	}

	// Atomically publish the new epoch slot and fence stale ifname callbacks
	// under routingMapMu.
	b.bpf.routingMapMu.Lock()
	if err = b.bpf.ActiveRoutingEpochMap.Update(uint32(0), nextSlot, ebpf.UpdateAny); err != nil {
		b.bpf.routingMapMu.Unlock()
		return fmt.Errorf("update ActiveRoutingEpochMap: %w", err)
	}
	committed = true
	b.bpf.activeRoutingSlot = nextSlot
	b.bpf.routingSlotInitialized = true
	if hasPrev {
		b.bpf.slotNeedsGrace[prevSlot] = true
	}
	b.bpf.slotLpmTrieCount[nextSlot] = uint32(len(newLpmMaps))
	gen := b.bpf.routingGen.Add(1)
	b.bpf.routingMapMu.Unlock()

	// Drain in-flight BPF readers of the superseded slot (even when it had 0
	// LPM tries) and reset its LPM slots only after ActiveRoutingEpochMap[0]
	// flips. The new epoch is already live, so cleanup failures warn and retain
	// slotNeedsGrace/slotLpmTrieCount for the next rebuild to retry.
	if hasPrev {
		if err = b.bpf.drainAndClearEpochSlot(prevSlot, resetLpmSlot); err != nil {
			log.Warnf("Failed to drain/clear superseded epoch %d slot (will retry on next rebuild): %v", prevSlot, err)
		}
	}
	unlockBuild()
	log.Infof("Routing match set len: %v/%v (epoch slot %d)", len(b.rules), consts.MaxMatchSetLen, nextSlot)

	// Register live ifname link-change callbacks only after the new rules are
	// committed to BPF, storing unregister handles so hot routing reloads clean
	// up stale callbacks instead of overwriting future live slots on link flap.
	if b.ifmgr != nil && len(b.ifnameBindings) > 0 {
		b.ifnameUnregisters = make([]func(), 0, len(b.ifnameBindings))
		for _, binding := range b.ifnameBindings {
			mapKey := nextSlot*consts.MaxMatchSetLen + binding.index
			set := binding.set
			atom := binding.atom
			bpfState := b.bpf
			initlinkCallback := func(link netlink.Link) {
				bpfState.routingMapMu.Lock()
				defer bpfState.routingMapMu.Unlock()
				if bpfState.routingGen.Load() != gen {
					return
				}
				ifidx := uint32(link.Attrs().Index)
				if atom != nil {
					atom.Store(ifidx)
				}
				s := set
				binary.NativeEndian.PutUint32(s.Value[:], ifidx)
				if uerr := bpfState.RoutingMap.Update(mapKey, s, ebpf.UpdateAny); uerr != nil {
					log.Errorf("Update failed: %v", uerr)
				}
			}
			newlinkCallback := func(link netlink.Link) {
				if bpfState.routingGen.Load() != gen {
					return
				}
				log.Warnf("New link creation of '%v' is detected. Re-fetching ifindex for it.", link.Attrs().Name)
				initlinkCallback(link)
			}
			dellinkCallback := func(link netlink.Link) {
				bpfState.routingMapMu.Lock()
				defer bpfState.routingMapMu.Unlock()
				if bpfState.routingGen.Load() != gen {
					return
				}
				log.Warnf("Link deletion of '%v' is detected. Re-fetching ifindex once it is re-created.", link.Attrs().Name)
				if atom != nil {
					atom.Store(0)
				}
				s := set
				binary.NativeEndian.PutUint32(s.Value[:], uint32(0))
				if uerr := bpfState.RoutingMap.Update(mapKey, s, ebpf.UpdateAny); uerr != nil {
					log.Errorf("Update failed: %v", uerr)
				}
			}
			unreg := b.ifmgr.RegisterHandle(binding.ifname, initlinkCallback, newlinkCallback, dellinkCallback)
			b.ifnameUnregisters = append(b.ifnameUnregisters, unreg)
		}
	}

	return nil
}

// TakeIfnameCleanup transfers ownership of any InterfaceManager unregister
// handles created by BuildKernspace so they can be attached to the live
// RoutingMatcher and cleaned up when that matcher is replaced or released.
func (b *RoutingMatcherBuilder) TakeIfnameCleanup() func() {
	if len(b.ifnameUnregisters) == 0 {
		return nil
	}
	unregs := b.ifnameUnregisters
	b.ifnameUnregisters = nil
	return func() {
		for _, fn := range unregs {
			fn()
		}
	}
}

// DomainBitLength returns the number of rule-index slots needed to cover the
// highest domain rule index (max + 1), matching the matcher's internal sizing.
func (b *RoutingMatcherBuilder) DomainBitLength() int {
	bitLength := routing.MaxRuleIndex(b.simulatedDomainSet) + 1
	if bitLength <= 0 {
		bitLength = 1
	}
	return bitLength
}

func (b *RoutingMatcherBuilder) BuildUserspace() (matcher *RoutingMatcher, err error) {
	if err = b.validateRules(); err != nil {
		return nil, err
	}
	// Build domainMatcher. Size its slices to the actual rule count rather than
	// MaxMatchSetLen so a small config does not waste ~100KB per matcher.
	bitLength := b.DomainBitLength()
	domainMatcher := domain_matcher.NewAhocorasickSlimtrie(bitLength)
	committed := false
	defer func() {
		if !committed {
			domainMatcher.Release()
		}
	}()
	for _, domains := range b.simulatedDomainSet {
		domainMatcher.AddSet(domains.RuleIndex, domains.Domains, domains.Key)
	}
	// Build Ip matcher.
	var lpmMatcher []*trie.Trie
	for _, prefixes := range b.simulatedLpmTries {
		t, err := trie.NewTrieFromPrefixes(prefixes)
		if err != nil {
			return nil, err
		}
		lpmMatcher = append(lpmMatcher, t)
	}
	if err = domainMatcher.Build(); err != nil {
		return nil, err
	}
	committed = true

	return &RoutingMatcher{
		lpmMatcher:    lpmMatcher,
		domainMatcher: domainMatcher,
		matches:       b.rules,
		ifindexAtoms:  b.ifindexAtoms,
	}, nil
}
