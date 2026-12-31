/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package dns

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/assets"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/common/dnswire"
	"github.com/daeuniverse/dae/component/routing"
	"github.com/daeuniverse/dae/config"
	"github.com/daeuniverse/dae/pkg/config_parser"
	log "github.com/daeuniverse/dae/pkg/logger"
)

var ErrBadUpstreamFormat = fmt.Errorf("bad upstream format")

type Dns struct {
	upstream         []*UpstreamResolver
	upstream2IndexMu sync.Mutex
	upstream2Index   atomic.Pointer[map[*Upstream]int]
	staticEntriesMu  sync.Mutex
	staticEntries    map[string]*staticEntrySlot // immutable key set after New
	reqMatcher       *RequestMatcher
	respMatcher      *ResponseMatcher
	hasResponseRules bool
	// noOptimisticCache marks names whose expired answers must not be served
	// stale (dns.no_optimistic_cache). Nil means every name may be optimistic.
	noOptimisticCache *DomainSetMatcher
	// raceGroups maps a race placeholder upstream index to its compiled group.
	// Entries are created while compiling the config; Members and the synthetic
	// Upstream are filled lazily on first use under raceMu.
	raceGroups map[uint8]*raceGroup
	raceMu     sync.RWMutex

	// explain holds the rendered DNS rules and upstream names the explain
	// endpoint reports, published once the matchers are built (the rule AST is
	// not retained afterwards).
	explain atomic.Pointer[explainSnapshot]
}

// dnsExplainGeneration is process-wide monotonic so each DNS reload (which
// builds a new *Dns) strictly advances /api/explain's Generation.
var dnsExplainGeneration atomic.Uint32

// CompiledStaticEntry holds a cloned static DNS entry alongside its pre-encoded
// wire answer blocks, pre-parsed IP slices, and cached metric series. All
// answer RRs live sequentially (A, AAAA, TXT) inside AnyWire, and
// AWire/AAAAWire/TXTWire are sub-slices of it so any single-type or ANY reply
// is built with a single copy.
type CompiledStaticEntry struct {
	Entry        *config.DnsStaticEntry
	AnyWire      []byte
	AWire        []byte
	AAAAWire     []byte
	TXTWire      []byte
	AnyIps       []netip.Addr
	AIps         []netip.Addr
	AAAAIps      []netip.Addr
	EffectiveTTL uint32
	NA           int
	NAAAA        int
	NTXT         int

	MetricLabel  string
	reqOkSeries  atomic.Pointer[common.Series]
	reqErrSeries atomic.Pointer[common.Series]
	usSeries     atomic.Pointer[common.Series]
}

// IPsForQtype returns the pre-parsed IP addresses answered for qtype without
// re-parsing wire bytes.
func (c *CompiledStaticEntry) IPsForQtype(qtype uint16) []netip.Addr {
	switch qtype {
	case dnswire.TypeA:
		return c.AIps
	case dnswire.TypeAAAA:
		return c.AAAAIps
	case dnswire.TypeANY:
		return c.AnyIps
	default:
		return nil
	}
}

// RecordMetricOk records a successful static DNS response using cached metric
// series when label matches c.MetricLabel (the common NewUpstream path).
func (c *CompiledStaticEntry) RecordMetricOk(label string, us int64) {
	if c != nil && label == c.MetricLabel {
		sOk := c.reqOkSeries.Load()
		if sOk == nil {
			sOk = common.Metrics.DnsUpstreamReqs.With2([2]string{label, "ok"})
			c.reqOkSeries.Store(sOk)
		}
		sOk.Inc()
		sUs := c.usSeries.Load()
		if sUs == nil {
			sUs = common.Metrics.DnsUpstreamUs.With1(label)
			c.usSeries.Store(sUs)
		}
		sUs.Set(us)
		return
	}
	common.Metrics.DnsUpstreamReqs.With2([2]string{label, "ok"}).Inc()
	common.Metrics.DnsUpstreamUs.With1(label).Set(us)
}

// RecordMetricErr records a failed static DNS response using cached metric
// series when label matches c.MetricLabel.
func (c *CompiledStaticEntry) RecordMetricErr(label string) {
	if c != nil && label == c.MetricLabel {
		sErr := c.reqErrSeries.Load()
		if sErr == nil {
			sErr = common.Metrics.DnsUpstreamReqs.With2([2]string{label, "error"})
			c.reqErrSeries.Store(sErr)
		}
		sErr.Inc()
		return
	}
	common.Metrics.DnsUpstreamReqs.With2([2]string{label, "error"}).Inc()
}

type staticEntrySlot struct {
	compiled atomic.Pointer[CompiledStaticEntry]
}

func appendStaticRR(dst []byte, rrType uint16, ttl uint32, rdata []byte) []byte {
	var hdr [12]byte
	hdr[0], hdr[1] = 0xc0, 0x0c // compression pointer to QNAME at offset 12
	binary.BigEndian.PutUint16(hdr[2:4], rrType)
	binary.BigEndian.PutUint16(hdr[4:6], dnswire.ClassINET)
	binary.BigEndian.PutUint32(hdr[6:10], ttl)
	binary.BigEndian.PutUint16(hdr[10:12], uint16(len(rdata)))
	dst = append(dst, hdr[:]...)
	return append(dst, rdata...)
}

func compileStaticEntry(name string, entry config.DnsStaticEntry) *CompiledStaticEntry {
	cloned := entry.Clone()
	ttl := cloned.TTL
	if ttl == 0 {
		ttl = 300
	}
	wireCap := len(cloned.A)*16 + len(cloned.AAAA)*28
	for _, txt := range cloned.TXT {
		chunks := max(1, (len(txt)+254)/255)
		wireCap += 12 + len(txt) + chunks
	}
	var wire []byte
	if wireCap > 0 {
		wire = make([]byte, 0, wireCap)
	}
	c := &CompiledStaticEntry{
		Entry:        &cloned,
		EffectiveTTL: ttl,
		MetricLabel:  string(UpstreamScheme_Static) + "://" + name + ":0",
	}
	var allIps []netip.Addr
	if ipCap := len(cloned.A) + len(cloned.AAAA); ipCap > 0 {
		allIps = make([]netip.Addr, 0, ipCap)
	}

	aStart := len(wire)
	for _, ip := range cloned.A {
		if addr, err := netip.ParseAddr(ip); err == nil && addr.Is4() {
			ip4 := addr.As4()
			wire = appendStaticRR(wire, dnswire.TypeA, ttl, ip4[:])
			allIps = append(allIps, addr)
			c.NA++
		}
	}
	aEnd := len(wire)

	aaaaStart := len(wire)
	for _, ip := range cloned.AAAA {
		if addr, err := netip.ParseAddr(ip); err == nil && addr.Is6() {
			ip6 := addr.As16()
			wire = appendStaticRR(wire, dnswire.TypeAAAA, ttl, ip6[:])
			allIps = append(allIps, addr)
			c.NAAAA++
		}
	}
	aaaaEnd := len(wire)

	if len(allIps) > 0 {
		c.AnyIps = allIps
		if c.NA > 0 {
			c.AIps = allIps[:c.NA]
		}
		if c.NAAAA > 0 {
			c.AAAAIps = allIps[c.NA:]
		}
	}

	txtStart := len(wire)
	for _, txt := range cloned.TXT {
		rdata, err := dnswire.EncodeTXTRdata(txt)
		if err != nil {
			log.WithError(err).Warnf("static DNS entry %q: skipping invalid TXT record", name)
			continue
		}
		wire = appendStaticRR(wire, dnswire.TypeTXT, ttl, rdata)
		c.NTXT++
	}
	txtEnd := len(wire)

	c.AnyWire = wire
	if aEnd > aStart {
		c.AWire = wire[aStart:aEnd]
	}
	if aaaaEnd > aaaaStart {
		c.AAAAWire = wire[aaaaStart:aaaaEnd]
	}
	if txtEnd > txtStart {
		c.TXTWire = wire[txtStart:txtEnd]
	}
	return c
}

// raceGroup is one compiled race group. Tag is the declared name (also the
// identity of the synthetic upstream, and the base for via-bound shadow group
// names). Specs keeps the members exactly as written - raw links or plain
// upstream tags - so a shadow group can rebuild the same "member(outbound)"
// identity the equivalent "member(via: outbound)" rule would get. Indices are
// the members' resolver indices, used for dialing and for response-rule
// matching. Members/Upstream are the lazily resolved views.
type raceGroup struct {
	Tag           string
	Specs         []string
	Indices       []uint8
	Members       []*Upstream
	Upstream      *Upstream
	readyUpstream atomic.Pointer[Upstream]
}

// Release frees shared interned structures held by the request/response
// domain matchers. Call it when the Dns instance is discarded (e.g. DNS
// hot-swap) so interned tries can be reclaimed once unreferenced.
func (s *Dns) Release() {
	if s.reqMatcher != nil {
		s.reqMatcher.Release()
	}
	if s.respMatcher != nil {
		s.respMatcher.Release()
	}
	s.noOptimisticCache.Release()
}

// OptimisticCacheAllowed reports whether an expired cached answer for qname may
// be served stale. It is evaluated per query, so a config hot-swap applies to
// cache entries that survived the swap.
func (s *Dns) OptimisticCacheAllowed(qname string) bool {
	return !s.noOptimisticCache.Match(qname)
}

type NewOption struct {
	LocationFinder        *assets.LocationFinder
	DatReader             *routing.DatReaderOptimizer
	UpstreamReadyCallback func(dnsUpstream *Upstream)
}

func New(dns *config.Dns, opt *NewOption, outboundName2Id map[string]uint8) (s *Dns, err error) {
	built := &Dns{
		staticEntries: make(map[string]*staticEntrySlot, len(dns.Static)),
	}
	initUpstreamIdx := map[*Upstream]int{
		nil: int(consts.DnsRequestOutboundIndex_AsIs),
	}
	built.upstream2Index.Store(&initUpstreamIdx)
	s = built
	defer func() {
		if err != nil {
			built.Release()
		}
	}()
	// Optimize local copies of the routing rules. The caller keeps the parsed
	// config as its applied-config snapshot, so mutating dns.Routing here would
	// replace the compact source rules with expanded GeoIP/GeoSite AST and
	// break equality with a freshly parsed config.
	requestRouting := dns.Routing.Request
	responseRouting := dns.Routing.Response
	// Pre-compile static entries into immutable slots (key set never changes after New).
	for k, v := range dns.Static {
		slot := &staticEntrySlot{}
		slot.compiled.Store(compileStaticEntry(k, v))
		s.staticEntries[k] = slot
	}
	// Collects a set of predefined upstream names for later verification.
	predefinedUpstreamNames := make(map[string]*url.URL)
	for name := range dns.Static {
		// Add static entries as virtual upstreams.
		// Each static entry becomes an upstream with scheme "static".
		u, err := url.Parse("static://" + name)
		if err != nil {
			return nil, fmt.Errorf("failed to parse static URL: %w", err)
		}
		predefinedUpstreamNames[name] = u
	}
	// Initialize upstream name to id map (it also keys race-group members).
	upstreamName2Id := map[string]uint8{}
	// Two passes: collect plain upstreams and race-group definitions first, so
	// a race group's members can reference any plain upstream regardless of
	// declaration order; then compile the groups.
	type raceGroupDef struct{ tag, link string }
	var raceGroups []raceGroupDef
	for _, upstreamRaw := range dns.Upstream {
		name, link := common.GetTagFromLinkLikePlaintext(string(upstreamRaw))
		if name == "" {
			return nil, fmt.Errorf("%w: '%v' has no tag", ErrBadUpstreamFormat, upstreamRaw)
		}
		if strings.HasPrefix(link, consts.Function_Race+"(") {
			if !strings.HasSuffix(link, ")") {
				return nil, fmt.Errorf("%w: malformed race group %q: missing ')'", ErrBadUpstreamFormat, link)
			}
			raceGroups = append(raceGroups, raceGroupDef{tag: name, link: link})
			continue
		}
		u, err := url.Parse(link)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrBadUpstreamFormat, err)
		}
		if _, dup := predefinedUpstreamNames[name]; dup {
			return nil, fmt.Errorf("%w: duplicate upstream tag %q", ErrBadUpstreamFormat, name)
		}
		predefinedUpstreamNames[name] = u
	}
	var onReady func(*Upstream)
	if opt != nil {
		onReady = opt.UpstreamReadyCallback
	}
	for _, group := range raceGroups {
		if err := s.addRaceGroup(group.tag, group.link, predefinedUpstreamNames, upstreamName2Id, onReady); err != nil {
			return nil, err
		}
	}

	// Register every declared upstream exactly once, before the rules are
	// compiled. Doing it from the rules instead (as this used to) had two
	// consequences: an upstream that is only named by a fallback or by a
	// response rule could not be loaded at all ("upstream not found"), and each
	// additional rule that named the same plain upstream created a second
	// resolver for it, with its own health/counter identity. Sorted so the
	// indices do not depend on map iteration order.
	declared := make([]string, 0, len(predefinedUpstreamNames))
	for name := range predefinedUpstreamNames {
		if _, exists := upstreamName2Id[name]; exists {
			continue // race-group tags are already compiled
		}
		declared = append(declared, name)
	}
	sort.Strings(declared)
	for _, name := range declared {
		index, err := s.addUpstreamResolver(predefinedUpstreamNames[name], 0xFF, onReady)
		if err != nil {
			return nil, err
		}
		upstreamName2Id[name] = index
	}
	registerOutbound := func(out *config_parser.Function, allowAccept bool) error {
		if out == nil {
			return nil
		}
		var urlKey string
		var rawURL *url.URL
		var ok bool
		outboundIdx := uint8(0xFF)
		upstreamName := out.Name
		if upstreamName == consts.Function_Race {
			return fmt.Errorf("race(...) in dns routing is no longer supported: define a race group in the \"upstream\" section (e.g. race_dns: 'race(udp://1.1.1.1:53,udp://8.8.8.8:53)') and route to it by tag")
		}
		var viaOutboundName string
		// Example: ... -> static(nas)
		if upstreamName == "static" {
			if len(out.Params) != 1 || out.Params[0].Val == "" {
				return fmt.Errorf("static() requires exactly one static entry name")
			}
			upstreamName = out.Params[0].Val
			urlKey = upstreamName
		} else if len(out.Params) == 1 && out.Params[0].Key == consts.OutboundParam_Via {
			// Virtual upstreams for outbound bindings (e.g., ... -> proxy_dns(via: sg)).
			outboundName := out.Params[0].Val
			outboundIdx, ok = outboundName2Id[outboundName]
			if !ok {
				return fmt.Errorf("outbound %q not found", outboundName)
			}
			viaOutboundName = outboundName
			urlKey = upstreamName
			upstreamName = upstreamName + "(" + outboundName + ")"
		} else {
			urlKey = upstreamName
		}
		if urlKey == "asis" || urlKey == "reject" || (allowAccept && urlKey == "accept") {
			return nil
		}
		if baseIdx, ok := upstreamName2Id[urlKey]; ok && s.raceGroups[baseIdx] != nil {
			// Reference to a race group defined in the upstream section,
			// optionally bound to an outbound at the reference site
			// (race_dns / race_dns(via: ai)).
			if upstreamName == urlKey {
				upstreamName2Id[upstreamName] = baseIdx
				return nil
			}
			shadowIdx, err := s.shadowRaceGroup(baseIdx, upstreamName, viaOutboundName, outboundIdx, predefinedUpstreamNames, upstreamName2Id, onReady)
			if err != nil {
				return err
			}
			upstreamName2Id[upstreamName] = shadowIdx
			return nil
		}
		if rawURL, ok = predefinedUpstreamNames[urlKey]; !ok {
			return fmt.Errorf("undefined upstream name in dns routing rules: %s", upstreamName)
		}
		// Deduplicate both plain and via-bound upstreams so repeated rules
		// targeting the same upstream(via: outbound) share one resolver.
		if _, exists := upstreamName2Id[upstreamName]; exists {
			return nil
		}
		index, err := s.addUpstreamResolver(rawURL, outboundIdx, onReady)
		if err != nil {
			return err
		}
		upstreamName2Id[upstreamName] = index
		return nil
	}
	for _, rule := range requestRouting.Rules {
		if err := registerOutbound(&rule.Outbound, false); err != nil {
			return nil, err
		}
	}
	if requestRouting.Fallback != nil {
		if err := registerOutbound(config.FunctionOrStringToFunction(requestRouting.Fallback), false); err != nil {
			return nil, err
		}
	}
	for _, rule := range responseRouting.Rules {
		if err := registerOutbound(&rule.Outbound, true); err != nil {
			return nil, err
		}
	}
	if responseRouting.Fallback != nil {
		if err := registerOutbound(config.FunctionOrStringToFunction(responseRouting.Fallback), true); err != nil {
			return nil, err
		}
	}

	// Share one DatReaderOptimizer across request, response, and
	// no_optimistic_cache (and with the caller's routing optimizer when passed
	// in) so geosite.dat/geoip.dat entries are read and decoded once.
	datReader := opt.DatReader
	if datReader == nil {
		datReader = &routing.DatReaderOptimizer{LocationFinder: opt.LocationFinder}
	}

	// Optimize routings.
	if requestRouting.Rules, err = routing.ApplyRulesOptimizers(requestRouting.Rules,
		datReader,
		&routing.MergeAndSortRulesOptimizer{},
		&routing.DeduplicateParamsOptimizer{},
	); err != nil {
		return nil, err
	}
	if responseRouting.Rules, err = routing.ApplyRulesOptimizers(responseRouting.Rules,
		datReader,
		&routing.MergeAndSortRulesOptimizer{},
		&routing.DeduplicateParamsOptimizer{},
	); err != nil {
		return nil, err
	}

	// Parse request routing.
	reqMatcherBuilder, err := NewRequestMatcherBuilder(requestRouting.Rules, upstreamName2Id, requestRouting.Fallback)
	if err != nil {
		return nil, fmt.Errorf("failed to build DNS request routing: %w", err)
	}
	s.reqMatcher, err = reqMatcherBuilder.Build()
	if err != nil {
		return nil, fmt.Errorf("failed to build DNS request routing: %w", err)
	}
	// Parse response routing.
	s.hasResponseRules = len(responseRouting.Rules) > 0
	// Response rules may match upstream(<race tag>): expand the tag to the
	// group's member ids, because responses are attributed to the member that
	// answered. Derived here instead of stored: the groups are all compiled by
	// now (base groups in pass two, via-bound shadows while processing rules).
	raceMemberIds := make(map[string][]uint8, len(s.raceGroups))
	for _, g := range s.raceGroups {
		raceMemberIds[g.Tag] = g.Indices
	}
	respMatcherBuilder, err := NewResponseMatcherBuilder(responseRouting.Rules, upstreamName2Id, responseRouting.Fallback, raceMemberIds)
	if err != nil {
		return nil, fmt.Errorf("failed to build DNS response routing: %w", err)
	}
	s.respMatcher, err = respMatcherBuilder.Build()
	if err != nil {
		return nil, fmt.Errorf("failed to build DNS response routing: %w", err)
	}
	// Publish what the explain endpoint needs to describe these two matchers:
	// the rendered rules, the fallbacks and the upstream index->name table.
	s.publishExplain(requestRouting, responseRouting, upstreamName2Id)
	// Compile the cache policy's domain sets with the same expansion routing
	// rules get, so geosite:/suffix:/keyword:/regex: all behave identically.
	if len(dns.NoOptimisticCache) > 0 {
		params, err := ParseNoOptimisticCache(dns.NoOptimisticCache)
		if err != nil {
			return nil, err
		}
		rules, err := routing.ApplyRulesOptimizers(
			[]*config_parser.RoutingRule{{
				AndFunctions: []*config_parser.Function{{
					Name:   consts.Function_QName,
					Params: params,
				}},
			}},
			datReader,
		)
		if err != nil {
			return nil, fmt.Errorf("failed to expand dns.no_optimistic_cache: %w", err)
		}
		var optimized []*config_parser.Param
		for _, f := range rules[0].AndFunctions {
			if f.Name == consts.Function_QName {
				optimized = append(optimized, f.Params...)
			}
		}
		matcher, err := NewDomainSetMatcher(optimized)
		if err != nil {
			return nil, fmt.Errorf("failed to compile dns.no_optimistic_cache: %w", err)
		}
		s.noOptimisticCache = matcher
	}
	return s, nil
}

// addRaceGroup compiles an upstream-section race group
// (race_dns: 'race(udp://1.1.1.1:53,udp://8.8.8.8:53)'). Members may be raw
// links or the tags of other plain non-static upstreams; nested race groups
// and static upstreams are rejected. The group placeholder is registered under
// tag so dns routing rules can reference the whole group by name.
func (s *Dns) addRaceGroup(tag, link string, predefined map[string]*url.URL, upstreamName2Id map[string]uint8, onReady func(*Upstream)) error {
	if _, dup := predefined[tag]; dup {
		return fmt.Errorf("%w: duplicate upstream tag %q", ErrBadUpstreamFormat, tag)
	}
	if idx, ok := upstreamName2Id[tag]; ok && s.raceGroups[idx] != nil {
		return fmt.Errorf("duplicate race group tag %q", tag)
	}
	body := strings.TrimSuffix(strings.TrimPrefix(link, consts.Function_Race+"("), ")")
	var specs []string
	var memberIndices []uint8
	for _, spec := range strings.Split(body, ",") {
		spec = strings.TrimSpace(spec)
		switch {
		case spec == "":
			return fmt.Errorf("race group %q requires non-empty members", tag)
		case strings.HasPrefix(spec, consts.Function_Race+"("):
			return fmt.Errorf("nested race groups are not supported (member %q of race group %q)", spec, tag)
		case !strings.Contains(spec, "://"):
			if idx, ok := upstreamName2Id[spec]; ok && s.raceGroups[idx] != nil {
				return fmt.Errorf("race group %q cannot contain another race group (member %q)", tag, spec)
			}
			u, ok := predefined[spec]
			if !ok {
				return fmt.Errorf("undefined upstream %q in race group %q", spec, tag)
			}
			if u.Scheme == string(UpstreamScheme_Static) {
				return fmt.Errorf("race group %q cannot contain static upstream %q", tag, spec)
			}
		}
		specs = append(specs, spec)
		subIdx, exists := upstreamName2Id[spec]
		if exists {
			memberIndices = append(memberIndices, subIdx)
			continue
		}
		var raw *url.URL
		var err error
		if strings.Contains(spec, "://") {
			if raw, err = url.Parse(spec); err != nil {
				return fmt.Errorf("%w: %v", ErrBadUpstreamFormat, err)
			}
			if raw.Scheme == string(UpstreamScheme_Static) {
				return fmt.Errorf("race group %q cannot contain static upstream %q", tag, spec)
			}
		} else {
			raw = predefined[spec]
		}
		idx, err := s.addUpstreamResolver(raw, 0xFF, onReady)
		if err != nil {
			return err
		}
		upstreamName2Id[spec] = idx
		memberIndices = append(memberIndices, idx)
	}
	if len(memberIndices) == 1 {
		// A single-member race group is a plain upstream in disguise: bind the
		// tag straight to the member and skip the group machinery, so neither
		// the query path nor response matching ever sees a degenerate group.
		// The member's URL goes under the tag too, so rule references compile
		// exactly like references to a declared upstream.
		memberIdx := memberIndices[0]
		upstreamName2Id[tag] = memberIdx
		predefined[tag] = s.upstream[memberIdx].Raw
		return nil
	}
	placeholder, err := s.registerRaceGroup(tag, specs, memberIndices)
	if err != nil {
		return err
	}
	// Pre-register under the tag so response rules can reference the group by
	// name even when no request rule does.
	upstreamName2Id[tag] = placeholder
	return nil
}

// shadowRaceGroup instantiates a via-bound copy of the race group baseTag:
// same members, each resolved through the given outbound. The shadow is
// registered under shadowName (e.g. race_dns(ai)) so repeated references
// reuse it.
func (s *Dns) shadowRaceGroup(baseIdx uint8, shadowName, outboundName string, viaOutbound uint8, predefined map[string]*url.URL, upstreamName2Id map[string]uint8, onReady func(*Upstream)) (uint8, error) {
	if idx, ok := upstreamName2Id[shadowName]; ok && s.raceGroups[idx] != nil {
		return idx, nil
	}
	base := s.raceGroups[baseIdx]
	if base == nil {
		return 0, fmt.Errorf("race group at index %d not found", baseIdx)
	}
	var memberIndices []uint8
	for _, spec := range base.Specs {
		eff := spec + "(" + outboundName + ")"
		subIdx, exists := upstreamName2Id[eff]
		if !exists {
			var raw *url.URL
			var err error
			if strings.Contains(spec, "://") {
				if raw, err = url.Parse(spec); err != nil {
					return 0, fmt.Errorf("%w: %v", ErrBadUpstreamFormat, err)
				}
			} else {
				var ok bool
				if raw, ok = predefined[spec]; !ok {
					return 0, fmt.Errorf("undefined upstream %q in race group %q", spec, base.Tag)
				}
			}
			idx, err := s.addUpstreamResolver(raw, viaOutbound, onReady)
			if err != nil {
				return 0, err
			}
			upstreamName2Id[eff] = idx
			subIdx = idx
		}
		memberIndices = append(memberIndices, subIdx)
	}
	return s.registerRaceGroup(shadowName, base.Specs, memberIndices)
}

// registerRaceGroup appends the group placeholder upstream and wires the
// tag/group mappings. Returns the placeholder index.
func (s *Dns) registerRaceGroup(tag string, specs []string, memberIndices []uint8) (uint8, error) {
	if len(s.upstream) >= int(consts.OutboundUserDefinedMax) {
		return 0, fmt.Errorf("too many upstreams")
	}
	placeholder := uint8(len(s.upstream))
	dummy, err := url.Parse("race://" + tag)
	if err != nil {
		dummy = &url.URL{Scheme: "race", Host: tag}
	}
	rg := &raceGroup{
		Tag:      tag,
		Specs:    specs,
		Indices:  memberIndices,
		Upstream: &Upstream{Scheme: UpstreamScheme_Race, Hostname: tag, Label: "race:" + tag},
	}
	s.upstream = append(s.upstream, &UpstreamResolver{
		Raw:       dummy,
		raceGroup: rg,
	})
	if s.raceGroups == nil {
		s.raceGroups = map[uint8]*raceGroup{}
	}
	s.raceGroups[placeholder] = rg
	return placeholder, nil
}

func (s *Dns) CheckUpstreamsFormat() error {
	for i, upstream := range s.upstream {
		// Skip race placeholder upstreams; they use a synthetic "race://" URL
		// and are never resolved directly.
		if s.raceGroups[uint8(i)] != nil {
			continue
		}
		_, _, _, _, err := ParseRawUpstream(upstream.Raw)
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *Dns) GetUpstream(upstreamIndex consts.DnsRequestOutboundIndex) (upstream *Upstream, err error) {
	return s.upstreamOrRaceGroup(uint8(upstreamIndex))
}

// ForEachResolvedUpstream visits every already-resolved non-race, non-static
// upstream without triggering new DNS resolution. Used after ReplayDomainBitmaps
// to re-register upstream hostnames in domain_routing_map.
func (s *Dns) ForEachResolvedUpstream(fn func(*Upstream)) {
	if s == nil || fn == nil {
		return
	}
	for i, r := range s.upstream {
		if r == nil || s.raceGroups[uint8(i)] != nil {
			continue
		}
		up := r.peekUpstream()
		if up == nil || up.Scheme == UpstreamScheme_Static || up.IsRaceGroup() {
			continue
		}
		fn(up)
	}
}

// ForEachUpstreamLabel visits the metric label of every configured upstream,
// including static and not-yet-resolved upstreams. It never performs network
// resolution. Race placeholders are skipped because their members are separate
// upstream entries and are visited themselves.
func (s *Dns) ForEachUpstreamLabel(fn func(string)) {
	if s == nil || fn == nil {
		return
	}
	for i, r := range s.upstream {
		if r == nil || s.raceGroups[uint8(i)] != nil {
			continue
		}
		up := r.peekUpstream()
		if up != nil {
			if !up.IsRaceGroup() {
				fn(up.Label)
			}
			continue
		}
		if r.Raw == nil {
			continue
		}
		scheme, hostname, port, path, err := ParseRawUpstream(r.Raw)
		if err != nil {
			continue
		}
		fn(string(scheme) + "://" + net.JoinHostPort(hostname, strconv.Itoa(int(port))) + path)
	}
}

// CanSelectAsIs reports whether request routing can still select the dynamic
// AsIs upstream (via a rule or the request fallback). Response routing has no
// AsIs target, so only the request matcher matters.
func (s *Dns) CanSelectAsIs() bool {
	return s != nil && s.reqMatcher != nil && s.reqMatcher.CanSelectAsIs()
}

// upstreamOrRaceGroup resolves an upstream index that may denote a race group.
// A race group yields its synthetic group upstream with Members attached - the
// placeholder resolver itself must never be resolved, its dummy "race://" URL
// has no scheme any forwarder understands.
func (s *Dns) upstreamOrRaceGroup(idx uint8) (upstream *Upstream, err error) {
	if int(idx) >= len(s.upstream) {
		return nil, fmt.Errorf("bad upstream index: %v not in [0, %v]", idx, len(s.upstream)-1)
	}
	r := s.upstream[idx]
	if r.raceGroup != nil {
		if upstream = r.raceGroup.readyUpstream.Load(); upstream == nil {
			upstream = s.raceGroupUpstream(idx)
		}
		if upstream == nil {
			return nil, fmt.Errorf("race group at index %d has no usable member", idx)
		}
		return upstream, nil
	}
	return r.GetUpstream()
}

// raceGroupMembers resolves a race group's members once and caches them.
// Returns nil when the index is not a race group or a member fails to resolve.
func (s *Dns) raceGroupMembers(idx uint8) []*Upstream {
	s.raceMu.RLock()
	g := s.raceGroups[idx]
	if g == nil {
		s.raceMu.RUnlock()
		return nil
	}
	members := g.Members
	s.raceMu.RUnlock()
	if members != nil {
		return members
	}
	// Indices are written at config load and never mutated, so they are safe to
	// read without the lock. Resolution itself can block on the network, so it
	// happens outside the lock; concurrent resolvers duplicate the work and
	// agree on the result.
	resolved := make([]*Upstream, 0, len(g.Indices))
	for _, subIdx := range g.Indices {
		up, err := s.upstream[subIdx].GetUpstream()
		if err != nil {
			return nil
		}
		resolved = append(resolved, up)
	}
	s.raceMu.Lock()
	if g.Members == nil {
		g.Members = resolved
		if g.Upstream != nil {
			g.Upstream.RaceGroup = &RaceGroup{Tag: g.Tag, Members: resolved}
			g.readyUpstream.Store(g.Upstream)
		}
	}
	s.raceMu.Unlock()
	return resolved
}

// raceGroupUpstream returns the synthetic group upstream for a race placeholder
// index, with its members attached, or nil when the index is not a race group
// or its members cannot be resolved.
func (s *Dns) raceGroupUpstream(idx uint8) *Upstream {
	// Fast path: s.raceGroups is immutable after config load and readyUpstream
	// is published once Members are attached — zero mutex locks on steady-state
	// DNS queries.
	g := s.raceGroups[idx]
	if g == nil || g.Upstream == nil {
		return nil
	}
	if up := g.readyUpstream.Load(); up != nil {
		return up
	}
	if len(s.raceGroupMembers(idx)) == 0 {
		return nil
	}
	return g.Upstream
}

// GetRaceUpstreams returns the resolved member upstreams of a race group,
// resolving them lazily on first call. Returns nil if this index is not a race
// group.
func (s *Dns) GetRaceUpstreams(upstreamIndex consts.DnsRequestOutboundIndex) []*Upstream {
	return s.raceGroupMembers(uint8(upstreamIndex))
}

func (s *Dns) HasResponseRules() bool {
	return s.hasResponseRules
}

func (s *Dns) UpdateStaticEntry(name string, entry *config.DnsStaticEntry) error {
	if s == nil {
		return fmt.Errorf("the entry '%s' doesn't exist", name)
	}
	if entry == nil {
		return fmt.Errorf("static entry '%s' is nil", name)
	}
	s.staticEntriesMu.Lock()
	defer s.staticEntriesMu.Unlock()
	slot, ok := s.staticEntries[name]
	if !ok {
		return fmt.Errorf("the entry '%s' doesn't exist", name)
	}
	updated := *entry
	// If new TTL is 0, keep the old TTL.
	if updated.TTL == 0 {
		if old := slot.compiled.Load(); old != nil && old.Entry != nil {
			updated.TTL = old.Entry.TTL
		}
	}
	slot.compiled.Store(compileStaticEntry(name, updated))
	return nil
}

func (s *Dns) GetStaticEntries() map[string]*config.DnsStaticEntry {
	if s == nil || len(s.staticEntries) == 0 {
		return make(map[string]*config.DnsStaticEntry)
	}
	// Return a copy to avoid race conditions.
	result := make(map[string]*config.DnsStaticEntry, len(s.staticEntries))
	for k, slot := range s.staticEntries {
		if c := slot.compiled.Load(); c != nil {
			result[k] = c.Entry
		}
	}
	return result
}

func (s *Dns) GetStaticEntry(name string) (*config.DnsStaticEntry, bool) {
	if c, ok := s.GetCompiledStaticEntry(name); ok {
		return c.Entry, true
	}
	return nil, false
}

func (s *Dns) GetCompiledStaticEntry(name string) (*CompiledStaticEntry, bool) {
	if s == nil {
		return nil, false
	}
	if slot, ok := s.staticEntries[name]; ok {
		if c := slot.compiled.Load(); c != nil {
			return c, true
		}
	}
	return nil, false
}

func (s *Dns) RequestSelect(qname string, qtype uint16, srcMac [6]byte, srcIp netip.Addr) (upstreamIndex consts.DnsRequestOutboundIndex, err error) {
	// Route.
	upstreamIndex, err = s.reqMatcher.Match(qname, qtype, srcMac, srcIp)
	if err != nil {
		return 0, err
	}
	// nil indicates AsIs.
	if upstreamIndex == consts.DnsRequestOutboundIndex_AsIs ||
		upstreamIndex == consts.DnsRequestOutboundIndex_Reject {
		return upstreamIndex, nil
	}
	if int(upstreamIndex) >= len(s.upstream) {
		return 0, fmt.Errorf("bad upstream index: %v not in [0, %v]", upstreamIndex, len(s.upstream)-1)
	}
	return upstreamIndex, nil
}

// HasClientRequestRules returns whether the request routing uses client-specific matchers (mac or sip).
func (s *Dns) HasClientRequestRules() bool {
	return len(s.reqMatcher.macSet) > 0 || len(s.reqMatcher.sourceIpSet) > 0
}

// HasClientResponseRules returns whether response routing depends on client identity (mac or sip).
func (s *Dns) HasClientResponseRules() bool {
	return s != nil && s.respMatcher != nil && (len(s.respMatcher.macSet) > 0 || len(s.respMatcher.sourceIpSet) > 0)
}

func (s *Dns) ResponseSelect(qname string, qtype uint16, ips []netip.Addr, rcode uint16, fromUpstream *Upstream, srcMac [6]byte, srcIp netip.Addr) (upstreamIndex consts.DnsResponseOutboundIndex, upstream *Upstream, err error) {
	// Prepare routing.
	from := consts.DnsRequestOutboundIndex_AsIs
	if fromUpstream != nil && !fromUpstream.IsAsIs {
		if m := s.upstream2Index.Load(); m != nil {
			if idx, ok := (*m)[fromUpstream]; ok {
				from = consts.DnsRequestOutboundIndex(idx)
			}
		}
	}
	// Route.
	upstreamIndex, err = s.respMatcher.Match(qname, qtype, ips, from, srcMac, srcIp, rcode)
	if err != nil {
		return 0, nil, err
	}
	// Get corresponding upstream if upstream is neither 'accept' nor 'reject'.
	if !upstreamIndex.IsReserved() {
		if int(upstreamIndex) >= len(s.upstream) {
			return 0, nil, fmt.Errorf("bad upstream index: %v not in [0, %v]", upstreamIndex, len(s.upstream)-1)
		}
		// Resolves a race-group target into its synthetic group upstream with
		// Members attached, so callers can expand it without special cases.
		upstream, err = s.upstreamOrRaceGroup(uint8(upstreamIndex))
		if err != nil {
			return 0, nil, err
		}
	} else {
		// Assign explicitly to let coder know.
		upstream = nil
	}
	return upstreamIndex, upstream, nil
}

// addUpstreamResolver appends one upstream resolver and returns the index the
// name-to-id map should record. outbound is the via binding (0xFF for none).
func (s *Dns) addUpstreamResolver(rawURL *url.URL, outbound uint8, onReady func(*Upstream)) (uint8, error) {
	if len(s.upstream) >= int(consts.OutboundUserDefinedMax) {
		return 0, fmt.Errorf("too many upstreams")
	}
	index := uint8(len(s.upstream))
	idx := int(index)
	r := &UpstreamResolver{
		Raw: rawURL,
		FinishInitCallback: func(raw *url.URL, upstream *Upstream) {
			upstream.Outbound = consts.OutboundIndex(outbound)
			if onReady != nil {
				onReady(upstream)
			}
			s.upstream2IndexMu.Lock()
			cur := s.upstream2Index.Load()
			n := 1
			if cur != nil {
				n = len(*cur) + 1
			}
			next := make(map[*Upstream]int, n)
			if cur != nil {
				for k, v := range *cur {
					next[k] = v
				}
			}
			next[upstream] = idx
			s.upstream2Index.Store(&next)
			s.upstream2IndexMu.Unlock()
		},
	}
	s.upstream = append(s.upstream, r)
	return index, nil
}
