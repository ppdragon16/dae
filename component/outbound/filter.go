/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package outbound

import (
	"fmt"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/dae/pkg/config_parser"
	log "github.com/daeuniverse/dae/pkg/logger"
	D "github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol/direct"
	"github.com/dlclark/regexp2"
)

const (
	FilterInput_Name            = "name"
	FilterInput_SubscriptionTag = "subtag"
)

const (
	FilterKey_Name_Regex   = "regex"
	FilterKey_Name_Keyword = "keyword"

	FilterInput_SubscriptionTag_Regex = "regex"
)

// filterRegexMatchTimeout bounds one regexp2 match against a node name or a
// subscription tag. Both come from a subscription, i.e. from outside the
// config's control: a backtracking pattern (or a pathological name) would
// otherwise run unbounded, and the filter runs once per node per filter line.
// dae_next bounds it at the same value. A match that exceeds the bound is an
// error, not a miss: failing to decide must not silently include a node.
const filterRegexMatchTimeout = 50 * time.Millisecond

// NodeInfo stores the original node information for lazy creation
type NodeInfo struct {
	Link          string
	Property      *dialer.Property
	Dialers       []D.Dialer
	CreatedDialer *dialer.Dialer
	// selected is set when this node is matched by a group during
	// FilterAndAnnotateOwners. ControlPlane keeps only selected links for
	// transport hot updates, so unused subscription nodes do not stay cached.
	selected bool
	// tfo caches whether the first-hop link requested TCP Fast Open (tfo=true
	// / tcp_fast_open=true) so chained next_hop nodes inherit the first hop's
	// setting instead of re-parsing a concatenated "hop1->hop2" link string.
	tfo bool
}

// nodeRequestsTfo reports whether a node link opted into TCP Fast Open via a
// tfo=true query parameter (tcp_fast_open accepted as an alias). TFO requires
// the node's server listener to have it enabled too; it only affects the
// first-hop TCP connection, so chained hops keep the plain dialer.
func nodeRequestsTfo(link string) bool {
	u, err := url.Parse(link)
	if err != nil {
		return false
	}
	raw := u.Query().Get("tfo")
	if raw == "" {
		raw = u.Query().Get("tcp_fast_open")
	}
	enabled, err := strconv.ParseBool(raw)
	return err == nil && enabled
}

func (n *NodeInfo) createDialerIfNeeded(option *dialer.GlobalOption, d netproxy.Dialer) (*dialer.Dialer, error) {
	if n.CreatedDialer == nil {
		if d == direct.Direct && n.tfo {
			// First hop only: a TFO dialer defers the connection to the first
			// write, so it must not be handed to a next-hop node as its
			// transport, and the check funcs (which write a real probe) keep
			// working unchanged.
			d = direct.TfoDirect
		}
		base := d
		for _, dialer := range n.Dialers {
			next, err := dialer.Dialer(&option.ExtraOption, d)
			if err != nil {
				if d != nil && d != base {
					_ = d.Disconnect()
				}
				return nil, err
			}
			d = next
		}
		n.CreatedDialer = dialer.NewDialer(d, option, n.Property, true)
	}
	return n.CreatedDialer, nil
}

type DialerSet struct {
	option       *dialer.GlobalOption
	nodeInfos    []*NodeInfo
	nodeInfosMap map[dialer.Property]*NodeInfo
	// reusable lets a hot transport update keep wrappers whose underlying
	// dialer is unaffected, avoiding construction of a replacement that would
	// be discarded immediately.
	reusable      map[dialer.Property]*dialer.Dialer
	groupResolver GroupResolver
	groupDialers  map[string]*GroupDialer
}

// SetGroupResolver configures the lookup used when constructing GroupDialers
// for via references.
func (s *DialerSet) SetGroupResolver(resolver GroupResolver) {
	if s == nil {
		return
	}
	s.groupResolver = resolver
}

// NormalizeVia trims and validates a via target, returning ""
// for empty or "direct" (no-op / opt-out) and an error for "block".
func NormalizeVia(groupVia, annoVia string) (string, error) {
	target := strings.TrimSpace(annoVia)
	if target == "" {
		target = strings.TrimSpace(groupVia)
	}
	if target == "" || target == consts.OutboundDirect.String() {
		return "", nil
	}
	if target == consts.OutboundBlock.String() {
		return "", fmt.Errorf(`via cannot be %q`, target)
	}
	return target, nil
}

func (s *DialerSet) groupDialer(name string) (netproxy.Dialer, error) {
	if s.groupResolver == nil {
		return nil, fmt.Errorf("via %q requires a group resolver", name)
	}
	if s.groupDialers == nil {
		s.groupDialers = make(map[string]*GroupDialer)
	}
	gd, ok := s.groupDialers[name]
	if !ok {
		gd = NewGroupDialer(name, s.groupResolver)
		s.groupDialers[name] = gd
	}
	return gd, nil
}

// AddReusableDialer makes future node creation reuse d without constructing a
// new underlying dialer for the same Property.
func (s *DialerSet) AddReusableDialer(d *dialer.Dialer) {
	if s == nil || d == nil || d.Property == nil {
		return
	}
	if s.reusable == nil {
		s.reusable = make(map[dialer.Property]*dialer.Dialer)
	}
	s.reusable[*d.Property] = d
}

func (s *DialerSet) createDialerIfNeededWithBase(nodeInfo *NodeInfo, base netproxy.Dialer) (*dialer.Dialer, error) {
	if nodeInfo.CreatedDialer == nil {
		if d, ok := s.reusable[*nodeInfo.Property]; ok {
			nodeInfo.CreatedDialer = d
			return d, nil
		}
	}
	return nodeInfo.createDialerIfNeeded(s.option, base)
}

// sortedSubscriptionTags returns the tag map's keys in a stable order so the
// dialer list (and therefore what fixed(N) selects) is reproducible across
// builds and reloads despite Go's randomized map iteration.
func sortedSubscriptionTags(tagToNodeList map[string][]string) []string {
	tags := make([]string, 0, len(tagToNodeList))
	for tag := range tagToNodeList {
		tags = append(tags, tag)
	}
	sort.Strings(tags)
	return tags
}

func NewDialerSetFromLinks(option *dialer.GlobalOption, tagToNodeList map[string][]string) *DialerSet {
	s := &DialerSet{
		option:    option,
		nodeInfos: make([]*NodeInfo, 0),
		reusable:  make(map[dialer.Property]*dialer.Dialer),
	}
	// Map iteration order is randomized, which made the dialer order (and
	// therefore what fixed(0) selects — documented in example.dae as "the first
	// node from the group") differ between builds and reloads. Iterate the tags
	// in a stable order instead. (Port of kdae 69ac2234, inherited from
	// upstream.)
	for _, subscriptionTag := range sortedSubscriptionTags(tagToNodeList) {
		nodes := tagToNodeList[subscriptionTag]
		for _, node := range nodes {
			d, p, err := D.NewFromLink(node)
			if err != nil {
				log.Warnf("failed to parse node %v: %v", node, err)
				continue
			}
			nodeInfo := &NodeInfo{
				Link: node,
				Property: &dialer.Property{
					Property:        *p,
					SubscriptionTag: subscriptionTag,
				},
				Dialers: d,
				tfo:     nodeRequestsTfo(node),
			}
			s.nodeInfos = append(s.nodeInfos, nodeInfo)
		}
	}
	return s
}

func (s *DialerSet) filterHit(nodeInfo *NodeInfo, filters []*config_parser.Function) (hit bool, err error) {
	return s.filterHitWithCache(nodeInfo, filters, nil)
}

func compileFilterRegex(pattern string, cache map[string]*regexp2.Regexp) (*regexp2.Regexp, error) {
	if cache != nil {
		if re, ok := cache[pattern]; ok {
			return re, nil
		}
	}
	re, err := regexp2.Compile(pattern, 0)
	if err != nil {
		return nil, err
	}
	re.MatchTimeout = filterRegexMatchTimeout
	if cache != nil {
		cache[pattern] = re
	}
	return re, nil
}

func matchFilterRegex(filter *config_parser.Function, pattern, target string, cache map[string]*regexp2.Regexp) (bool, error) {
	regex, err := compileFilterRegex(pattern, cache)
	if err != nil {
		return false, fmt.Errorf("bad regexp in filter %v: %w", filter.String(false, true, true), err)
	}
	matched, merr := regex.MatchString(target)
	if merr != nil {
		// regexp2 puts the matched input in its error, and that input can be a
		// link carrying credentials: report the filter line, never the value.
		return false, fmt.Errorf("filter %v: regexp timed out", filter.String(false, true, true))
	}
	return matched, nil
}

func (s *DialerSet) filterHitWithCache(nodeInfo *NodeInfo, filters []*config_parser.Function, regexCache map[string]*regexp2.Regexp) (hit bool, err error) {
	if len(filters) == 0 {
		// No filter.
		return true, nil
	}

	// Example
	// filter: name(regex:'^.*hk.*$', keyword:'sg') && name(keyword:'disney')
	// filter: !name(regex: 'HK|TW|SG') && name(keyword: disney)
	// filter: subtag(my_sub, regex:^my_, regex:my_)

	// And
	for _, filter := range filters {
		var subFilterHit bool

		switch filter.Name {
		case FilterInput_Name:
			// Or
		loop:
			for _, param := range filter.Params {
				switch param.Key {
				case FilterKey_Name_Regex:
					matched, err := matchFilterRegex(filter, param.Val, nodeInfo.Property.Name, regexCache)
					if err != nil {
						return false, err
					}
					if matched {
						subFilterHit = true
						break loop
					}
				case FilterKey_Name_Keyword:
					if strings.Contains(nodeInfo.Property.Name, param.Val) {
						subFilterHit = true
						break loop
					}
				case "":
					if nodeInfo.Property.Name == param.Val {
						subFilterHit = true
						break loop
					}
				default:
					return false, fmt.Errorf(`unsupported filter key "%v" in "filter: %v()"`, param.Key, filter.Name)
				}
			}
		case FilterInput_SubscriptionTag:
			// Or
		loop2:
			for _, param := range filter.Params {
				switch param.Key {
				case FilterInput_SubscriptionTag_Regex:
					matched, err := matchFilterRegex(filter, param.Val, nodeInfo.Property.SubscriptionTag, regexCache)
					if err != nil {
						return false, err
					}
					if matched {
						subFilterHit = true
						break loop2
					}
				case "":
					// Full
					if nodeInfo.Property.SubscriptionTag == param.Val {
						subFilterHit = true
						break loop2
					}
				default:
					return false, fmt.Errorf(`unsupported filter key "%v" in "filter: %v()"`, param.Key, filter.Name)
				}
			}

		default:
			return false, fmt.Errorf(`unsupported filter input type: "%v"`, filter.Name)
		}

		if subFilterHit == filter.Not {
			return false, nil
		}
	}
	return true, nil
}

func (s *DialerSet) createDialerForNode(nodeInfo, nextHopInfo *NodeInfo, via string) (*dialer.Dialer, error) {
	nodeInfo.selected = true
	if nextHopInfo == nil && via == "" {
		d, err := s.createDialerIfNeededWithBase(nodeInfo, direct.Direct)
		if err != nil {
			log.Infof("failed to create dialer for node %v: %v", nodeInfo.Link, err)
			return nil, err
		}
		return d, nil
	}
	var base netproxy.Dialer = direct.Direct
	if via != "" {
		var err error
		base, err = s.groupDialer(via)
		if err != nil {
			return nil, err
		}
	}
	property := *nodeInfo.Property
	property.Via = via
	dialers := nodeInfo.Dialers
	link := nodeInfo.Link
	if nextHopInfo != nil {
		nextHopInfo.selected = true
		property.Name = fmt.Sprintf("%s->%s", nodeInfo.Property.Name, nextHopInfo.Property.Name)
		property.Protocol = fmt.Sprintf("%s->%s", nodeInfo.Property.Protocol, nextHopInfo.Property.Protocol)
		property.Address = fmt.Sprintf("%s->%s", nodeInfo.Property.Address, nextHopInfo.Property.Address)
		dialers = slices.Concat(nodeInfo.Dialers, nextHopInfo.Dialers)
		link = fmt.Sprintf("%s->%s", nodeInfo.Link, nextHopInfo.Link)
	}
	if s.nodeInfosMap == nil {
		s.nodeInfosMap = make(map[dialer.Property]*NodeInfo)
	}
	derivedInfo, ok := s.nodeInfosMap[property]
	if !ok {
		derivedInfo = &NodeInfo{
			Property: &property,
			Dialers:  dialers,
			Link:     link,
			tfo:      nodeInfo.tfo && via == "",
		}
		s.nodeInfosMap[property] = derivedInfo
	}
	d, err := s.createDialerIfNeededWithBase(derivedInfo, base)
	if err != nil {
		log.Infof("failed to create dialer for node %v: %v", derivedInfo.Link, err)
		return nil, err
	}
	return d, nil
}

// FilterAndAnnotateOwners is FilterAndAnnotate plus, for each dialer, the index
// of the filter line whose annotation it received. A dialer takes the
// annotation of the *first* filter line it matches, and one line can cover many
// dialers -- so this index is what "the priority defined in the config" means:
// the control API groups dialers by it and rewrites that line when a priority is
// persisted.
func (s *DialerSet) FilterAndAnnotateOwners(filters [][]*config_parser.Function, annotations [][]*config_parser.Param, nextHop, via string) (dialers []*dialer.Dialer, filterAnnotations []*dialer.Annotation, owners []int, err error) {
	if len(filters) != len(annotations) {
		return nil, nil, nil, fmt.Errorf("[CODE BUG]: unmatched annotations length: %v filters and %v annotations", len(filters), len(annotations))
	}

	groupVia, err := NormalizeVia(via, "")
	if err != nil {
		return nil, nil, nil, err
	}
	if len(filters) == 0 && groupVia != "" && s.groupResolver == nil {
		return nil, nil, nil, fmt.Errorf("via %q requires a group resolver", groupVia)
	}

	// Find NextHop dialer if specified
	nextHopInfo, err := s.findNextHop(nextHop)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to find next_hop '%s': %w", nextHop, err)
	}

	// Precompile regexes once per FilterAndAnnotateOwners call instead of
	// recompiling on every (node x filter) pair.
	var regexCache map[string]*regexp2.Regexp
	var parsedAnnos []*dialer.Annotation
	if len(filters) > 0 {
		regexCache = make(map[string]*regexp2.Regexp)
		parsedAnnos = make([]*dialer.Annotation, len(annotations))
	}

nextDialerLoop:
	for _, nodeInfo := range s.nodeInfos {
		if len(filters) == 0 {
			d, err := s.createDialerForNode(nodeInfo, nextHopInfo, groupVia)
			if err != nil {
				continue
			}
			dialers = append(dialers, d)
			filterAnnotations = append(filterAnnotations, &dialer.Annotation{})
			owners = append(owners, -1) // no filter line: no annotation to persist
			continue
		}
		// Hit any.
		for j, filter := range filters {
			hit, err := s.filterHitWithCache(nodeInfo, filter, regexCache)
			if err != nil {
				return nil, nil, nil, err
			}
			if hit {
				anno := parsedAnnos[j]
				if anno == nil {
					anno, err = dialer.NewAnnotation(annotations[j])
					if err != nil {
						return nil, nil, nil, fmt.Errorf("apply filter annotation: %w", err)
					}
					if _, err := NormalizeVia(groupVia, anno.Via); err != nil {
						return nil, nil, nil, fmt.Errorf("apply filter annotation: %w", err)
					}
					parsedAnnos[j] = anno
				}
				effectiveVia := groupVia
				if anno.Via != "" {
					if anno.Via == consts.OutboundDirect.String() {
						effectiveVia = ""
					} else {
						effectiveVia = anno.Via
					}
				}
				if effectiveVia != "" && s.groupResolver == nil {
					return nil, nil, nil, fmt.Errorf("via %q requires a group resolver", effectiveVia)
				}
				// Create dialer if it hasn't been created yet (skip standalone
				// first-hop wrapper when chaining with next_hop or via to avoid leaking it).
				d, err := s.createDialerForNode(nodeInfo, nextHopInfo, effectiveVia)
				if err != nil {
					continue nextDialerLoop
				}

				dialers = append(dialers, d)
				filterAnnotations = append(filterAnnotations, anno)
				owners = append(owners, j)
				continue nextDialerLoop
			}
		}
	}
	return dialers, filterAnnotations, owners, nil
}

// SelectedLinks returns the original links of nodes selected by any group
// processed through FilterAndAnnotateOwners, grouped by subscription tag and
// preserving DialerSet's stable node order.
func (s *DialerSet) SelectedLinks() map[string][]string {
	out := make(map[string][]string)
	for _, nodeInfo := range s.nodeInfos {
		if !nodeInfo.selected || nodeInfo.Property == nil {
			continue
		}
		tag := nodeInfo.Property.SubscriptionTag
		out[tag] = append(out[tag], nodeInfo.Link)
	}
	return out
}

func (s *DialerSet) findNextHop(nextHop string) (*NodeInfo, error) {
	if nextHop == "" {
		return nil, nil
	}
	// Search for the next hop node by name
	for _, nodeInfo := range s.nodeInfos {
		if nodeInfo.Property.Name == nextHop {
			return nodeInfo, nil
		}
	}
	return nil, fmt.Errorf("next_hop node '%s' not found", nextHop)
}
