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

	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/dae/pkg/config_parser"
	D "github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol/direct"
	"github.com/dlclark/regexp2"
	log "github.com/sirupsen/logrus"
)

const (
	FilterInput_Name            = "name"
	FilterInput_SubscriptionTag = "subtag"
	FilterInput_Link            = "link"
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
		if d == direct.Direct && nodeRequestsTfo(n.Link) {
			// First hop only: a TFO dialer defers the connection to the first
			// write, so it must not be handed to a next-hop node as its
			// transport, and the check funcs (which write a real probe) keep
			// working unchanged.
			d = direct.TfoDirect
		}
		for _, dialer := range n.Dialers {
			var err error
			d, err = dialer.Dialer(&option.ExtraOption, d)
			if err != nil {
				return nil, err
			}
		}
		n.CreatedDialer = dialer.NewDialer(d, option, n.Property, true)
	}
	return n.CreatedDialer, nil
}

type DialerSet struct {
	option       *dialer.GlobalOption
	nodeInfos    []*NodeInfo
	nodeInfosMap map[dialer.Property]*NodeInfo
	nodeToTagMap map[*dialer.Dialer]string // Only for created dialers
	// reusable lets a hot transport update keep wrappers whose underlying
	// dialer is unaffected, avoiding construction of a replacement that would
	// be discarded immediately.
	reusable map[dialer.Property]*dialer.Dialer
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

func (s *DialerSet) createDialerIfNeeded(nodeInfo *NodeInfo) (*dialer.Dialer, error) {
	if nodeInfo.CreatedDialer == nil {
		if d, ok := s.reusable[*nodeInfo.Property]; ok {
			nodeInfo.CreatedDialer = d
			return d, nil
		}
	}
	return nodeInfo.createDialerIfNeeded(s.option, direct.Direct)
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
		option:       option,
		nodeInfos:    make([]*NodeInfo, 0),
		nodeInfosMap: make(map[dialer.Property]*NodeInfo),
		nodeToTagMap: make(map[*dialer.Dialer]string),
		reusable:     make(map[dialer.Property]*dialer.Dialer),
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
			}
			s.nodeInfos = append(s.nodeInfos, nodeInfo)
			s.nodeInfosMap[*nodeInfo.Property] = nodeInfo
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
					regex, err := compileFilterRegex(param.Val, regexCache)
					if err != nil {
						return false, fmt.Errorf("bad regexp in filter %v: %w", filter.String(false, true, true), err)
					}
					matched, merr := regex.MatchString(nodeInfo.Property.Name)
					if merr != nil {
						// regexp2 puts the matched input in its error, and
						// that input can be a link carrying credentials:
						// report the filter line, never the value.
						return false, fmt.Errorf("filter %v: regexp timed out", filter.String(false, true, true))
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
					regex, err := compileFilterRegex(param.Val, regexCache)
					if err != nil {
						return false, fmt.Errorf("bad regexp in filter %v: %w", filter.String(false, true, true), err)
					}
					matched, merr := regex.MatchString(nodeInfo.Property.SubscriptionTag)
					if merr != nil {
						return false, fmt.Errorf("filter %v: regexp timed out", filter.String(false, true, true))
					}
					if matched {
						subFilterHit = true
						break loop2
					}
					//logrus.Warnln(param.Val, matched, dialer.Name())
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

func (s *DialerSet) FilterAndAnnotate(filters [][]*config_parser.Function, annotations [][]*config_parser.Param, nextHop string) (dialers []*dialer.Dialer, filterAnnotations []*dialer.Annotation, err error) {
	dialers, filterAnnotations, _, err = s.FilterAndAnnotateOwners(filters, annotations, nextHop)
	return dialers, filterAnnotations, err
}

// FilterAndAnnotateOwners is FilterAndAnnotate plus, for each dialer, the index
// of the filter line whose annotation it received. A dialer takes the
// annotation of the *first* filter line it matches, and one line can cover many
// dialers -- so this index is what "the priority defined in the config" means:
// the control API groups dialers by it and rewrites that line when a priority is
// persisted.
func (s *DialerSet) FilterAndAnnotateOwners(filters [][]*config_parser.Function, annotations [][]*config_parser.Param, nextHop string) (dialers []*dialer.Dialer, filterAnnotations []*dialer.Annotation, owners []int, err error) {
	if len(filters) != len(annotations) {
		return nil, nil, nil, fmt.Errorf("[CODE BUG]: unmatched annotations length: %v filters and %v annotations", len(filters), len(annotations))
	}

	// Find NextHop dialer if specified
	nextHopInfo, err := s.findNextHop(nextHop)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to find next_hop '%s': %w", nextHop, err)
	}

	// Precompile regexes once per FilterAndAnnotateOwners call instead of
	// recompiling on every (node x filter) pair.
	var regexCache map[string]*regexp2.Regexp
	if len(filters) > 0 {
		regexCache = make(map[string]*regexp2.Regexp)
	}

nextDialerLoop:
	for _, nodeInfo := range s.nodeInfos {
		if len(filters) == 0 {
			// No filters, create all dialers
			nodeInfo.selected = true
			if nextHopInfo != nil {
				nextHopInfo.selected = true
			}
			var d *dialer.Dialer
			var err error
			if nextHopInfo != nil {
				property := *nodeInfo.Property
				property.Name = fmt.Sprintf("%s->%s", nodeInfo.Property.Name, nextHopInfo.Property.Name)
				property.Protocol = fmt.Sprintf("%s->%s", nodeInfo.Property.Protocol, nextHopInfo.Property.Protocol)
				property.Address = fmt.Sprintf("%s->%s", nodeInfo.Property.Address, nextHopInfo.Property.Address)
				var nextHopNodeInfo *NodeInfo
				var ok bool
				if nextHopNodeInfo, ok = s.nodeInfosMap[property]; !ok {
					nextHopNodeInfo = &NodeInfo{
						Property: &property,
						Dialers:  slices.Concat(nodeInfo.Dialers, nextHopInfo.Dialers),
						Link:     fmt.Sprintf("%s->%s", nodeInfo.Link, nextHopInfo.Link),
					}
					s.nodeInfosMap[property] = nextHopNodeInfo
				}
				d, err = s.createDialerIfNeeded(nextHopNodeInfo)
				if err != nil {
					log.Infof("failed to create dialer for node %v: %v", nextHopNodeInfo.Link, err)
					continue
				}
			} else {
				d, err = s.createDialerIfNeeded(nodeInfo)
				if err != nil {
					log.Infof("failed to create dialer for node %v: %v", nodeInfo.Link, err)
					continue
				}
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
				nodeInfo.selected = true
				if nextHopInfo != nil {
					nextHopInfo.selected = true
				}
				// Create dialer if it hasn't been created yet (skip standalone
				// first-hop wrapper when chaining with next_hop to avoid leaking it).
				var d *dialer.Dialer
				var err error
				if nextHopInfo != nil {
					property := *nodeInfo.Property
					property.Name = fmt.Sprintf("%s->%s", nodeInfo.Property.Name, nextHopInfo.Property.Name)
					property.Protocol = fmt.Sprintf("%s->%s", nodeInfo.Property.Protocol, nextHopInfo.Property.Protocol)
					property.Address = fmt.Sprintf("%s->%s", nodeInfo.Property.Address, nextHopInfo.Property.Address)
					var nextHopNodeInfo *NodeInfo
					var ok bool
					if nextHopNodeInfo, ok = s.nodeInfosMap[property]; !ok {
						nextHopNodeInfo = &NodeInfo{
							Property: &property,
							Dialers:  slices.Concat(nodeInfo.Dialers, nextHopInfo.Dialers),
							Link:     fmt.Sprintf("%s->%s", nodeInfo.Link, nextHopInfo.Link),
						}
						s.nodeInfosMap[property] = nextHopNodeInfo
					}
					d, err = s.createDialerIfNeeded(nextHopNodeInfo)
					if err != nil {
						log.Infof("failed to create dialer for node %v: %v", nextHopNodeInfo.Link, err)
						continue nextDialerLoop
					}
				} else {
					d, err = s.createDialerIfNeeded(nodeInfo)
					if err != nil {
						log.Infof("failed to create dialer for node %v: %v", nodeInfo.Link, err)
						continue nextDialerLoop
					}
				}

				anno, err := dialer.NewAnnotation(annotations[j])
				if err != nil {
					return nil, nil, nil, fmt.Errorf("apply filter annotation: %w", err)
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
