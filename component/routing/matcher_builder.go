/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package routing

import (
	"fmt"
	"strconv"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/pkg/config_parser"
	log "github.com/daeuniverse/dae/pkg/logger"
)

type DomainSet struct {
	Key       consts.RoutingDomainKey
	RuleIndex int
	Domains   []string
}

// MaxRuleIndex returns the highest RuleIndex among domainSets, or -1 if empty.
func MaxRuleIndex(domainSets []DomainSet) int {
	max := -1
	for _, ds := range domainSets {
		if ds.RuleIndex > max {
			max = ds.RuleIndex
		}
	}
	return max
}

type Outbound struct {
	Name string
	Mark uint32
	Must bool
}

type RulesBuilder struct {
	parsers map[string]FunctionParser
}

func NewRulesBuilder() *RulesBuilder {
	return &RulesBuilder{
		parsers: make(map[string]FunctionParser),
	}
}

func (b *RulesBuilder) RegisterFunctionParser(funcName string, parser FunctionParser) {
	b.parsers[funcName] = parser
}

func (b *RulesBuilder) Apply(rules []*config_parser.RoutingRule) (err error) {
	for _, rule := range rules {
		log.Debugln("[rule]", rule.String(true, false, false))
		outbound, err := ParseOutbound(&rule.Outbound)
		if err != nil {
			return err
		}

		// Validate all predicates and handle empty expansions (e.g. geosite/
		// mmdb/geoip yielding 0 entries) BEFORE emitting any match sets so we
		// never leave a dangling OutboundLogicalAnd or widen a conjunction rule.
		hasEmpty := false
		for _, f := range rule.AndFunctions {
			if _, ok := b.parsers[f.Name]; !ok {
				return fmt.Errorf("unknown function: %v", f.Name)
			}
			if len(f.Params) == 0 {
				hasEmpty = true
			}
		}
		funcs := rule.AndFunctions
		if hasEmpty {
			skipRule := false
			filtered := make([]*config_parser.Function, 0, len(rule.AndFunctions))
			for _, f := range rule.AndFunctions {
				if len(f.Params) == 0 {
					if !f.Not {
						log.Warnf("[rule] skipping %q: predicate %q expanded to 0 entries", rule.String(true, false, false), f.String(false, false, false))
						skipRule = true
						break
					}
					// Negated empty predicate (!empty) is vacuously true; omit it.
					continue
				}
				filtered = append(filtered, f)
			}
			if skipRule {
				continue
			}
			if len(filtered) == 0 {
				return fmt.Errorf("routing rule %q has no effective predicates after expansion", rule.String(true, false, false))
			}
			funcs = filtered
		}

		// rule is like: domain(domain:baidu.com) && port(443) -> proxy
		for iFunc, f := range funcs {
			// f is like: domain(domain:baidu.com)
			functionParser := b.parsers[f.Name]
			paramValueGroups, keyOrder := groupParamValuesByKey(f.Params)
			for jMatchSet, key := range keyOrder {
				paramValueGroup := paramValueGroups[key]
				// Preprocess the outbound.
				overrideOutbound := &Outbound{
					Name: consts.OutboundLogicalOr.String(),
					Mark: outbound.Mark,
					Must: outbound.Must,
				}
				if jMatchSet == len(keyOrder)-1 {
					overrideOutbound.Name = consts.OutboundLogicalAnd.String()
					if iFunc == len(funcs)-1 {
						overrideOutbound.Name = outbound.Name
					}
				}

				{
					// Debug
					symNot := ""
					if f.Not {
						symNot = "!"
					}
					log.Tracef("\t%v%v(%v) -> %v", symNot, f.Name, key, overrideOutbound.Name)
				}

				if err = functionParser(f, key, paramValueGroup, overrideOutbound); err != nil {
					return fmt.Errorf("failed to parse '%v': %w", f.String(false, false, false), err)
				}
			}
		}
	}
	return nil
}

func groupParamValuesByKey(params []*config_parser.Param) (keyToValues map[string][]string, keyOrder []string) {
	groups := make(map[string][]string)
	for _, param := range params {
		if _, ok := groups[param.Key]; !ok {
			keyOrder = append(keyOrder, param.Key)
		}
		groups[param.Key] = append(groups[param.Key], param.Val)
	}
	return groups, keyOrder
}

func ParseOutbound(rawOutbound *config_parser.Function) (outbound *Outbound, err error) {
	outbound = &Outbound{
		Name: rawOutbound.Name,
		Mark: 0,
		Must: false,
	}
	// Handle special function as outbound: static(entry_name)
	// When the outbound is a function like "static(acme)", extract the first param as the name.
	// Skip the first param for static function.
	if rawOutbound.Name == consts.Function_Static {
		if len(rawOutbound.Params) != 1 {
			return nil, fmt.Errorf("'static' upstream takes only one parameter")
		}
		outbound.Name = rawOutbound.Params[0].Val
		return outbound, nil
	}
	// Handle race() function: no longer supported as a routing-rule outbound.
	// Race groups are defined in the "upstream" section instead
	// (race_dns: 'race(udp://1.1.1.1:53,udp://8.8.8.8:53)') and referenced by tag.
	if rawOutbound.Name == consts.Function_Race {
		return nil, fmt.Errorf("race(...) in dns routing is no longer supported: define a race group in the \"upstream\" section and route to it by tag")
	}
	for _, p := range rawOutbound.Params {
		switch p.Key {
		case consts.OutboundParam_Mark:
			var _mark uint64
			_mark, err = strconv.ParseUint(p.Val, 0, 32)
			if err != nil {
				return nil, fmt.Errorf("failed to parse mark: %v", err)
			}
			outbound.Mark = uint32(_mark)
		case consts.OutboundParam_Via:
			// DNS upstream binding: proxy_dns(via: sg) -> outbound.Name = "proxy_dns(sg)"
			outbound.Name = rawOutbound.Name + "(" + p.Val + ")"
		case "":
			if p.Val == "must" {
				outbound.Must = true
			} else {
				return nil, fmt.Errorf("unknown outbound param: %v", p.Val)
			}
		default:
			return nil, fmt.Errorf("unknown outbound param key: %v", p.Key)
		}
	}
	return outbound, nil
}
