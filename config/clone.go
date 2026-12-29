/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package config

import (
	"slices"

	"github.com/daeuniverse/dae/pkg/config_parser"
)

// Clone returns a deep copy of g.
func (g Global) Clone() Global {
	cp := g
	cp.UdpCheckDns = slices.Clone(g.UdpCheckDns)
	cp.LanInterface = slices.Clone(g.LanInterface)
	cp.WanInterface = slices.Clone(g.WanInterface)
	cp.UdpSniffPorts = slices.Clone(g.UdpSniffPorts)
	return cp
}

func cloneFunctionSlice(in []*config_parser.Function) []*config_parser.Function {
	if in == nil {
		return nil
	}
	out := make([]*config_parser.Function, len(in))
	for i, fn := range in {
		out[i] = fn.Clone()
	}
	return out
}

func cloneParamSlice(in []*config_parser.Param) []*config_parser.Param {
	if in == nil {
		return nil
	}
	out := make([]*config_parser.Param, len(in))
	for i, p := range in {
		out[i] = p.Clone()
	}
	return out
}

func cloneRoutingRules(in []*config_parser.RoutingRule) []*config_parser.RoutingRule {
	if in == nil {
		return nil
	}
	out := make([]*config_parser.RoutingRule, len(in))
	for i, r := range in {
		out[i] = r.Clone()
	}
	return out
}

func cloneFuncOrList(v any) any {
	switch x := v.(type) {
	case nil, string:
		return x
	case *config_parser.Function:
		return x.Clone()
	case []*config_parser.Function:
		return cloneFunctionSlice(x)
	default:
		return v
	}
}

func cloneFunctionOrString(v FunctionOrString) FunctionOrString {
	return cloneFuncOrList(v)
}

func cloneFunctionListOrString(v FunctionListOrString) FunctionListOrString {
	return cloneFuncOrList(v)
}

// Clone returns a deep copy of g.
func (g Group) Clone() Group {
	cp := g
	if g.Filter != nil {
		cp.Filter = make([][]*config_parser.Function, len(g.Filter))
		for i, group := range g.Filter {
			cp.Filter[i] = cloneFunctionSlice(group)
		}
	}
	if g.FilterAnnotation != nil {
		cp.FilterAnnotation = make([][]*config_parser.Param, len(g.FilterAnnotation))
		for i, group := range g.FilterAnnotation {
			cp.FilterAnnotation[i] = cloneParamSlice(group)
		}
	}
	cp.Policy = cloneFunctionListOrString(g.Policy)
	cp.UdpCheckDns = slices.Clone(g.UdpCheckDns)
	return cp
}

// Clone returns a deep copy of e.
func (e DnsStaticEntry) Clone() DnsStaticEntry {
	return DnsStaticEntry{
		A:    slices.Clone(e.A),
		AAAA: slices.Clone(e.AAAA),
		TXT:  slices.Clone(e.TXT),
		TTL:  e.TTL,
	}
}

// Clone returns a deep copy of r.
func (r DnsRequestRouting) Clone() DnsRequestRouting {
	return DnsRequestRouting{
		Rules:    cloneRoutingRules(r.Rules),
		Fallback: cloneFunctionOrString(r.Fallback),
	}
}

// Clone returns a deep copy of r.
func (r DnsResponseRouting) Clone() DnsResponseRouting {
	return DnsResponseRouting{
		Rules:    cloneRoutingRules(r.Rules),
		Fallback: cloneFunctionOrString(r.Fallback),
	}
}

// Clone returns a deep copy of d.
func (d Dns) Clone() Dns {
	cp := d
	cp.FixedDomainTtl = slices.Clone(d.FixedDomainTtl)
	cp.Upstream = slices.Clone(d.Upstream)
	cp.NoOptimisticCache = slices.Clone(d.NoOptimisticCache)
	if d.Static != nil {
		cp.Static = make(map[string]DnsStaticEntry, len(d.Static))
		for k, v := range d.Static {
			cp.Static[k] = v.Clone()
		}
	}
	cp.Routing = DnsRouting{
		Request:  d.Routing.Request.Clone(),
		Response: d.Routing.Response.Clone(),
	}
	return cp
}

// Clone returns a deep copy of r.
func (r Routing) Clone() Routing {
	return Routing{
		Rules:    cloneRoutingRules(r.Rules),
		Fallback: cloneFunctionOrString(r.Fallback),
	}
}

// Clone returns a deep copy of c, or nil when c is nil.
func (c *Config) Clone() *Config {
	if c == nil {
		return nil
	}
	cp := &Config{
		Global:       c.Global.Clone(),
		Api:          c.Api,
		Subscription: slices.Clone(c.Subscription),
		Node:         slices.Clone(c.Node),
		Routing:      c.Routing.Clone(),
		Dns:          c.Dns.Clone(),
	}
	if c.Group != nil {
		cp.Group = make([]Group, len(c.Group))
		for i, g := range c.Group {
			cp.Group[i] = g.Clone()
		}
	}
	return cp
}
