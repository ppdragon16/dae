/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package dns

import (
	"testing"

	"github.com/daeuniverse/dae/config"
	"github.com/daeuniverse/dae/pkg/config_parser"
)

func TestNewDoesNotMutateRoutingConfig(t *testing.T) {
	requestRule := &config_parser.RoutingRule{
		AndFunctions: []*config_parser.Function{{
			Name:   "qname",
			Params: []*config_parser.Param{{Key: "full", Val: "example.com"}},
		}},
		Outbound: config_parser.Function{Name: "reject"},
	}
	responseRule := &config_parser.RoutingRule{
		AndFunctions: []*config_parser.Function{{
			Name: "qtype",
			Params: []*config_parser.Param{
				{Val: "a"},
			},
		}},
		Outbound: config_parser.Function{Name: "accept"},
	}
	requestRules := []*config_parser.RoutingRule{requestRule}
	responseRules := []*config_parser.RoutingRule{responseRule}
	cfg := &config.Dns{
		Upstream: []config.KeyableString{"cn:udp://223.5.5.5:53"},
		Routing: config.DnsRouting{
			Request: config.DnsRequestRouting{
				Rules:    requestRules,
				Fallback: "cn",
			},
			Response: config.DnsResponseRouting{
				Rules:    responseRules,
				Fallback: "accept",
			},
		},
	}

	d, err := New(cfg, &NewOption{}, map[string]uint8{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer d.Release()

	if len(cfg.Routing.Request.Rules) != 1 || cfg.Routing.Request.Rules[0] != requestRule {
		t.Fatalf("request rules mutated: got %d rules, first=%p want %p", len(cfg.Routing.Request.Rules), cfg.Routing.Request.Rules[0], requestRule)
	}
	if len(cfg.Routing.Response.Rules) != 1 || cfg.Routing.Response.Rules[0] != responseRule {
		t.Fatalf("response rules mutated: got %d rules, first=%p want %p", len(cfg.Routing.Response.Rules), cfg.Routing.Response.Rules[0], responseRule)
	}
}
