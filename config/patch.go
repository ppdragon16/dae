/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package config

import (
	"fmt"
	"strings"
	"time"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/pkg/config_parser"
	log "github.com/daeuniverse/dae/pkg/logger"
)

type patch func(params *Config) error

var patches = []patch{
	// patchTcpCheckHttpMethod,
	patchCheckInterval,
	patchGroupRedirect,
	patchEmptyDns,
	patchDnsCache,
	patchMustOutbound,
	patchUnexpectedExitBehavior,
	patchTproxyReuseport,
}

func patchGroupRedirect(params *Config) error {
	for i := range params.Group {
		g := &params.Group[i]
		if g.Policy == nil && (strings.TrimSpace(g.Redirect) == "" || g.Redirect == g.Name) {
			return fmt.Errorf("group %q requires param \"policy\" (redirect %q does not redirect to another group)", g.Name, g.Redirect)
		}
	}
	return nil
}

// TproxyReuseportMax matches TPROXY_REUSEPORT_MAX in control/kern/tproxy.c.
const TproxyReuseportMax = 16

func patchTproxyReuseport(params *Config) error {
	if params.Global.TproxyReuseport > TproxyReuseportMax {
		return fmt.Errorf("global tproxy_reuseport must be at most %d (got %d)", TproxyReuseportMax, params.Global.TproxyReuseport)
	}
	return nil
}

// patchUnexpectedExitBehavior rejects a typo at `dae validate` time instead of
// at startup, where it would only surface after the eBPF programs are attached.
func patchUnexpectedExitBehavior(params *Config) error {
	if _, err := consts.ParseCrashBehavior(params.Global.UnexpectedExitBehavior); err != nil {
		return err
	}
	return nil
}

// patchDnsCache validates the DNS cache policy knobs.
func patchDnsCache(params *Config) error {
	return CheckDnsCachePolicy(&params.Dns)
}

// CheckDnsCachePolicy validates the DNS cache policy knobs. Exported so the
// DNS-only hot update (which re-parses just the dns section and does not run
// the full config patches) applies the same checks as a complete load.
// The no_optimistic_cache entries are syntax-checked where the DNS section
// compiles (and by `dae validate`): their geosite expansion needs the geo
// assets, which a plain config parse does not load.
func CheckDnsCachePolicy(dns *Dns) error {
	if dns.CacheStaleWindow < 0 {
		return fmt.Errorf("dns cache_stale_window must not be negative (got %q)", dns.CacheStaleWindow)
	}
	if dns.MinSaveTtl < time.Second {
		return fmt.Errorf("dns min_save_ttl must be at least 1s (got %q)", dns.MinSaveTtl)
	}
	return nil
}

// patchCheckInterval rejects intervals that can panic the connectivity check
// scheduler when passed to the ticker/phase spread, and clamps sub-two-second
// intervals: the check legs (DNS exchange, TLS handshake through the node) do
// not reliably fit shorter windows, so a tight interval turns one slow probe
// into a storm of failures and flapping. Port of kdae 129cd9a9.
const minCheckInterval = 2 * time.Second

func patchCheckInterval(params *Config) error {
	if params.Global.CheckInterval <= 0 {
		return fmt.Errorf(
			"global check_interval must be a positive duration (got \"%v\")",
			params.Global.CheckInterval)
	}
	if params.Global.CheckInterval < minCheckInterval {
		log.WithFields(log.Fields{
			"configured": params.Global.CheckInterval,
			"minimum":    minCheckInterval,
		}).Warnln("check_interval is below the 2s floor; clamping to it")
		params.Global.CheckInterval = minCheckInterval
	}
	return PatchGroupCheckIntervals(params.Group)
}

// PatchGroupCheckIntervals validates and clamps group check_interval overrides
// to the same 2s floor enforced during initial config loading.
func PatchGroupCheckIntervals(groups []Group) error {
	for i := range groups {
		// Zero means inherit the validated global interval.
		if groups[i].CheckInterval < 0 {
			return fmt.Errorf(
				"group %q check_interval must not be negative (got \"%v\")",
				groups[i].Name, groups[i].CheckInterval)
		}
		if groups[i].CheckInterval != 0 && groups[i].CheckInterval < minCheckInterval {
			log.WithFields(log.Fields{
				"group":      groups[i].Name,
				"configured": groups[i].CheckInterval,
				"minimum":    minCheckInterval,
			}).Warnln("group check_interval is below the 2s floor; clamping to it")
			groups[i].CheckInterval = minCheckInterval
		}
	}
	return nil
}

// func patchTcpCheckHttpMethod(params *Config) error {
// 	if !common.IsValidHttpMethod(params.Global.TcpCheckHttpMethod) {
// 		log.Warnf("Unknown HTTP Method '%v'. Fallback to 'CONNECT'.", params.Global.TcpCheckHttpMethod)
// 		params.Global.TcpCheckHttpMethod = "CONNECT"
// 	}
// 	return nil
// }

func patchEmptyDns(params *Config) error {
	ApplyEmptyDnsDefaults(&params.Dns)
	if _, err := FunctionOrStringToFunctionE(params.Dns.Routing.Request.Fallback); err != nil {
		return fmt.Errorf("dns.routing.request: %w", err)
	}
	if _, err := FunctionOrStringToFunctionE(params.Dns.Routing.Response.Fallback); err != nil {
		return fmt.Errorf("dns.routing.response: %w", err)
	}
	return nil
}

func patchMustOutbound(params *Config) error {
	return ApplyMustOutboundRewrite(&params.Routing)
}

// ApplyEmptyDnsDefaults fills in the same DNS routing fallback defaults
// that config.New() applies via patches. Exported so that hot-update
// paths (update-dns) can obtain the same result without parsing the
// full Config.
func ApplyEmptyDnsDefaults(dns *Dns) {
	if dns.Routing.Request.Fallback == nil {
		dns.Routing.Request.Fallback = consts.DnsRequestOutboundIndex_AsIs.String()
	}
	if dns.Routing.Response.Fallback == nil {
		dns.Routing.Response.Fallback = consts.DnsResponseOutboundIndex_Accept.String()
	}
}

// ApplyMustOutboundRewrite rewrites must_<name> outbound references
// (e.g. must_direct) to <name>(must) so that the routing matcher can
// resolve the base name against the outbound name→id map.
// Exported for the same reason as ApplyEmptyDnsDefaults.
func ApplyMustOutboundRewrite(routing *Routing) error {
	for i := range routing.Rules {
		if strings.HasPrefix(routing.Rules[i].Outbound.Name, "must_") {
			if routing.Rules[i].Outbound.Name == "must_rules" {
				continue
			}
			routing.Rules[i].Outbound.Name = strings.TrimPrefix(routing.Rules[i].Outbound.Name, "must_")
			routing.Rules[i].Outbound.Params = append(routing.Rules[i].Outbound.Params, &config_parser.Param{
				Val: "must",
			})
		}
	}
	f, err := FunctionOrStringToFunctionE(routing.Fallback)
	if err != nil {
		return fmt.Errorf("routing: %w", err)
	}
	if strings.HasPrefix(f.Name, "must_") {
		f.Name = strings.TrimPrefix(f.Name, "must_")
		f.Params = append(f.Params, &config_parser.Param{
			Val: "must",
		})
		routing.Fallback = f
	}
	return nil
}
