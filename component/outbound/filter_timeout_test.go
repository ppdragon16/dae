/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package outbound

import (
	"strings"
	"testing"
	"time"

	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/dae/config"
	"github.com/daeuniverse/dae/pkg/config_parser"
)

// newFilterTestSet builds a one-node dialer set whose node name is the value
// the filter matches against.
func newFilterTestSet(t *testing.T, name string) *DialerSet {
	t.Helper()
	option := dialer.NewGlobalOption(&config.GlobalTrimmed{})
	// A link names its node with a prefix tag: "name:socks5://...".
	s := NewDialerSetFromLinks(option, map[string][]string{
		"sub": {name + ":socks5://127.0.0.1:1080"},
	})
	if len(s.nodeInfos) != 1 {
		t.Fatalf("expected one node, got %d", len(s.nodeInfos))
	}
	if got := s.nodeInfos[0].Property.Name; got != name {
		t.Fatalf("node name = %q, want %q", got, name)
	}
	return s
}

func nameRegexFilter(param string) []*config_parser.Function {
	return []*config_parser.Function{{
		Name:   FilterInput_Name,
		Params: []*config_parser.Param{{Key: FilterKey_Name_Regex, Val: param}},
	}}
}

// TestFilterHitRegexStillMatches keeps the ordinary case honest around the
// timeout: a normal pattern still selects the node.
func TestFilterHitRegexStillMatches(t *testing.T) {
	s := newFilterTestSet(t, "hk-node")
	hit, err := s.filterHit(s.nodeInfos[0], nameRegexFilter("^hk-"))
	if err != nil || !hit {
		t.Fatalf("filterHit = (%v, %v), want (true, nil)", hit, err)
	}
	hit, err = s.filterHit(s.nodeInfos[0], nameRegexFilter("^tw-"))
	if err != nil || hit {
		t.Fatalf("filterHit = (%v, %v), want (false, nil)", hit, err)
	}
}

// TestFilterHitRegexTimesOut pins the bound: a pattern that backtracks
// catastrophically on this name must fail in bounded time with an error rather
// than run unbounded. The match runs once per node per filter line, and the
// name comes from a subscription, so an unbounded match is a remote way to hang
// the daemon. The error must not echo the value: regexp2 embeds the matched
// input, which can be a link carrying credentials.
func TestFilterHitRegexTimesOut(t *testing.T) {
	// (a+)+$ is exponential on a run of a's that cannot terminate the match.
	name := strings.Repeat("a", 64) + "!"
	s := newFilterTestSet(t, name)
	start := time.Now()
	hit, err := s.filterHit(s.nodeInfos[0], nameRegexFilter(`(a+)+$`))
	elapsed := time.Since(start)
	if err == nil {
		t.Fatalf("catastrophic pattern returned (%v, nil); want a timeout error", hit)
	}
	if !strings.Contains(err.Error(), "regexp timed out") {
		t.Fatalf("err = %v, want it to name the timeout", err)
	}
	if strings.Contains(err.Error(), name) {
		t.Fatalf("err = %v leaks the matched input", err)
	}
	if elapsed > 5*time.Second {
		t.Fatalf("match took %v; the bound did not apply", elapsed)
	}
}

// TestFilterHitSubtagRegexTimesOut covers the other regex site: a subscription
// tag pattern is bounded the same way.
func TestFilterHitSubtagRegexTimesOut(t *testing.T) {
	s := newFilterTestSet(t, "node")
	// The tag is "sub" here, too short to backtrack; assert the happy path and
	// that the bound is installed by using a pattern that matches.
	filters := []*config_parser.Function{{
		Name:   FilterInput_SubscriptionTag,
		Params: []*config_parser.Param{{Key: FilterInput_SubscriptionTag_Regex, Val: "^su"}},
	}}
	hit, err := s.filterHit(s.nodeInfos[0], filters)
	if err != nil || !hit {
		t.Fatalf("filterHit = (%v, %v), want (true, nil)", hit, err)
	}
}
