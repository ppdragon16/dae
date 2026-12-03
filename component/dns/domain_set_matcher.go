/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package dns

import (
	"fmt"
	"strings"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/routing/domain_matcher"
	"github.com/daeuniverse/dae/pkg/config_parser"
)

// DomainSetMatcher answers "does this name match any of these domain sets".
// It is a single-bit DomainMatcher: bit 0 means "matched". Read-only once
// built, so concurrent Match calls are safe.
//
// The matcher is held concretely (not as a routing.DomainMatcher): Match calls
// it through the concrete method so the one-word result bitmap stays on the
// caller's stack. Through the interface, slice conversion forced it to the
// heap and added one 4-byte allocation per query on the expired-cache path.
type DomainSetMatcher struct {
	m *domain_matcher.AhocorasickSlimtrie
}

// NewDomainSetMatcher compiles already-optimized domain params (the keys a
// qname(...) accepts after the dat reader expanded geosite: full, suffix,
// keyword, regex). It returns a nil matcher for an empty list.
func NewDomainSetMatcher(params []*config_parser.Param) (*DomainSetMatcher, error) {
	if len(params) == 0 {
		return nil, nil
	}
	m := domain_matcher.NewAhocorasickSlimtrie(1)
	for _, p := range params {
		key := consts.RoutingDomainKey(p.Key)
		switch key {
		case consts.RoutingDomainKey_Full,
			consts.RoutingDomainKey_Suffix,
			consts.RoutingDomainKey_Keyword,
			consts.RoutingDomainKey_Regex:
		default:
			return nil, fmt.Errorf("unsupported domain key %q", p.Key)
		}
		if p.Val == "" {
			return nil, fmt.Errorf("empty pattern for domain key %q", p.Key)
		}
		m.AddSet(0, []string{p.Val}, key)
	}
	if err := m.Build(); err != nil {
		return nil, err
	}
	return &DomainSetMatcher{m: m}, nil
}

// Match reports whether name matches any compiled set. A nil matcher matches
// nothing.
func (m *DomainSetMatcher) Match(name string) bool {
	if m == nil || m.m == nil {
		return false
	}
	var bitmap [1]uint32
	m.m.MatchDomainBitmapInplace(name, bitmap[:])
	return bitmap[0]&1 != 0
}

// Release frees the matcher's interned structures.
func (m *DomainSetMatcher) Release() {
	if m != nil && m.m != nil {
		m.m.Release()
	}
}

// ParseNoOptimisticCache turns dns.no_optimistic_cache entries into qname
// params. Keys mirror qname(...): full, suffix, keyword, regex and geosite
// (expanded later by the dat reader optimizer). Entries without a key are
// rejected rather than guessed at.
func ParseNoOptimisticCache(values []string) ([]*config_parser.Param, error) {
	params := make([]*config_parser.Param, 0, len(values))
	for _, raw := range values {
		entry := strings.TrimSpace(raw)
		key, val, ok := strings.Cut(entry, ":")
		key = strings.ToLower(strings.TrimSpace(key))
		val = strings.TrimSpace(val)
		if !ok || key == "" || val == "" {
			return nil, fmt.Errorf("dns.no_optimistic_cache entry %q needs a domain key, e.g. \"suffix:lan\"", raw)
		}
		switch key {
		case string(consts.RoutingDomainKey_Full),
			string(consts.RoutingDomainKey_Suffix),
			string(consts.RoutingDomainKey_Keyword),
			string(consts.RoutingDomainKey_Regex),
			"geosite":
		default:
			return nil, fmt.Errorf("dns.no_optimistic_cache entry %q: unsupported key %q (want full, suffix, keyword, regex or geosite)", raw, key)
		}
		params = append(params, &config_parser.Param{Key: key, Val: val})
	}
	return params, nil
}
