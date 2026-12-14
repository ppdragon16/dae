/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"fmt"
	"time"

	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/dae/config"
)

// globalCheckOptionsProvider reads the check defaults from the control
// plane's shared runtime snapshot. The provider object is stable, so dialers
// and selectors see a runtime update on their next read without being rebuilt.
type globalCheckOptionsProvider struct {
	store *runtimeConfigStore
}

func (p *globalCheckOptionsProvider) CheckOptions() dialer.CheckOptions {
	return p.store.load().checkOptions
}

func (p *globalCheckOptionsProvider) CheckOptionsKey() string {
	return "global"
}

// groupCheckOptionsProvider overlays the group's explicitly configured check
// fields on the inherited global provider.
type groupCheckOptionsProvider struct {
	base           dialer.CheckOptionsProvider
	udpCheckDns    []string
	checkInterval  time.Duration
	checkTolerance time.Duration
	key            string
}

func (p *groupCheckOptionsProvider) CheckOptions() dialer.CheckOptions {
	var o dialer.CheckOptions
	if p.base != nil {
		o = p.base.CheckOptions()
	}
	if p.udpCheckDns != nil {
		o.UdpCheckDns = p.udpCheckDns
	}
	if p.checkInterval != 0 {
		o.CheckInterval = p.checkInterval
	}
	if p.checkTolerance != 0 {
		o.CheckTolerance = p.checkTolerance
	}
	return o
}

func (p *groupCheckOptionsProvider) CheckOptionsKey() string {
	return p.key
}

func copyStrings(in []string) []string {
	if in == nil {
		return nil
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

// groupOverridesDialerCheck reports whether the group sets a check field that
// the dialer check loop consumes. check_tolerance is selector-only.
func groupOverridesDialerCheck(group config.Group) bool {
	return group.UdpCheckDns != nil || group.CheckInterval != 0
}

func groupCheckOptionsKey(base dialer.CheckOptionsProvider, group config.Group) string {
	baseKey := ""
	if base != nil {
		baseKey = base.CheckOptionsKey()
	}
	if !groupOverridesDialerCheck(group) {
		return baseKey
	}
	return fmt.Sprintf("%s|group|udp=%#v|int=%s", baseKey, group.UdpCheckDns, group.CheckInterval)
}

// newGroupCheckOptionsProvider returns the inherited provider unchanged when
// the group declares no check override. Otherwise it returns a provider that
// reads non-overridden fields from base dynamically and uses the group's
// static values for the overridden fields.
func newGroupCheckOptionsProvider(group config.Group, base dialer.CheckOptionsProvider) (dialer.CheckOptionsProvider, bool) {
	if !groupOverridesDialerCheck(group) && group.CheckTolerance == 0 {
		return base, false
	}
	return &groupCheckOptionsProvider{
		base:           base,
		udpCheckDns:    copyStrings(group.UdpCheckDns),
		checkInterval:  group.CheckInterval,
		checkTolerance: group.CheckTolerance,
		key:            groupCheckOptionsKey(base, group),
	}, true
}
