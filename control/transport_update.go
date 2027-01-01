/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"fmt"
	"strings"

	"github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/dae/config"
	outboundcommon "github.com/daeuniverse/outbound/common"
	D "github.com/daeuniverse/outbound/dialer"
)

// transportRebuild holds a prepared selective dialer swap for a hot update of
// TLS/transport global defaults. Nothing is published until apply.
type transportRebuild struct {
	layout   *outboundLayout
	plans    []*preparedOutboundGroup
	created  []*dialer.Dialer
	oldInuse []*dialer.Dialer
	applied  bool
}

// prepareTransportRebuild constructs only the nodes whose protocol-relevant
// transport options changed. Nodes whose protocol does not consume the changed
// fields keep their existing wrappers and underlying dialers.
func (c *ControlPlane) prepareTransportRebuild(trimmed *config.GlobalTrimmed) (*transportRebuild, error) {
	oldTable := c.outboundTable()
	oldInuse := oldTable.liveDialers()
	directDialer, blockDialer := oldTable.reservedDialers()

	option := dialer.NewGlobalOption(trimmed)
	option.CheckOptionsProvider = &globalCheckOptionsProvider{store: c.runtimeStore}

	// Only update nodes whose protocol actually reads a field that changed.
	oldKeys := make(map[*dialer.Dialer]string, len(oldInuse))
	newKeys := make(map[*dialer.Dialer]string, len(oldInuse))
	for _, d := range oldInuse {
		if d.Property == nil {
			continue
		}
		oldKeys[d] = transportOptionKey(d.Property, d.GlobalOption)
		newKeys[d] = transportOptionKey(d.Property, option)
	}
	transportChanged := false
	for _, d := range oldInuse {
		if d == directDialer || d == blockDialer || d.Property == nil {
			continue
		}
		if oldKeys[d] != newKeys[d] {
			transportChanged = true
			break
		}
	}
	if !transportChanged && len(c.resolvedLinks) > 0 {
		// If a previous startup/update failed to build a node (e.g. bad ca_path),
		// it will not appear in oldInuse; check resolvedLinks so fixing the global
		// option still triggers a rebuild.
		oldOpt := dialer.NewGlobalOption(c.globalConfig.Trim())
		for _, links := range c.resolvedLinks {
			for _, link := range links {
				_, linklike := outboundcommon.GetTagFromLinkLikePlaintext(link)
				var protos []string
				for _, hop := range strings.Split(linklike, "->") {
					hop = strings.TrimSpace(hop)
					if scheme, _, ok := strings.Cut(hop, "://"); ok && scheme != "" {
						protos = append(protos, strings.ToLower(scheme))
					}
				}
				if len(protos) == 0 {
					continue
				}
				prop := &dialer.Property{Property: D.Property{Protocol: strings.Join(protos, "->"), Link: link}}
				if transportOptionKey(prop, oldOpt) != transportOptionKey(prop, option) {
					transportChanged = true
					break
				}
			}
			if transportChanged {
				break
			}
		}
	}
	if !transportChanged {
		return nil, nil
	}
	if c.config == nil {
		return nil, fmt.Errorf("control plane is not initialized for global transport updates")
	}
	if len(c.resolvedLinks) == 0 {
		return nil, fmt.Errorf("no resolved node links available for transport update")
	}

	layout, err := planOutboundLayout(oldTable.groups, oldTable.retired, c.groupDefHashes, c.config.Group)
	if err != nil {
		return nil, fmt.Errorf("plan outbound layout: %w", err)
	}
	if layout.groupSetChanged {
		return nil, fmt.Errorf("group topology changed during transport update")
	}

	newSet := outbound.NewDialerSetFromLinks(option, c.resolvedLinks)
	newSet.SetGroupResolver(c.resolveOutboundGroup)
	existing := make(map[*dialer.Dialer]struct{}, len(oldInuse))
	for _, d := range oldInuse {
		existing[d] = struct{}{}
	}
	// Reuse old wrappers for nodes whose protocol-relevant transport options
	// did not change, and whose base check provider still matches the new
	// inherited option. This avoids constructing discardable underlying
	// dialers for those nodes.
	newCheckKey := checkOptionKey(option)
	for _, d := range oldInuse {
		if d == directDialer || d == blockDialer || d.Property == nil {
			continue
		}
		if checkOptionKey(d.GlobalOption) != newCheckKey {
			continue
		}
		if oldKeys[d] != newKeys[d] {
			continue
		}
		newSet.AddReusableDialer(d)
	}

	forceRebuild := computeTransportForceRebuild(oldTable, option)

	plans, created, err := c.prepareOutboundGroupsWith(layout, c.config.Group, newSet, option, forceRebuild, existing)
	if err != nil {
		return nil, err
	}
	return &transportRebuild{
		layout:   layout,
		plans:    plans,
		created:  created,
		oldInuse: oldInuse,
	}, nil
}

// close discards all wrappers created for an uncommitted transport rebuild.
func (p *transportRebuild) close() {
	if p == nil || p.applied {
		return
	}
	for _, d := range p.created {
		_ = d.Close()
	}
}

// apply publishes a prepared selective swap at the same outbound ids.
func (c *ControlPlane) applyTransportRebuild(p *transportRebuild) {
	if p == nil {
		return
	}
	c.outboundMetricsMu.Lock()
	_, newInuse := c.applyPreparedOutbounds(p.layout, p.plans)
	p.applied = true
	c.closeReplacedDialerSet(p.oldInuse, p.created, newInuse, "update-global")
	c.outboundMetricsMu.Unlock()
	oldSet := make(map[*dialer.Dialer]struct{}, len(p.oldInuse))
	for _, d := range p.oldInuse {
		oldSet[d] = struct{}{}
	}
	// Only newly constructed wrappers need check activation; reused wrappers
	// kept their running check loops. Tests may build a plane with an already
	// closed core, where checks must not start.
	if c.core == nil || c.core.closed == nil || c.core.closed.Err() != nil {
		return
	}
	for _, d := range newInuse {
		if _, wasOld := oldSet[d]; !wasOld {
			d.ReactivateCheck()
		}
	}
}
