/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"fmt"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/dae/config"
	log "github.com/sirupsen/logrus"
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
func (c *ControlPlane) prepareTransportRebuild(newGlobal *config.Global) (*transportRebuild, error) {
	oldTable := c.outboundTable()
	oldInuse := oldTable.liveDialers()
	var directDialer, blockDialer *dialer.Dialer
	if len(oldTable.groups) > int(consts.OutboundDirect) && oldTable.groups[consts.OutboundDirect] != nil &&
		len(oldTable.groups[consts.OutboundDirect].Dialers) > 0 {
		directDialer = oldTable.groups[consts.OutboundDirect].Dialers[0]
	}
	if len(oldTable.groups) > int(consts.OutboundBlock) && oldTable.groups[consts.OutboundBlock] != nil &&
		len(oldTable.groups[consts.OutboundBlock].Dialers) > 0 {
		blockDialer = oldTable.groups[consts.OutboundBlock].Dialers[0]
	}

	trimmed := newGlobal.Trim()
	option := dialer.NewGlobalOption(trimmed)
	option.CheckOptionsProvider = &globalCheckOptionsProvider{store: c.runtimeStore}

	// Only update nodes whose protocol actually reads a field that changed.
	transportChanged := false
	for _, d := range oldInuse {
		if d == directDialer || d == blockDialer || d.Property == nil {
			continue
		}
		if transportOptionKey(d.Property, d.GlobalOption) != transportOptionKey(d.Property, option) {
			transportChanged = true
			break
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

	layout, err := planOutboundLayout(oldTable.groups, c.groupDefHashes, c.config.Group)
	if err != nil {
		return nil, fmt.Errorf("plan outbound layout: %w", err)
	}
	if layout.groupSetChanged {
		return nil, fmt.Errorf("group topology changed during transport update")
	}

	newSet := outbound.NewDialerSetFromLinks(option, c.resolvedLinks)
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
		if transportOptionKey(d.Property, d.GlobalOption) != transportOptionKey(d.Property, option) {
			continue
		}
		newSet.AddReusableDialer(d)
	}

	forceRebuild := make(map[string]bool)
	for _, g := range oldTable.groups {
		if g == nil {
			continue
		}
		for _, d := range g.Dialers {
			if d == directDialer || d == blockDialer || d.Property == nil {
				continue
			}
			if transportOptionKey(d.Property, d.GlobalOption) != transportOptionKey(d.Property, option) {
				forceRebuild[g.Name] = true
				break
			}
		}
	}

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
	retiredGroups, newInuse := c.applyPreparedOutbounds(p.layout, p.plans)
	p.applied = true
	for _, g := range retiredGroups {
		if err := g.Close(); err != nil {
			log.WithError(err).Warnf("[update-global] failed to close retired outbound group %q", g.Name)
		}
	}
	oldSet := make(map[*dialer.Dialer]struct{}, len(p.oldInuse))
	for _, d := range p.oldInuse {
		oldSet[d] = struct{}{}
	}
	newSet := make(map[*dialer.Dialer]struct{}, len(newInuse))
	for _, d := range newInuse {
		newSet[d] = struct{}{}
	}
	closeIfUnused := func(d *dialer.Dialer) {
		if d == nil {
			return
		}
		if _, live := newSet[d]; live {
			return
		}
		if d.ActiveConnCount() > 0 {
			c.retireDialer(d)
			return
		}
		if err := d.Close(); err != nil {
			log.WithError(err).Warnln("[update-global] failed to close replaced dialer")
		}
	}
	for _, d := range p.oldInuse {
		closeIfUnused(d)
	}
	for _, d := range p.created {
		closeIfUnused(d)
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
