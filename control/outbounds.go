package control

import (
	"fmt"
	"time"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/dae/config"
	log "github.com/sirupsen/logrus"
)

// maxOutboundID is the largest user-defined outbound id. The constructor's
// historical check rejects len(outbounds) > OutboundUserDefinedMax, so the
// highest usable index is one below that.
const maxOutboundID = consts.OutboundUserDefinedMax - 1

// checkOptionKey identifies the check-options provider semantics of a
// GlobalOption. Two wrappers may be reused for each other only when their
// provider key matches; the effective values themselves are live and must not
// participate in wrapper identity.
func checkOptionKey(o *dialer.GlobalOption) string {
	if o == nil {
		return ""
	}
	return o.CheckOptionsKey()
}

// outboundLayout is the result of planning a new group list against the live
// outbound table: which name keeps which stable id, which ids are freed, and
// the config-order list.
type outboundLayout struct {
	ids             map[string]consts.OutboundIndex // name -> id (direct/block + user groups)
	order           []consts.OutboundIndex
	removed         []consts.OutboundIndex
	name2ID         map[string]uint8
	groupSetChanged bool
}

// liveDialers returns the deduplicated dialers referenced by a table snapshot.
// It is derived from the groups instead of stored separately, so a topology
// swap and shutdown/update readers always see the same in-use set.
func (t *outboundTable) liveDialers() []*dialer.Dialer {
	if t == nil {
		return nil
	}
	out := make([]*dialer.Dialer, 0)
	seen := make(map[*dialer.Dialer]struct{})
	for _, g := range t.groups {
		if g == nil {
			continue
		}
		for _, d := range g.Dialers {
			if _, ok := seen[d]; ok {
				continue
			}
			seen[d] = struct{}{}
			out = append(out, d)
		}
	}
	return out
}

func isReservedOutboundName(name string) bool {
	return name == consts.OutboundDirect.String() || name == consts.OutboundBlock.String()
}

// planOutboundLayout keeps every surviving group on its old stable id, gives
// new groups the lowest free id, and never reuses an id that was live before
// this update (its kernel entries are only swept after the commit). A pure
// reorder therefore does not touch any outbound id.
func planOutboundLayout(oldOutbounds []*outbound.DialerGroup, oldDefHashes map[string]uint64, groups []config.Group) (*outboundLayout, error) {
	oldNameID := make(map[string]consts.OutboundIndex, len(oldOutbounds))
	oldLiveIDs := make(map[consts.OutboundIndex]struct{}, len(oldOutbounds))
	for i, g := range oldOutbounds {
		if g == nil {
			continue
		}
		id := consts.OutboundIndex(i)
		oldNameID[g.Name] = id
		oldLiveIDs[id] = struct{}{}
	}

	layout := &outboundLayout{
		ids: map[string]consts.OutboundIndex{
			consts.OutboundDirect.String(): consts.OutboundDirect,
			consts.OutboundBlock.String():  consts.OutboundBlock,
		},
	}

	// Validate names before allocating ids.
	seen := make(map[string]struct{}, len(groups))
	for _, g := range groups {
		if g.Name == "" {
			return nil, fmt.Errorf("group name must not be empty")
		}
		if _, dup := seen[g.Name]; dup {
			return nil, fmt.Errorf("duplicated outbound name: %v", g.Name)
		}
		if _, reserved := layout.ids[g.Name]; reserved {
			return nil, fmt.Errorf("group name %q conflicts with a reserved outbound", g.Name)
		}
		seen[g.Name] = struct{}{}
	}

	// Recognize pure renames before allocating ids: an old group that vanished
	// and a new group with the exact same definition (name excluded) keep the
	// old outbound id, so its routing tuples and established connections stay
	// valid. This only covers name-only changes; a rename combined with any
	// other group property change falls through to delete+add.
	newAdded := make([]config.Group, 0)
	for _, g := range groups {
		if _, exists := oldNameID[g.Name]; !exists {
			newAdded = append(newAdded, g)
		}
	}
	renamedOld := make(map[string]struct{})
	renamedIDs := make(map[string]consts.OutboundIndex)
	usedNew := make(map[string]struct{})
	for id, old := range oldOutbounds {
		if old == nil || isReservedOutboundName(old.Name) {
			continue
		}
		if _, exists := seen[old.Name]; exists {
			continue
		}
		oldHash, ok := oldDefHashes[old.Name]
		if !ok {
			continue
		}
		for _, ng := range newAdded {
			if _, used := usedNew[ng.Name]; used {
				continue
			}
			if groupDefinitionHash(ng) != oldHash {
				continue
			}
			renamedOld[old.Name] = struct{}{}
			renamedIDs[ng.Name] = consts.OutboundIndex(id)
			usedNew[ng.Name] = struct{}{}
			break
		}
	}

	// All old live ids stay occupied for the duration of this update: an id
	// freed here may still be referenced by routing tuples / connectivity
	// entries, so it becomes allocatable only on the next update, after
	// clearRemovedOutboundState has swept it.
	used := make(map[consts.OutboundIndex]struct{}, len(oldLiveIDs)+len(groups))
	for id := range oldLiveIDs {
		used[id] = struct{}{}
	}
	used[consts.OutboundDirect] = struct{}{}
	used[consts.OutboundBlock] = struct{}{}

	nextFree := consts.OutboundUserDefinedMin
	allocID := func() (consts.OutboundIndex, error) {
		for ; nextFree <= maxOutboundID; nextFree++ {
			if _, ok := used[nextFree]; ok {
				continue
			}
			id := nextFree
			nextFree++
			return id, nil
		}
		return 0, fmt.Errorf("too many outbounds")
	}

	layout.order = make([]consts.OutboundIndex, 0, len(groups)+2)
	layout.order = append(layout.order, consts.OutboundDirect, consts.OutboundBlock)
	for _, g := range groups {
		if id, ok := oldNameID[g.Name]; ok && id >= consts.OutboundUserDefinedMin {
			layout.ids[g.Name] = id
		} else if id, ok := renamedIDs[g.Name]; ok {
			layout.ids[g.Name] = id
		} else {
			id, err := allocID()
			if err != nil {
				return nil, err
			}
			used[id] = struct{}{}
			layout.ids[g.Name] = id
		}
		layout.order = append(layout.order, layout.ids[g.Name])
	}

	oldUserCount := 0
	for name, id := range oldNameID {
		if isReservedOutboundName(name) {
			continue
		}
		oldUserCount++
		if _, ok := seen[name]; !ok {
			if _, renamed := renamedOld[name]; !renamed {
				layout.removed = append(layout.removed, id)
			}
		}
	}
	// Same number of user groups and no old name missing means the set is
	// unchanged (a missing name would have been replaced by a new one).
	layout.groupSetChanged = oldUserCount != len(groups)
	if !layout.groupSetChanged {
		for name := range oldNameID {
			if isReservedOutboundName(name) {
				continue
			}
			if _, ok := seen[name]; !ok {
				layout.groupSetChanged = true
				break
			}
		}
	}

	layout.name2ID = make(map[string]uint8, len(layout.ids))
	for name, id := range layout.ids {
		layout.name2ID[name] = uint8(id)
	}

	// Validate redirect targets against the prospective table before anything
	// is built or mutated.
	for _, g := range groups {
		if g.Redirect == "" || g.Name == g.Redirect {
			continue
		}
		if _, ok := layout.ids[g.Redirect]; !ok {
			return nil, fmt.Errorf("group %q redirects to unknown outbound %q", g.Name, g.Redirect)
		}
	}
	return layout, nil
}

// validateTopologyReferences checks that the routing and DNS sections still
// resolve against the planned outbound name→id map. It only builds userspace
// objects and touches no kernel maps, so a failure leaves the old topology
// completely untouched. The candidates are applied after the outbound table
// swap, which avoids building the same matcher/upstream twice.
func (c *ControlPlane) validateTopologyReferences(layout *outboundLayout) (*routingUpdateCandidate, *dnsUpdateCandidate, error) {
	routingCfg, err := c.reparseRoutingSection()
	if err != nil {
		return nil, nil, err
	}
	routingCand, err := c.buildRoutingCandidate(routingCfg, layout.name2ID)
	if err != nil {
		return nil, nil, err
	}

	dnsCfg, err := c.reparseDnsSection()
	if err != nil {
		routingCand.release()
		return nil, nil, err
	}
	dnsCand, err := c.buildDnsCandidate(dnsCfg, layout.name2ID)
	if err != nil {
		routingCand.release()
		return nil, nil, err
	}
	return routingCand, dnsCand, nil
}

// outboundGroupMembers is the config-derived part of one group: its policy,
// final dialer option and the (possibly check-option-cloned) wrappers. Startup
// and update-sub both build groups through this helper so their semantics
// cannot drift.
type outboundGroupMembers struct {
	redirect            bool
	policy              dialer.DialerSelectionPolicy
	option              *dialer.GlobalOption
	dialers             []*dialer.Dialer
	annotations         []*dialer.Annotation
	ownerLineByProperty map[dialer.Property]int
	filterLines         []string
}

func buildOutboundGroupMembers(
	group config.Group,
	dialerSet *outbound.DialerSet,
	option *dialer.GlobalOption,
	directDialer *dialer.Dialer,
	track func(*dialer.Dialer),
) (*outboundGroupMembers, error) {
	if group.Redirect != "" && group.Name != group.Redirect {
		return &outboundGroupMembers{
			redirect:    true,
			policy:      dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed},
			option:      option,
			dialers:     []*dialer.Dialer{directDialer},
			annotations: []*dialer.Annotation{{}},
		}, nil
	}
	policy, err := dialer.NewDialerSelectionPolicyFromGroupParam(&group)
	if err != nil {
		return nil, common.Errf("failed to create group %v: %w", group.Name, err)
	}
	dialers, annos, annoLines, err := dialerSet.FilterAndAnnotateOwners(group.Filter, group.FilterAnnotation, group.NextHop)
	if err != nil {
		return nil, common.Errf(`failed to create group "%v": %w`, group.Name, err)
	}
	if track != nil {
		for _, d := range dialers {
			track(d)
		}
	}
	log.Infof(`Group "%v" node list:`, group.Name)
	for _, d := range dialers {
		log.Infoln("	" + d.Name)
	}
	if len(dialers) == 0 {
		log.Infoln("	<empty>")
	}

	finalOption := option
	if groupProvider, changed := newGroupCheckOptionsProvider(group, option.CheckOptionsProvider); changed {
		groupOption := *option
		groupOption.CheckOptionsProvider = groupProvider
		finalOption = &groupOption
		if groupOverridesDialerCheck(group) {
			clones := make([]*dialer.Dialer, 0, len(dialers))
			for _, d := range dialers {
				cl := d.Clone()
				cl.GlobalOption = &groupOption
				if track != nil {
					track(cl)
				}
				clones = append(clones, cl)
			}
			log.Infof(`Group "%v"'s check option has been override.`, group.Name)
			dialers = clones
		}
	}
	ownerLineByProperty := make(map[dialer.Property]int, len(dialers))
	for i, d := range dialers {
		if i < len(annoLines) {
			ownerLineByProperty[*d.Property] = annoLines[i]
		}
	}
	return &outboundGroupMembers{
		policy:              *policy,
		option:              finalOption,
		dialers:             dialers,
		annotations:         annos,
		ownerLineByProperty: ownerLineByProperty,
		filterLines:         filterLineTexts(group),
	}, nil
}

type preparedOutboundGroup struct {
	id          consts.OutboundIndex
	name        string
	hash        uint64
	reuse       bool
	redirect    bool
	policy      dialer.DialerSelectionPolicy
	option      *dialer.GlobalOption
	dialers     []*dialer.Dialer
	annotations []*dialer.Annotation
	// ownerLineByProperty maps a dialer's Property to the config filter line it
	// came from. It is resolved against the group's final dialers after
	// recycling, so it survives ReplaceDialers swapping in old instances.
	ownerLineByProperty map[dialer.Property]int
	filterLines         []string
}

// prepareOutboundGroups builds all group definitions for the new layout without
// mutating the live control plane. Existing groups keep their dialer instances
// when their definition hash is unchanged; changed/new groups get a fresh
// DialerGroup but still reuse surviving dialer instances by Property.
func (c *ControlPlane) prepareOutboundGroups(
	layout *outboundLayout,
	groups []config.Group,
	dialerSet *outbound.DialerSet,
	option *dialer.GlobalOption,
) (plans []*preparedOutboundGroup, created []*dialer.Dialer, err error) {
	return c.prepareOutboundGroupsWith(layout, groups, dialerSet, option, nil, nil)
}

// prepareOutboundGroupsWith is the transport-update variant: forceRebuild names
// groups whose transport options changed, and existing dialers are excluded
// from the created set so reused wrappers are never discarded on cleanup.
func (c *ControlPlane) prepareOutboundGroupsWith(
	layout *outboundLayout,
	groups []config.Group,
	dialerSet *outbound.DialerSet,
	option *dialer.GlobalOption,
	forceRebuild map[string]bool,
	existing map[*dialer.Dialer]struct{},
) (plans []*preparedOutboundGroup, created []*dialer.Dialer, err error) {
	oldTable := c.outboundTable()
	directDialer := oldTable.groups[consts.OutboundDirect].Dialers[0]
	blockDialer := oldTable.groups[consts.OutboundBlock].Dialers[0]

	// A node can have several live wrappers with the same Property when groups
	// override check options (each override group clones its own). Keep them all
	// keyed by Property so a rebuilt/new group only picks one whose check options
	// match; a single Property→wrapper map would silently apply another group's
	// override.
	oldInuse := oldTable.liveDialers()
	oldByProperty := make(map[dialer.Property][]*dialer.Dialer, len(oldInuse))
	for _, d := range oldInuse {
		if d == directDialer || d == blockDialer {
			continue
		}
		oldByProperty[*d.Property] = append(oldByProperty[*d.Property], d)
	}

	seenCreated := make(map[*dialer.Dialer]struct{})
	track := func(d *dialer.Dialer) {
		if existing != nil {
			if _, ok := existing[d]; ok {
				return
			}
		}
		if _, ok := seenCreated[d]; ok {
			return
		}
		seenCreated[d] = struct{}{}
		created = append(created, d)
	}
	ok := false
	defer func() {
		if !ok {
			for _, d := range created {
				_ = d.Close()
			}
		}
	}()

	plans = make([]*preparedOutboundGroup, 0, len(groups))
	for _, group := range groups {
		id := layout.ids[group.Name]
		var old *outbound.DialerGroup
		if int(id) < len(oldTable.groups) {
			old = oldTable.groups[id]
		}
		hash := groupDefinitionHash(group)
		reuse := old != nil && old.Name == group.Name && c.groupDefHashes[group.Name] == hash && !forceRebuild[group.Name]
		plan := &preparedOutboundGroup{
			id:    id,
			name:  group.Name,
			hash:  hash,
			reuse: reuse,
		}
		members, err := buildOutboundGroupMembers(group, dialerSet, option, directDialer, track)
		if err != nil {
			return nil, nil, err
		}
		plan.redirect = members.redirect
		if members.redirect {
			plan.policy = members.policy
			plan.option = members.option
			plan.dialers = members.dialers
			plan.annotations = members.annotations
			plans = append(plans, plan)
			continue
		}
		newDialers := members.dialers

		// Rebuilt/new groups pick an existing instance by Property so established
		// connections survive across group changes. Reused groups let
		// ReplaceDialers recycle their own instances.
		if !reuse {
			// A rebuilt group prefers its own old wrapper. If the check options
			// changed (or a new group wants different options than any existing
			// wrapper), clone the old wrapper instead of reusing it as-is: the
			// clone shares the underlying transport but gets the new GlobalOption,
			// while the old wrapper keeps serving its existing connections until
			// they finish (see Dialer.Retire).
			ownByProperty := make(map[dialer.Property]*dialer.Dialer)
			if old != nil {
				for _, d := range old.Dialers {
					ownByProperty[*d.Property] = d
				}
			}
			mapped := make([]*dialer.Dialer, len(newDialers))
			for i, nd := range newDialers {
				desiredCheck := checkOptionKey(nd.GlobalOption)
				desiredTransport := transportOptionKey(nd.Property, nd.GlobalOption)
				if od, exists := ownByProperty[*nd.Property]; exists {
					oldCheck := checkOptionKey(od.GlobalOption)
					oldTransport := transportOptionKey(od.Property, od.GlobalOption)
					if oldCheck == desiredCheck && oldTransport == desiredTransport {
						mapped[i] = od
						continue
					}
					if oldTransport == desiredTransport {
						cl := od.CloneWithOption(nd.GlobalOption)
						track(cl)
						mapped[i] = cl
						continue
					}
					// The underlying transport changed, so cloning the old
					// wrapper (which shares the old underlying dialer) would be
					// wrong. Keep the freshly constructed wrapper from the new
					// DialerSet.
					mapped[i] = nd
					continue
				}
				var picked *dialer.Dialer
				for _, cand := range oldByProperty[*nd.Property] {
					if checkOptionKey(cand.GlobalOption) == desiredCheck &&
						transportOptionKey(cand.Property, cand.GlobalOption) == desiredTransport {
						picked = cand
						break
					}
				}
				if picked != nil {
					mapped[i] = picked
					continue
				}
				var sameTransport *dialer.Dialer
				for _, cand := range oldByProperty[*nd.Property] {
					if transportOptionKey(cand.Property, cand.GlobalOption) == desiredTransport {
						sameTransport = cand
						break
					}
				}
				if sameTransport != nil {
					cl := sameTransport.CloneWithOption(nd.GlobalOption)
					track(cl)
					mapped[i] = cl
					continue
				}
				mapped[i] = nd
			}
			newDialers = mapped
		}

		plan.policy = members.policy
		plan.option = members.option
		plan.dialers = newDialers
		plan.annotations = members.annotations
		plan.ownerLineByProperty = members.ownerLineByProperty
		plan.filterLines = members.filterLines
		plans = append(plans, plan)
	}
	ok = true
	return plans, created, nil
}

func ownerLineMap(dialers []*dialer.Dialer, byProperty map[dialer.Property]int) map[*dialer.Dialer]int {
	if len(byProperty) == 0 {
		return nil
	}
	m := make(map[*dialer.Dialer]int, len(dialers))
	for _, d := range dialers {
		if line, ok := byProperty[*d.Property]; ok {
			m[d] = line
		}
	}
	return m
}

// applyPreparedOutbounds commits a prepared group set: reused groups are
// updated in place, new/changed groups are constructed, and a new atomic
// outbound table is published. It returns the old groups that must be closed
// after registration has moved to the new groups.
func (c *ControlPlane) applyPreparedOutbounds(layout *outboundLayout, plans []*preparedOutboundGroup) (retired []*outbound.DialerGroup, newInuse []*dialer.Dialer) {
	oldTable := c.outboundTable()
	maxID := consts.OutboundBlock
	for _, id := range layout.order {
		if id > maxID {
			maxID = id
		}
	}
	newGroups := make([]*outbound.DialerGroup, int(maxID)+1)
	newGroups[consts.OutboundDirect] = oldTable.groups[consts.OutboundDirect]
	newGroups[consts.OutboundBlock] = oldTable.groups[consts.OutboundBlock]

	retiredSet := make(map[*outbound.DialerGroup]struct{})
	addRetired := func(g *outbound.DialerGroup) {
		if g == nil {
			return
		}
		if _, ok := retiredSet[g]; ok {
			return
		}
		retiredSet[g] = struct{}{}
		retired = append(retired, g)
	}

	newHashes := make(map[string]uint64, len(plans))
	newFilterLines := make(map[string][]string, len(plans))
	for _, plan := range plans {
		var old *outbound.DialerGroup
		if int(plan.id) < len(oldTable.groups) {
			old = oldTable.groups[plan.id]
		}
		var g *outbound.DialerGroup
		if plan.reuse && old != nil {
			old.ReplaceDialers(plan.dialers, plan.annotations)
			old.SetAnnotationLines(ownerLineMap(old.Dialers, plan.ownerLineByProperty))
			g = old
		} else {
			g = outbound.NewDialerGroup(plan.option, plan.name, plan.dialers, plan.annotations, plan.policy,
				c.core.outboundAliveChangeCallback(uint8(plan.id), plan.name, c.runtimeStore))
			if !plan.redirect {
				g.SetAnnotationLines(ownerLineMap(g.Dialers, plan.ownerLineByProperty))
			}
			if old != nil {
				addRetired(old)
			}
		}
		newGroups[plan.id] = g
		newHashes[plan.name] = plan.hash
		if !plan.redirect {
			newFilterLines[plan.name] = plan.filterLines
		}
	}
	for id, old := range oldTable.groups {
		if old == nil {
			continue
		}
		if int(id) < len(newGroups) && newGroups[id] == old {
			continue
		}
		addRetired(old)
	}

	newInuse = make([]*dialer.Dialer, 0)
	seen := make(map[*dialer.Dialer]struct{})
	for _, g := range newGroups {
		if g == nil {
			continue
		}
		for _, d := range g.Dialers {
			if _, ok := seen[d]; ok {
				continue
			}
			seen[d] = struct{}{}
			newInuse = append(newInuse, d)
		}
	}

	c.outbounds.Store(&outboundTable{groups: newGroups, order: layout.order, name2ID: layout.name2ID})
	c.groupDefHashes = newHashes
	fl := newFilterLines
	c.filterLines.Store(&fl)
	return retired, newInuse
}

// retiredDialerTTL bounds how long a replaced wrapper may keep serving old
// connections before it is forcibly closed. Without a bound, a long-lived TCP
// or QUIC flow would retain the old wrapper and its underlying dialer forever.
// It is a variable so tests can shorten it.
var retiredDialerTTL = 10 * time.Minute

// retireDialer hands a wrapper with live connections over to idle retirement.
// A group no longer selects it, but its existing relay connections keep running
// until they finish or the TTL expires; Dialer.Retire closes it when idle. The
// close listener stops the timer and removes it from the map so retired
// wrappers do not accumulate.
// closeReplacedDialerSet finishes a group/dialer swap: it closes retired
// groups, retires or closes replaced dialers and discards newly created
// wrappers that did not make it into the live table. logPrefix names the
// calling update for diagnostics.
func (c *ControlPlane) closeReplacedDialerSet(
	retiredGroups []*outbound.DialerGroup,
	oldInuse, created, newInuse []*dialer.Dialer,
	logPrefix string,
) {
	for _, g := range retiredGroups {
		if g == nil {
			continue
		}
		if err := g.Close(); err != nil {
			log.WithError(err).Warnf("[%s] failed to close retired outbound group %q", logPrefix, g.Name)
		}
	}
	seen := make(map[*dialer.Dialer]struct{}, len(newInuse)+len(oldInuse)+len(created))
	for _, d := range newInuse {
		if d != nil {
			seen[d] = struct{}{}
		}
	}
	handle := func(d *dialer.Dialer) {
		if d == nil {
			return
		}
		if _, ok := seen[d]; ok {
			return
		}
		seen[d] = struct{}{}
		if d.ActiveConnCount() > 0 {
			c.retireDialer(d)
			return
		}
		if err := d.Close(); err != nil {
			log.WithError(err).Warnf("[%s] failed to close retired dialer", logPrefix)
		}
	}
	for _, d := range oldInuse {
		handle(d)
	}
	for _, d := range created {
		handle(d)
	}
}

func (c *ControlPlane) retireDialer(d *dialer.Dialer) {
	if d == nil || d.Closed() {
		return
	}
	timer := time.AfterFunc(retiredDialerTTL, func() {
		if d.Closed() {
			return
		}
		log.WithFields(log.Fields{
			"dialer":             d.Name,
			"active_connections": d.ActiveConnCount(),
		}).Warnln("Retired dialer TTL expired; closing remaining connections")
		_ = d.Close()
	})
	c.retiredDialers.Store(d, timer)
	_, closed := d.AddCloseListener(func() {
		timer.Stop()
		c.retiredDialers.Delete(d)
	})
	if closed {
		timer.Stop()
		c.retiredDialers.Delete(d)
		return
	}
	d.Retire()
}

// clearRemovedOutboundState sweeps kernel entries that still reference an
// outbound id no longer in the live table. Stable ids mean surviving groups
// need no remapping; only removed groups' cached routing decisions and
// connectivity shortcuts must go, so a future reuse of the slot starts clean.
func (c *ControlPlane) clearRemovedOutboundState(removed []consts.OutboundIndex) {
	if len(removed) == 0 || c.core == nil || c.core.bpf == nil {
		return
	}
	gone := make(map[uint8]struct{}, len(removed))
	for _, id := range removed {
		gone[uint8(id)] = struct{}{}
	}

	if m := c.core.bpf.RoutingTuplesMap; m != nil {
		var key bpfTuplesKey
		var val bpfRoutingResult
		var toDelete []bpfTuplesKey
		iter := m.Iterate()
		for iter.Next(&key, &val) {
			if _, ok := gone[val.Outbound]; ok {
				toDelete = append(toDelete, key)
			}
		}
		if err := iter.Err(); err != nil {
			log.Warnf("clear removed outbound routing tuples: %v", err)
		}
		for _, k := range toDelete {
			if err := m.Delete(k); err != nil {
				log.Debugf("delete removed outbound routing tuple: %v", err)
			}
		}
	}
	if m := c.core.bpf.OutboundConnectivityMap; m != nil {
		var key bpfOutboundConnectivityQuery
		var val uint32
		var toDelete []bpfOutboundConnectivityQuery
		iter := m.Iterate()
		for iter.Next(&key, &val) {
			if _, ok := gone[key.Outbound]; ok {
				toDelete = append(toDelete, key)
			}
		}
		if err := iter.Err(); err != nil {
			log.Warnf("clear removed outbound connectivity entries: %v", err)
		}
		for _, k := range toDelete {
			if err := m.Delete(k); err != nil {
				log.Debugf("delete removed outbound connectivity entry: %v", err)
			}
		}
	}
}
