package control

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync/atomic"

	"github.com/cilium/ebpf"
	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/dae/config"
	log "github.com/daeuniverse/dae/pkg/logger"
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
	viaDeps         map[consts.OutboundIndex][]consts.OutboundIndex
	groupSetChanged bool
}

// groupViaTargets returns the deduplicated non-direct upstream group
// names referenced by g via group-level via or filter annotations.
func groupViaTargets(g config.Group) ([]string, error) {
	groupVia := strings.TrimSpace(g.Via)
	if g.Redirect != "" && g.Name != g.Redirect {
		if groupVia != "" {
			return nil, fmt.Errorf("group %q cannot set both redirect and via", g.Name)
		}
		return nil, nil
	}
	var targets []string
	add := func(raw string) error {
		t, err := outbound.NormalizeVia("", raw)
		if err != nil {
			return fmt.Errorf("group %q: %w", g.Name, err)
		}
		if t == "" {
			return nil
		}
		if !slices.Contains(targets, t) {
			targets = append(targets, t)
		}
		return nil
	}
	if err := add(groupVia); err != nil {
		return nil, err
	}
	for _, annos := range g.FilterAnnotation {
		for _, p := range annos {
			if p != nil && p.Key == dialer.AnnotationKey_Via {
				if err := add(p.Val); err != nil {
					return nil, err
				}
			}
		}
	}
	return targets, nil
}

// ValidateOutboundGroupDAG validates redirect and via references
// across groups and rejects any cycle with the full cycle path.
func ValidateOutboundGroupDAG(groups []config.Group) error {
	userGroups := make(map[string]struct{}, len(groups))
	for _, g := range groups {
		if g.Name == "" {
			return fmt.Errorf("group name must not be empty")
		}
		if _, dup := userGroups[g.Name]; dup {
			return fmt.Errorf("duplicated outbound name: %v", g.Name)
		}
		if isReservedOutboundName(g.Name) {
			return fmt.Errorf("group name %q conflicts with a reserved outbound", g.Name)
		}
		userGroups[g.Name] = struct{}{}
	}

	var adj map[string][]string
	addEdge := func(from, to string) {
		if adj == nil {
			adj = make(map[string][]string)
		}
		adj[from] = append(adj[from], to)
	}
	for _, g := range groups {
		if g.Redirect != "" && g.Name != g.Redirect {
			if !isReservedOutboundName(g.Redirect) {
				if _, ok := userGroups[g.Redirect]; !ok {
					return fmt.Errorf("group %q redirects to unknown outbound %q", g.Name, g.Redirect)
				}
				addEdge(g.Name, g.Redirect)
			}
		}
		targets, err := groupViaTargets(g)
		if err != nil {
			return err
		}
		for _, target := range targets {
			if _, ok := userGroups[target]; !ok {
				return fmt.Errorf("group %q: unknown via group %q", g.Name, target)
			}
			addEdge(g.Name, target)
		}
	}
	if len(adj) == 0 {
		return nil
	}

	// 0 = unvisited, 1 = visiting, 2 = visited
	state := make(map[string]uint8, len(groups))
	stack := make([]string, 0, len(groups))
	var visit func(name string) error
	visit = func(name string) error {
		state[name] = 1
		stack = append(stack, name)
		for _, next := range adj[name] {
			switch state[next] {
			case 1:
				start := slices.Index(stack, next)
				cycle := make([]string, len(stack)-start+1)
				copy(cycle, stack[start:])
				cycle[len(cycle)-1] = next
				return fmt.Errorf("outbound group dependency cycle detected: %s", strings.Join(cycle, " -> "))
			case 0:
				if err := visit(next); err != nil {
					return err
				}
			}
		}
		stack = stack[:len(stack)-1]
		state[name] = 2
		return nil
	}
	for _, g := range groups {
		if state[g.Name] == 0 {
			if err := visit(g.Name); err != nil {
				return err
			}
		}
	}
	return nil
}

// buildViaDeps builds the dependency map (group ID -> upstream group
// IDs) used for lock-free discovery wakeups. Returns nil when no group uses
// via.
func buildViaDeps(groups []config.Group, name2ID map[string]uint8) map[consts.OutboundIndex][]consts.OutboundIndex {
	var deps map[consts.OutboundIndex][]consts.OutboundIndex
	for _, g := range groups {
		targets, err := groupViaTargets(g)
		if err != nil || len(targets) == 0 {
			continue
		}
		fromRaw, ok := name2ID[g.Name]
		if !ok {
			continue
		}
		fromID := consts.OutboundIndex(fromRaw)
		for _, target := range targets {
			toRaw, ok := name2ID[target]
			if !ok {
				continue
			}
			if deps == nil {
				deps = make(map[consts.OutboundIndex][]consts.OutboundIndex)
			}
			deps[fromID] = append(deps[fromID], consts.OutboundIndex(toRaw))
		}
	}
	return deps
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
		for _, d := range g.DialersSnapshot() {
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

// outboundIDs renders outbound ids for log fields. Retired outbounds no longer
// carry a name, so the id is the only stable identifier left.
func outboundIDs(ids []consts.OutboundIndex) []uint8 {
	out := make([]uint8, len(ids))
	for i, id := range ids {
		out[i] = uint8(id)
	}
	slices.Sort(out)
	return out
}

// planOutboundLayout keeps every surviving group on its old stable id, gives
// new groups the lowest free id, and never reuses an id that was live before
// this update or that belongs to a retired outbound (whose cached routing
// results and draining relays may still name it). A pure reorder therefore
// does not touch any outbound id.
func planOutboundLayout(
	oldOutbounds []*outbound.DialerGroup,
	oldRetired map[consts.OutboundIndex]retiredOutbound,
	oldDefHashes map[string]uint64,
	groups []config.Group,
) (*outboundLayout, error) {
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
	// entries, so it becomes allocatable only after reclaimRetiredOutbounds
	// has seen every reference gone. An already-retired id stays reserved for
	// the same reason.
	used := make(map[consts.OutboundIndex]struct{}, len(oldLiveIDs)+len(oldRetired)+len(groups))
	for id := range oldLiveIDs {
		used[id] = struct{}{}
	}
	for id := range oldRetired {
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

	// Validate redirect and via targets and cycles against the
	// prospective table before anything is built or mutated.
	if err := ValidateOutboundGroupDAG(groups); err != nil {
		return nil, err
	}
	layout.viaDeps = buildViaDeps(groups, layout.name2ID)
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
	dialers, annos, annoLines, err := dialerSet.FilterAndAnnotateOwners(group.Filter, group.FilterAnnotation, group.NextHop, group.Via)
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

// reservedDialers returns the direct and block dialer singletons from t, if present.
func (t *outboundTable) reservedDialers() (directDialer, blockDialer *dialer.Dialer) {
	if t == nil {
		return nil, nil
	}
	if len(t.groups) > int(consts.OutboundDirect) && t.groups[consts.OutboundDirect] != nil {
		if ds := t.groups[consts.OutboundDirect].DialersSnapshot(); len(ds) > 0 {
			directDialer = ds[0]
		}
	}
	if len(t.groups) > int(consts.OutboundBlock) && t.groups[consts.OutboundBlock] != nil {
		if ds := t.groups[consts.OutboundBlock].DialersSnapshot(); len(ds) > 0 {
			blockDialer = ds[0]
		}
	}
	return directDialer, blockDialer
}

// computeTransportForceRebuild returns the set of existing groups that have at
// least one dialer whose protocol-relevant transport options differ under
// option. Used by combined global+subscription updates so unchanged groups do
// not silently retain dialers constructed with stale TLS/transport defaults.
func computeTransportForceRebuild(oldTable *outboundTable, option *dialer.GlobalOption) map[string]bool {
	if oldTable == nil || option == nil {
		return nil
	}
	directDialer, blockDialer := oldTable.reservedDialers()
	var forceRebuild map[string]bool
	for _, g := range oldTable.groups {
		if g == nil {
			continue
		}
		for _, d := range g.DialersSnapshot() {
			if d == directDialer || d == blockDialer || d.Property == nil {
				continue
			}
			if transportOptionKey(d.Property, d.GlobalOption) != transportOptionKey(d.Property, option) {
				if forceRebuild == nil {
					forceRebuild = make(map[string]bool)
				}
				forceRebuild[g.Name] = true
				break
			}
		}
	}
	return forceRebuild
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
// Callers must hold outboundMetricsMu across this call and the following
// closeReplacedDialerSet so the metrics janitor cannot prune the old/new
// dialer handoff.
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
	type createdGroupRef struct {
		id    consts.OutboundIndex
		group *outbound.DialerGroup
		ref   *atomic.Pointer[outbound.DialerGroup]
	}
	var createdRefs []createdGroupRef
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
			groupRef := new(atomic.Pointer[outbound.DialerGroup])
			planID := uint8(plan.id)
			isStale := func() bool {
				cur := groupRef.Load()
				if cur == nil {
					return false
				}
				if cur.IsClosed() {
					return true
				}
				tbl := c.outboundTable()
				if tbl == nil || int(planID) >= len(tbl.groups) {
					return true
				}
				return tbl.groups[planID] != cur
			}
			baseCb := c.core.outboundAliveChangeCallbackWithGuard(planID, plan.name, c.runtimeStore, isStale)
			g = outbound.NewDialerGroup(plan.option, plan.name, plan.dialers, plan.annotations, plan.policy,
				func(alive bool, networkType *common.NetworkType) {
					baseCb(alive, networkType)
					if alive && !isStale() {
						c.notifyViaDependents(consts.OutboundIndex(planID))
					}
				})
			createdRefs = append(createdRefs, createdGroupRef{id: plan.id, group: g, ref: groupRef})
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
		for _, d := range g.DialersSnapshot() {
			if _, ok := seen[d]; ok {
				continue
			}
			seen[d] = struct{}{}
			newInuse = append(newInuse, d)
		}
	}

	retiredIDs := make(map[consts.OutboundIndex]retiredOutbound, len(oldTable.retired)+len(layout.removed))
	maps.Copy(retiredIDs, oldTable.retired)
	retiredAt := c.now()
	for _, id := range layout.removed {
		retiredIDs[id] = retiredOutbound{
			retiredAt:      retiredAt,
			routingPending: true,
		}
	}
	c.outbounds.Store(&outboundTable{
		groups:  newGroups,
		order:   layout.order,
		name2ID: layout.name2ID,
		viaDeps: layout.viaDeps,
		retired: retiredIDs,
	})
	for _, cr := range createdRefs {
		cr.ref.Store(cr.group)
	}
	// Mark retired groups closed immediately after publishing the new table so
	// any delayed status-change callback from an old group bails out before
	// touching outbound_connectivity_map, then resync replaced groups' live
	// connectivity state under connectivityMu to overwrite any stale write that
	// raced ahead of Close.
	for _, g := range retired {
		if g == nil {
			continue
		}
		if err := g.Close(); err != nil {
			log.WithError(err).Warnf("failed to close retired outbound group %q", g.Name)
		}
	}
	for _, cr := range createdRefs {
		if err := c.syncOutboundConnectivityFromGroup(cr.id); err != nil {
			log.WithError(err).Warnf("sync replaced outbound %v connectivity", cr.id)
		}
	}
	c.groupDefHashes = newHashes
	fl := newFilterLines
	c.filterLines.Store(&fl)
	return retired, newInuse
}

// retireDialer hands a wrapper with live connections over to idle retirement.
// A group no longer selects it, but its existing relay connections keep running
// until they finish; Dialer.Retire closes the wrapper as soon as its last
// connection or UDP endpoint is gone. There is no forced-close timer: an
// existing connection must not be cut by a bookkeeping update. The wrapper is
// tracked until close so plane shutdown can close whatever is left.
func (c *ControlPlane) retireDialer(d *dialer.Dialer) {
	if d == nil || d.Closed() {
		return
	}
	log.WithFields(log.Fields{
		"dialer":             d.Name,
		"active_connections": d.ActiveConnCount(),
	}).Infoln("Retiring dialer; existing connections keep running until they end")
	c.retiredDialers.Store(d, struct{}{})
	_, closed := d.AddCloseListener(func() {
		c.retiredDialers.Delete(d)
		log.WithField("dialer", d.Name).Debugln("Retired dialer closed after its last connection ended")
	})
	if closed {
		c.retiredDialers.Delete(d)
		return
	}
	d.Retire()
}

// closeReplacedDialerSet finishes a group/dialer swap: it retires or closes
// replaced dialers and discards newly created wrappers that did not make it
// into the live table (retired groups were already closed in
// applyPreparedOutbounds). logPrefix names the calling update for diagnostics.
func (c *ControlPlane) closeReplacedDialerSet(
	oldInuse, created, newInuse []*dialer.Dialer,
	logPrefix string,
) {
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

// retireOutboundConnectivity points the kernel connectivity shortcut of a
// removed outbound at the control plane (value 0) instead of leaving it on
// whatever direct/block short-circuit it previously had. Its cached routing
// results are kept, so an existing UDP flow still reaches the control plane
// and continues on the relay that is already draining rather than being
// short-circuited to direct/block now that the outbound is gone.
func (c *ControlPlane) retireOutboundConnectivity(removed []consts.OutboundIndex) {
	if len(removed) == 0 || c.core == nil ||
		(c.core.connectivityWriter == nil && (c.core.bpf == nil || c.core.bpf.bpfObjects == nil || c.core.bpf.OutboundConnectivityMap == nil)) {
		return
	}
	for _, id := range removed {
		if err := c.writeOutboundConnectivity(id, 0); err != nil {
			log.WithError(err).Warnf("retire outbound %v: write connectivity", id)
		}
	}
}

// deleteOutboundConnectivity resets the kernel connectivity shortcuts of the
// given outbound ids back to unset (0 -> direct fallback). Called once a
// retired outbound is reclaimed.
func (c *ControlPlane) deleteOutboundConnectivity(ids []consts.OutboundIndex) {
	if len(ids) == 0 || c.core == nil || c.core.bpf == nil || c.core.bpf.bpfObjects == nil || c.core.bpf.OutboundConnectivityMap == nil {
		return
	}
	c.core.connectivityMu.Lock()
	defer c.core.connectivityMu.Unlock()
	m := c.core.bpf.OutboundConnectivityMap
	for _, id := range ids {
		base := uint32(id) << 2
		for slot := range uint32(4) {
			if err := m.Update(base|slot, uint32(0), ebpf.UpdateAny); err != nil {
				log.Debugf("reset reclaimed outbound connectivity entry %d: %v", base|slot, err)
			}
		}
	}
}

// markRetiredOutboundsRoutingCommitted clears routingPending and starts the
// cooldown clock for retired outbound ids that are no longer emitted by the
// committed kernel rule table.
func (c *ControlPlane) markRetiredOutboundsRoutingCommitted(rules []bpfMatchSet) {
	c.outboundMetricsMu.Lock()
	defer c.outboundMetricsMu.Unlock()
	table := c.outboundTable()
	if len(table.retired) == 0 {
		return
	}
	hasPending := false
	for _, entry := range table.retired {
		if entry.routingPending {
			hasPending = true
			break
		}
	}
	if !hasPending {
		return
	}
	var inRules [256]bool
	for _, r := range rules {
		inRules[r.Outbound] = true
	}
	now := c.now()
	var updated map[consts.OutboundIndex]retiredOutbound
	for id, entry := range table.retired {
		if !entry.routingPending || inRules[id] {
			continue
		}
		if updated == nil {
			updated = make(map[consts.OutboundIndex]retiredOutbound, len(table.retired))
			maps.Copy(updated, table.retired)
		}
		entry.routingPending = false
		entry.retiredAt = now
		updated[id] = entry
	}
	if updated == nil {
		return
	}
	c.outbounds.Store(&outboundTable{
		groups:  table.groups,
		order:   table.order,
		name2ID: table.name2ID,
		viaDeps: table.viaDeps,
		retired: updated,
	})
}

// reclaimRetiredOutbounds releases retired outbound ids that no cached routing
// result references any more, once RoutingMap has stopped emitting them and
// retiredOutboundCooldown has elapsed (covering queued tcp_socket_binding_map
// SK_STORAGE entries that cannot be enumerated via RoutingTuplesMap).
func (c *ControlPlane) reclaimRetiredOutbounds() {
	if c.core == nil || c.core.bpf == nil || c.core.bpf.bpfObjects == nil || c.core.bpf.RoutingTuplesMap == nil {
		return
	}
	c.reclaimRetiredOutboundsWith(func(visit func(outbound uint8)) error {
		var key bpfTuplesKey
		var val bpfRoutingResult
		iter := c.core.bpf.RoutingTuplesMap.Iterate()
		for iter.Next(&key, &val) {
			visit(val.Outbound)
		}
		return iter.Err()
	})
}

func (c *ControlPlane) reclaimRetiredOutboundsWith(scanTuples func(visit func(outbound uint8)) error) {
	table := c.outboundTable()
	if len(table.retired) == 0 {
		return
	}
	now := c.now()
	var retiredMask [256]bool
	anyEligible := false
	for id, entry := range table.retired {
		retiredMask[id] = true
		if !entry.routingPending && now.Sub(entry.retiredAt) >= retiredOutboundCooldown {
			anyEligible = true
		}
	}
	if !anyEligible {
		return
	}
	// Wait for an RCU grace period so no in-flight BPF program that already
	// read an older RoutingMap can still write a retired outbound id into
	// RoutingTuplesMap after this scan begins.
	if c.core != nil && c.core.bpf != nil {
		if err := c.core.bpf.WaitGracePeriod(); err != nil {
			log.Warnf("reclaim retired outbounds: wait BPF grace period: %v", err)
			return
		}
	}
	var referenced [256]bool
	if err := scanTuples(func(outbound uint8) {
		if retiredMask[outbound] {
			referenced[outbound] = true
		}
	}); err != nil {
		log.Warnf("reclaim retired outbounds: iterate routing tuples: %v", err)
		return
	}
	var keptIDs []consts.OutboundIndex
	var reclaimed []consts.OutboundIndex
	var reclaimedMask [256]bool
	for id, entry := range table.retired {
		if entry.routingPending || now.Sub(entry.retiredAt) < retiredOutboundCooldown || referenced[id] {
			keptIDs = append(keptIDs, id)
			continue
		}
		reclaimed = append(reclaimed, id)
		reclaimedMask[id] = true
	}
	if log.IsLevelEnabled(log.DebugLevel) && len(keptIDs) > 0 {
		log.WithField("ids", outboundIDs(keptIDs)).Debugln("Retired outbound ids still reserved")
	}
	if len(reclaimed) == 0 {
		return
	}
	// Delete the connectivity entries before publishing: an id becomes
	// allocatable as soon as the pruned table is stored, so its old kernel
	// state must already be gone by then.
	c.deleteOutboundConnectivity(reclaimed)
	c.outboundMetricsMu.Lock()
	cur := c.outboundTable()
	nextRetired := make(map[consts.OutboundIndex]retiredOutbound, len(cur.retired))
	for id, entry := range cur.retired {
		if reclaimedMask[id] && !entry.routingPending {
			continue
		}
		nextRetired[id] = entry
	}
	c.outbounds.Store(&outboundTable{
		groups:  cur.groups,
		order:   cur.order,
		name2ID: cur.name2ID,
		viaDeps: cur.viaDeps,
		retired: nextRetired,
	})
	c.outboundMetricsMu.Unlock()
	log.WithField("ids", outboundIDs(reclaimed)).Infoln("Reclaimed retired outbound ids")
}
