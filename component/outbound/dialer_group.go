/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package outbound

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	log "github.com/daeuniverse/dae/pkg/logger"
)

var ErrNoDialer = fmt.Errorf("no dialer")
var ErrNoAliveDialer = fmt.Errorf("no alive dialer")

var groupRTTClockBase = time.Now()

const (
	groupRTTValueBits = 24
	groupRTTValueMask = (1 << groupRTTValueBits) - 1
)

type dialerGroupMeta struct {
	annotations map[*dialer.Dialer]*dialer.Annotation
	raceGroups  map[string][]*dialer.Dialer
}

type DialerGroup struct {
	Name            string
	Dialers         []*dialer.Dialer
	selectionPolicy *dialer.DialerSelectionPolicy
	selector        Selector

	dialerToAnnotation map[*dialer.Dialer]*dialer.Annotation
	// dialerToAnnoLine records which `filter:` line of the group's config
	// produced each dialer's annotation. Dialers sharing a line share one
	// priority definition, so the control panel groups them by this index.
	dialerToAnnoLine map[*dialer.Dialer]int

	// Immutable lock-free snapshots updated under mu in NewDialerGroup,
	// ReplaceDialers, and UpdatePriorities so high-QPS hot paths (Select,
	// GetAnnotation, AppendRaceCandidates, dialersSnapshot) avoid RWMutex contention
	// and never observe a torn annotations/raceGroups pair.
	dialersSnap atomic.Pointer[[]*dialer.Dialer]
	metaSnap    atomic.Pointer[dialerGroupMeta]
	closed      atomic.Bool

	// lastConnRTT packs (monotonicMs << 24) | rttMs for the most recent real
	// proxied connection RTT observed on this group (including race winners).
	// 0 means no sample recorded.
	lastConnRTT atomic.Uint64

	mu sync.RWMutex
}

// RecordConnRTT updates this group's most recent real proxied connection RTT
// (in milliseconds) using a monotonic timestamp so /api/realtime stays
// lock-free and allocation-free.
func (g *DialerGroup) RecordConnRTT(ms int64) {
	if g == nil || ms <= 0 {
		return
	}
	if ms > groupRTTValueMask {
		ms = groupRTTValueMask
	}
	nowMs := uint64(time.Since(groupRTTClockBase).Milliseconds()) + 1
	g.lastConnRTT.Store((nowMs << groupRTTValueBits) | uint64(ms))
}

// LastConnRTT returns the most recent real proxied connection RTT (in
// milliseconds) recorded on this group if it is no older than maxAge (or
// regardless of age when maxAge <= 0). Returns 0 when absent or stale.
func (g *DialerGroup) LastConnRTT(maxAge time.Duration) int64 {
	if g == nil {
		return 0
	}
	packed := g.lastConnRTT.Load()
	if packed == 0 {
		return 0
	}
	ms := int64(packed & groupRTTValueMask)
	if maxAge > 0 {
		sampleAt := int64(packed >> groupRTTValueBits)
		nowMs := time.Since(groupRTTClockBase).Milliseconds() + 1
		if nowMs-sampleAt > maxAge.Milliseconds() {
			return 0
		}
	}
	return ms
}

func NewDialerGroup(
	option *dialer.GlobalOption,
	name string,
	dialers []*dialer.Dialer,
	dialersAnnotations []*dialer.Annotation,
	selectionPolicy dialer.DialerSelectionPolicy,
	aliveChangeCallback func(alive bool, networkType *common.NetworkType),
) *DialerGroup {
	if len(dialers) != len(dialersAnnotations) {
		panic(fmt.Sprintf("unmatched annotations length: %v dialers and %v annotations", len(dialers), len(dialersAnnotations)))
	}

	g := &DialerGroup{
		Name:               name,
		Dialers:            dialers,
		selectionPolicy:    &selectionPolicy,
		dialerToAnnotation: make(map[*dialer.Dialer]*dialer.Annotation),
	}

	for i, d := range dialers {
		g.dialerToAnnotation[d] = dialersAnnotations[i]
	}
	dialersCopy := dialers
	g.dialersSnap.Store(&dialersCopy)
	g.metaSnap.Store(&dialerGroupMeta{
		annotations: g.dialerToAnnotation,
		raceGroups:  buildRaceGroups(dialers, g.dialerToAnnotation),
	})

	var checkOptionsProvider dialer.CheckOptionsProvider
	if option != nil {
		checkOptionsProvider = option.CheckOptionsProvider
	}
	switch selectionPolicy.Policy {
	case consts.DialerSelectionPolicy_MinAverage10Latencies,
		consts.DialerSelectionPolicy_MinMovingAverageLatencies,
		consts.DialerSelectionPolicy_MinLastLatency:
		g.selector = NewLatencyBasedSelector(g, checkOptionsProvider, aliveChangeCallback)
	case consts.DialerSelectionPolicy_Fixed:
		g.selector = NewFixedSelector(g, aliveChangeCallback)
	case consts.DialerSelectionPolicy_Random:
		g.selector = NewRandomSelector(g, aliveChangeCallback)
	}

	if len(dialers) == 0 {
		if g.selector != nil {
			g.NotifyStatusChange(nil)
		}
	} else {
		for _, d := range dialers {
			d.RegisterDialerGroup(g)
			g.NotifyStatusChange(d)
		}
	}

	return g
}

// IsClosed reports whether Close has been called on the group.
func (g *DialerGroup) IsClosed() bool {
	return g == nil || g.closed.Load()
}

// Close unregisters the group from its dialers and clears cached selector
// state so any in-flight Select() exits immediately instead of looping on dead
// dialers (called when the plane is torn down).
func (g *DialerGroup) Close() error {
	g.closed.Store(true)
	dialers := g.dialersSnapshot()
	for _, d := range dialers {
		d.UnregisterDialerGroup(g)
	}
	if g.selector != nil && len(dialers) > 0 {
		g.selector.RemoveDialers(dialers)
	}
	return nil
}

// DialersSnapshot returns the current dialer slice lock-free. ReplaceDialers
// always publishes a fresh slice, so callers may iterate it safely without
// holding g.mu.
func (g *DialerGroup) DialersSnapshot() []*dialer.Dialer {
	return g.dialersSnapshot()
}

// dialersSnapshot returns the current slice header lock-free via dialersSnap.
// ReplaceDialers always allocates a fresh slice rather than mutating the old
// backing array, so callers may iterate the returned slice safely.
func (g *DialerGroup) dialersSnapshot() []*dialer.Dialer {
	if p := g.dialersSnap.Load(); p != nil {
		return *p
	}
	g.mu.RLock()
	out := g.Dialers
	g.mu.RUnlock()
	return out
}

// HasDialer reports whether d is currently registered in this group.
func (g *DialerGroup) HasDialer(d *dialer.Dialer) bool {
	if d == nil {
		return false
	}
	if m := g.metaSnap.Load(); m != nil {
		_, ok := m.annotations[d]
		return ok
	}
	g.mu.RLock()
	_, ok := g.dialerToAnnotation[d]
	g.mu.RUnlock()
	return ok
}

// GetAddLatency returns d's configured add_latency annotation, or 0 if d is no
// longer in the group.
func (g *DialerGroup) GetAddLatency(d *dialer.Dialer) time.Duration {
	if d == nil {
		return 0
	}
	anno := g.GetAnnotation(d)
	if anno == nil {
		return 0
	}
	return anno.AddLatency
}

// ReplaceDialers atomically replaces the dialer set in this group.
// Dialers are matched by Property: old dialers whose Property matches a new
// dialer are recycled; the rest are unregistered. New dialers with no Property
// match are registered in their place.
//
// It returns the new dialers that were recycled away (i.e. discarded in favour
// of the old instance). These are no longer referenced by this group, so the
// caller is responsible for closing them to avoid leaking their underlying
// connections.
func (g *DialerGroup) ReplaceDialers(
	newDialers []*dialer.Dialer,
	newAnnotations []*dialer.Annotation,
) (discarded []*dialer.Dialer) {
	if len(newDialers) != len(newAnnotations) {
		panic(fmt.Sprintf("unmatched annotations length: %v dialers and %v annotations", len(newDialers), len(newAnnotations)))
	}

	g.mu.Lock()

	// Build lookup: old Property -> old Dialer (for recycling).
	oldByProperty := make(map[dialer.Property]*dialer.Dialer, len(g.Dialers))
	for _, d := range g.Dialers {
		oldByProperty[*d.Property] = d
	}

	// Build the final list: recycle the old instance when the Property still
	// exists (that keeps its established connections), keep the new instance
	// otherwise. reused is a *pointer* set, not a Property set: when the old
	// list holds two instances with the same Property, oldByProperty maps only
	// the last one, and the shadowed duplicate must still be detected as
	// leaving so it gets unregistered (and closed by the caller).
	finalDialers := make([]*dialer.Dialer, 0, len(newDialers))
	annotations := make(map[*dialer.Dialer]*dialer.Annotation, len(newDialers))
	reused := make(map[*dialer.Dialer]struct{}, len(g.Dialers))
	for j, newD := range newDialers {
		d, ok := oldByProperty[*newD.Property]
		if !ok {
			d = newD
			d.RegisterDialerGroup(g)
		} else {
			// If the recycled dialer is currently marked not-alive, its
			// Latencies10 / MovingAverage are likely polluted with
			// TimeoutPenalty samples from the previous down period. Drop
			// them so the recovered node starts with a clean history on
			// this side of the update-sub.
			if !d.Alive() {
				d.ResetLatency()
			}
			reused[d] = struct{}{}
			// newD is superseded by the recycled old dialer; report it so the
			// caller can close it (skipping when AddReusableDialer handed back d).
			if newD != d {
				discarded = append(discarded, newD)
			}
		}
		finalDialers = append(finalDialers, d)
		annotations[d] = newAnnotations[j]
	}

	// Unregister old dialers that are leaving.
	var leaving []*dialer.Dialer
	for _, d := range g.Dialers {
		if _, ok := reused[d]; ok {
			continue
		}
		leaving = append(leaving, d)
		d.UnregisterDialerGroup(g)
	}

	// Update state.
	g.Dialers = finalDialers
	g.dialerToAnnotation = annotations
	dialersCopy := finalDialers
	g.dialersSnap.Store(&dialersCopy)
	g.metaSnap.Store(&dialerGroupMeta{
		annotations: annotations,
		raceGroups:  buildRaceGroups(finalDialers, annotations),
	})
	if len(leaving) > 0 {
		g.lastConnRTT.Store(0)
	}

	g.mu.Unlock()

	// Purge selector state for departing dialers before seeding the survivors:
	// the selector maps are not rebuilt with the group, so stale entries would
	// pin removed dialer instances for the lifetime of the group.
	//
	// This must stay outside g.mu. Selector.NotifyStatusChange takes s.mu and
	// then calls g.GetPriority/GetAnnotation (g.mu.RLock), so the established
	// order is s.mu -> g.mu. Calling RemoveDialers (s.mu.Lock) while holding
	// g.mu.Lock would invert it and can deadlock against a concurrent
	// NotifyStatusChange. The small window before the purge is benign:
	// DialerGroup.Select re-checks dialer.Alive(), and update-sub closes the
	// departing dialers only in the next phase.
	if len(leaving) > 0 && g.selector != nil {
		g.selector.RemoveDialers(leaving)
	}

	// Seed selector with current dialer state. When the group shrank to zero
	// dialers, still notify the selector with nil so aliveChangeCallback
	// reports false to eBPF for all four network types.
	if len(finalDialers) == 0 {
		if g.selector != nil {
			g.NotifyStatusChange(nil)
		}
	} else {
		for _, d := range finalDialers {
			g.NotifyStatusChange(d)
		}
	}

	return discarded
}

// SetAnnotationLines records the config filter line that owns each dialer's
// annotation. Called by the control plane right after the group is built.
func (g *DialerGroup) SetAnnotationLines(lines map[*dialer.Dialer]int) {
	g.mu.Lock()
	g.dialerToAnnoLine = lines
	g.mu.Unlock()
}

// AnnotationLine reports which config filter line owns this dialer's
// annotation, and whether that information is available.
func (g *DialerGroup) AnnotationLine(d *dialer.Dialer) (int, bool) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	line, ok := g.dialerToAnnoLine[d]
	return line, ok
}

func (g *DialerGroup) GetAnnotation(d *dialer.Dialer) *dialer.Annotation {
	if m := g.metaSnap.Load(); m != nil {
		return m.annotations[d]
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.dialerToAnnotation[d]
}

// buildRaceGroups indexes deduplicated dialers by their non-empty race_tag
// annotation in dialer-slice order. Returns nil when no dialer carries a
// race_tag so hot paths can skip racing with a single nil check.
func buildRaceGroups(dialers []*dialer.Dialer, annos map[*dialer.Dialer]*dialer.Annotation) map[string][]*dialer.Dialer {
	var groups map[string][]*dialer.Dialer
	var seen map[*dialer.Dialer]struct{}
	for _, d := range dialers {
		anno := annos[d]
		if anno == nil || anno.RaceTag == "" {
			continue
		}
		if seen == nil {
			seen = make(map[*dialer.Dialer]struct{}, len(dialers))
		}
		if _, dup := seen[d]; dup {
			continue
		}
		seen[d] = struct{}{}
		if groups == nil {
			groups = make(map[string][]*dialer.Dialer)
		}
		groups[anno.RaceTag] = append(groups[anno.RaceTag], d)
	}
	return groups
}

// RaceCandidate pairs a dialer participating in a race_tag round with its
// launch delay relative to t=0. The primary candidate (index 0) always has
// Delay == 0; each backup carries its own EffectiveRaceDelay().
type RaceCandidate struct {
	Dialer *dialer.Dialer
	Delay  time.Duration
}

// AppendRaceCandidates appends [primary, backup1, ...] for dialers in g sharing
// primary's non-empty race_tag annotation onto dst and returns the extended
// slice. Primary always has Delay == 0 (its own race_delay is ignored for this
// round); each backup carries its own EffectiveRaceDelay() relative to t=0.
// Only alive dialers supporting networkType are included, ordered with primary
// first and backups ranked by current priority and latency. Returns dst
// unchanged when racing does not apply (no race_tag or no eligible backups).
func (g *DialerGroup) AppendRaceCandidates(dst []RaceCandidate, primary *dialer.Dialer, networkType *common.NetworkType, maxCount int) []RaceCandidate {
	if g == nil || primary == nil || g.closed.Load() {
		return dst
	}
	meta := g.metaSnap.Load()
	if meta == nil || len(meta.raceGroups) == 0 {
		return dst
	}
	anno := meta.annotations[primary]
	if anno == nil || anno.RaceTag == "" {
		return dst
	}
	members := meta.raceGroups[anno.RaceTag]
	if len(members) <= 1 {
		return dst
	}

	netIdx := -1
	if networkType != nil {
		netIdx = common.NetworkTypeToIndex(networkType)
	}
	type rankedBackup struct {
		d     *dialer.Dialer
		pri   int
		lat   time.Duration
		delay time.Duration
	}
	var backupsBuf [8]rankedBackup
	backups := backupsBuf[:0]
	topK := 0
	if maxCount > 0 && maxCount <= len(backupsBuf)+1 {
		topK = maxCount - 1
	} else if maxCount != 1 {
		if n := len(members) - 1; n > len(backupsBuf) {
			backups = make([]rankedBackup, 0, n)
		}
	}
	for _, d := range members {
		if d == primary || d == nil || d.Closed() || !d.Alive() {
			continue
		}
		if d.NeedAliveState() && netIdx >= 0 && !d.Supported(netIdx) {
			continue
		}
		// Snapshot latency and priority once per candidate before sorting so
		// concurrent connectivity checks cannot mutate keys mid-sort, and fall
		// back to LastLatency on non-latency policies (random/fixed) so
		// conditional priorities and tie-breaking still reflect measured RTT.
		rawLat := g.CurrentLatency(d)
		if rawLat == 0 {
			if l, ok := d.LastLatency(g); ok {
				rawLat = l
			}
		}
		da := meta.annotations[d]
		var addLat time.Duration
		if da != nil {
			addLat = da.AddLatency
		}
		effLat := rawLat + addLat
		pri := priorityForLatency(da, effLat)
		cand := rankedBackup{
			d:     d,
			pri:   pri,
			lat:   effLat,
			delay: da.EffectiveRaceDelay(),
		}
		if topK > 0 {
			// Maintain a stack-only sorted top-K slice, preserving config order
			// on equal (pri, lat) ties.
			ins := len(backups)
			for j := range backups {
				b := backups[j]
				if cand.pri > b.pri || (cand.pri == b.pri && cand.lat < b.lat) {
					ins = j
					break
				}
			}
			if ins >= topK {
				continue
			}
			if len(backups) < topK {
				backups = append(backups, cand)
			}
			copy(backups[ins+1:], backups[ins:len(backups)-1])
			backups[ins] = cand
			continue
		}
		if maxCount == 1 {
			// Only primary is requested, yet at least one backup exists.
			backups = append(backups, cand)
			break
		}
		backups = append(backups, cand)
	}
	if len(backups) == 0 {
		return dst
	}
	if topK == 0 && len(backups) > 1 {
		slices.SortStableFunc(backups, func(a, b rankedBackup) int {
			if a.pri != b.pri {
				return cmp.Compare(b.pri, a.pri)
			}
			return cmp.Compare(a.lat, b.lat)
		})
	}
	limit := len(backups) + 1
	if maxCount > 0 && limit > maxCount {
		limit = maxCount
	}
	if cap(dst)-len(dst) < limit {
		grown := make([]RaceCandidate, len(dst), len(dst)+limit)
		copy(grown, dst)
		dst = grown
	}
	dst = append(dst, RaceCandidate{Dialer: primary})
	for i := 0; i < limit-1; i++ {
		dst = append(dst, RaceCandidate{
			Dialer: backups[i].d,
			Delay:  backups[i].delay,
		})
	}
	return dst
}

func priorityForLatency(anno *dialer.Annotation, latency time.Duration) int {
	if anno == nil {
		return 0
	}
	for _, p := range anno.ConditionalPriority {
		if latency >= p.Low && latency <= p.High {
			return p.Pri
		}
	}
	return anno.Priority
}

// UpdatePriorities atomically updates the priority annotations of matching
// dialers via copy-on-write so lock-free readers of metaSnap never race
// with map or struct field mutations.
func (g *DialerGroup) UpdatePriorities(match func(d *dialer.Dialer) bool, pri int, condPris []*dialer.Priority, hasPriority bool) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	matched := 0
	var nextMap map[*dialer.Dialer]*dialer.Annotation
	for _, d := range g.Dialers {
		if !match(d) {
			continue
		}
		if nextMap == nil {
			nextMap = make(map[*dialer.Dialer]*dialer.Annotation, len(g.dialerToAnnotation))
			for k, v := range g.dialerToAnnotation {
				nextMap[k] = v
			}
		}
		var next dialer.Annotation
		if cur := nextMap[d]; cur != nil {
			next = *cur
		}
		next.Priority = pri
		next.ConditionalPriority = condPris
		next.HasPriority = hasPriority
		nextMap[d] = &next
		matched++
	}
	if nextMap != nil {
		g.dialerToAnnotation = nextMap
		var rg map[string][]*dialer.Dialer
		if cur := g.metaSnap.Load(); cur != nil {
			rg = cur.raceGroups
		}
		g.metaSnap.Store(&dialerGroupMeta{
			annotations: nextMap,
			raceGroups:  rg,
		})
	}
	return matched
}

// Returns the priority given an observed latency.
// If a "ConditionalPriority" is present, it is applied;
// Otherwise the default fixed Priority is returned.
func (g *DialerGroup) GetPriority(d *dialer.Dialer, latency time.Duration) int {
	anno := g.GetAnnotation(d)
	if anno == nil {
		return 0
	}
	for _, p := range anno.ConditionalPriority {
		if latency >= p.Low && latency <= p.High {
			return p.Pri
		}
	}
	return anno.Priority
}

// Selected returns the dialer currently chosen for networkType, or nil. Unlike
// Select it never reports unavailability, so read-only callers (the control
// API) can ask without side effects on the dialer's state.
func (g *DialerGroup) Selected(networkType *common.NetworkType) *dialer.Dialer {
	if g.selector == nil {
		return nil
	}
	return g.selector.Select(networkType)
}

// CurrentLatency returns the latency the selector sorts d by under the group's
// selection policy, without the add_latency annotation. Zero means no sample
// has been taken yet.
func (g *DialerGroup) CurrentLatency(d *dialer.Dialer) time.Duration {
	switch g.GetSelectionPolicy() {
	case consts.DialerSelectionPolicy_MinLastLatency:
		lat, _ := d.LastLatency(g)
		return lat
	case consts.DialerSelectionPolicy_MinAverage10Latencies:
		lat, _ := d.AvgLatency(g)
		return lat
	case consts.DialerSelectionPolicy_MinMovingAverageLatencies:
		return d.MovingAverageLatency(g)
	default:
		return 0
	}
}

// CurrentPriority returns the priority sorting actually applies to d right now.
// Conditional priorities depend on the observed latency, so the annotation's
// fixed Priority is not the effective one; callers that display "the priority"
// want this.
func (g *DialerGroup) CurrentPriority(d *dialer.Dialer) int {
	latency := g.CurrentLatency(d) + g.GetAddLatency(d)
	return g.GetPriority(d, latency)
}

func (g *DialerGroup) GetSelectionPolicy() (policy consts.DialerSelectionPolicy) {
	return g.selectionPolicy.Policy
}

// SelectFallbackIpVersion selects a dialer from group according to selectionPolicy. If 'strictIpVersion' is false and no alive dialer, it will fallback to another ipversion.
func (g *DialerGroup) SelectFallbackIpVersion(networkType *common.NetworkType, strictIpVersion bool) (dialer *dialer.Dialer, fallback bool, err error) {
	dialer, err = g.Select(networkType)
	if !strictIpVersion && errors.Is(err, ErrNoAliveDialer) {
		dialer, err = g.Select(networkType.GetAnotherIpVersion())
		fallback = true
	}
	return
}

func (g *DialerGroup) Select(networkType *common.NetworkType) (d *dialer.Dialer, err error) {
	if g.closed.Load() {
		return nil, ErrNoAliveDialer
	}
	dialers := g.dialersSnapshot()
	if len(dialers) == 0 {
		return nil, ErrNoDialer
	}

	var prev *dialer.Dialer
	maxAttempts := len(dialers) + 1
	for range maxAttempts {
		if g.closed.Load() {
			return nil, ErrNoAliveDialer
		}
		d = g.selector.Select(networkType)
		if d == nil {
			return nil, ErrNoAliveDialer
		}
		if d.Alive() {
			return d, nil
		}
		d.ReportUnavailable()
		if d == prev {
			return nil, ErrNoAliveDialer
		}
		prev = d
		if !g.HasDialer(d) {
			g.selector.RemoveDialers([]*dialer.Dialer{d})
		}
	}
	return nil, ErrNoAliveDialer
}

func (g *DialerGroup) PrintLatency() {
	if log.IsLevelEnabled(log.InfoLevel) {
		for i := range 4 {
			networkType := common.IndexToNetworkType(i)
			// Do not hold g.mu around PrintLatencies: selectors acquire s.mu
			// first and then read group state under g.mu.RLock (s.mu -> g.mu).
			// Taking g.mu.RLock here would invert that order and deadlock when
			// ReplaceDialers waits on g.mu.Lock against NotifyStatusChange.
			g.selector.PrintLatencies(networkType, log.Infoln)
		}
	}
}

func (g *DialerGroup) NotifyStatusChange(dialer *dialer.Dialer) {
	if g.closed.Load() {
		return
	}
	g.selector.NotifyStatusChange(dialer)
}

// ForEachAliveState invokes fn under the selector lock for every network type
// whose alive state has been recorded. Returns the number of visited entries
// and the first error returned by fn.
func (g *DialerGroup) ForEachAliveState(fn func(alive bool, networkType *common.NetworkType) error) (int, error) {
	if g.selector == nil {
		return 0, nil
	}
	visited := 0
	err := g.selector.ForEachAliveState(func(alive bool, networkType *common.NetworkType) error {
		visited++
		return fn(alive, networkType)
	})
	return visited, err
}

func (g *DialerGroup) GetEmaAlpha() float64 {
	return g.selectionPolicy.EmaAlpha
}

func (g *DialerGroup) GetTimeoutPenalty() time.Duration {
	return g.selectionPolicy.TimeoutPenalty
}
