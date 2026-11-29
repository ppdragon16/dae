/*
*  SPDX-License-Identifier: AGPL-3.0-only
*  Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"testing"
	"time"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	D "github.com/daeuniverse/outbound/dialer"
)

// TestPrioritiesSnapshotReportsPrioritySet pins the difference between a filter
// line that says `priority: '0'` and one that says nothing: both run with
// priority 0, but only the first one may be rewritten by the dashboard's editor.
func TestPrioritiesSnapshotReportsPrioritySet(t *testing.T) {
	common.InitMetrics()
	option := &dialer.GlobalOption{
		CheckDnsOptionRaw: dialer.CheckDnsOptionRaw{Raw: []string{"1.1.1.1:53"}},
		CheckInterval:     time.Hour,
	}
	proxy := &raceStubProxy{}
	mkDialer := func(name string) *dialer.Dialer {
		return dialer.NewDialer(proxy, option, &dialer.Property{Property: D.Property{Name: name}}, false)
	}
	d1, d2 := mkDialer("set"), mkDialer("unset")
	g := outbound.NewDialerGroup(option, "grp", []*dialer.Dialer{d1, d2},
		[]*dialer.Annotation{
			{Priority: 3, HasPriority: true},
			{},
		},
		dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_MinLastLatency},
		func(alive bool, networkType *common.NetworkType) {})
	c := &ControlPlane{outbounds: []*outbound.DialerGroup{g}}

	snap := c.PrioritiesSnapshot()
	if len(snap) != 1 || len(snap[0].Dialers) != 2 {
		t.Fatalf("unexpected snapshot shape: %+v", snap)
	}
	set := snap[0].Dialers[0]
	unset := snap[0].Dialers[1]
	if !set.PrioritySet || set.Priority != 3 || set.PrioritySpec != "3" {
		t.Fatalf("set line: %+v", set)
	}
	if unset.PrioritySet {
		t.Fatalf("line without priority must report priority_set=false: %+v", unset)
	}
	// The value still defaults to 0 -- it just is not "set".
	if unset.Priority != 0 {
		t.Fatalf("unset line priority = %d, want 0", unset.Priority)
	}
}

// TestAnnotationLinesSurviveDialerRecycling pins the map that groups the panel's
// priority editors by config line. ReplaceDialers keeps the existing dialer
// instances, so a map keyed by the freshly built ones loses every owner and the
// panel falls back to one row per dialer.
func TestAnnotationLinesSurviveDialerRecycling(t *testing.T) {
	common.InitMetrics()
	option := &dialer.GlobalOption{
		CheckDnsOptionRaw: dialer.CheckDnsOptionRaw{Raw: []string{"1.1.1.1:53"}},
		CheckInterval:     time.Hour,
	}
	proxy := &raceStubProxy{}
	mk := func(name string) *dialer.Dialer {
		return dialer.NewDialer(proxy, option, &dialer.Property{Property: D.Property{Name: name}}, false)
	}
	old1, old2 := mk("hk04"), mk("hk05")
	// One filter line owns both dialers.
	g := outbound.NewDialerGroup(option, "v4", []*dialer.Dialer{old1, old2},
		[]*dialer.Annotation{{Priority: 1, HasPriority: true}, {Priority: 1, HasPriority: true}},
		dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_MinLastLatency},
		func(alive bool, networkType *common.NetworkType) {})

	// A re-filter produces fresh instances with the same properties.
	new1, new2 := mk("hk04"), mk("hk05")
	g.ReplaceDialers([]*dialer.Dialer{new1, new2},
		[]*dialer.Annotation{{Priority: 2, HasPriority: true}, {Priority: 2, HasPriority: true}})
	g.SetAnnotationLines(annotationLinesFor([]*dialer.Dialer{new1, new2}, []int{0, 0}, g.Dialers))

	for _, d := range g.Dialers {
		line, ok := g.AnnotationLine(d)
		if !ok || line != 0 {
			t.Fatalf("dialer %s lost its owning filter line (ok=%v line=%d)", d.Name, ok, line)
		}
	}
	if len(g.Dialers) != 2 {
		t.Fatalf("group has %d dialers", len(g.Dialers))
	}
}
