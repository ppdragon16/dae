/*
*  SPDX-License-Identifier: AGPL-3.0-only
*  Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"net"
	"reflect"
	"testing"
	"time"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/dae/config"
	"github.com/daeuniverse/dae/internal/controlapi"
	"github.com/daeuniverse/dae/pkg/config_parser"
	D "github.com/daeuniverse/outbound/dialer"
)

// TestPrioritiesSnapshotReportsPrioritySet pins the difference between a filter
// line that says `priority: '0'` and one that says nothing: both run with
// priority 0, but only the first one may be rewritten by the dashboard's editor.
func TestPrioritiesSnapshotReportsPrioritySet(t *testing.T) {
	common.InitMetrics()
	option := &dialer.GlobalOption{CheckOptionsProvider: dialer.NewStaticCheckOptionsProvider(dialer.CheckOptions{UdpCheckDns: []string{"1.1.1.1:53"}, CheckInterval: time.Hour})}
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
	c := &ControlPlane{}
	c.outbounds.Store(testOutboundTable([]*outbound.DialerGroup{g}))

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
	option := &dialer.GlobalOption{CheckOptionsProvider: dialer.NewStaticCheckOptionsProvider(dialer.CheckOptions{UdpCheckDns: []string{"1.1.1.1:53"}, CheckInterval: time.Hour})}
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
	// One filter line owns both dialers; map them by Property like the
	// production replacement path does.
	byProperty := map[dialer.Property]int{*new1.Property: 0, *new2.Property: 0}
	g.SetAnnotationLines(ownerLineMap(g.Dialers, byProperty))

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

// TestSetPriorityMarksTheLineSet pins what the panel shows after a successful
// write-back: setting a priority at runtime must make the line report itself as
// having one, otherwise reloading the page still says "not set (default 0)"
// until the daemon re-reads the config.
func TestSetPriorityMarksTheLineSet(t *testing.T) {
	common.InitMetrics()
	option := &dialer.GlobalOption{CheckOptionsProvider: dialer.NewStaticCheckOptionsProvider(dialer.CheckOptions{UdpCheckDns: []string{"1.1.1.1:53"}, CheckInterval: time.Hour})}
	proxy := &raceStubProxy{}
	d := dialer.NewDialer(proxy, option, &dialer.Property{Property: D.Property{Name: "btf"}}, false)
	g := outbound.NewDialerGroup(option, "us", []*dialer.Dialer{d},
		[]*dialer.Annotation{{}}, // no priority annotation in the config
		dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_MinLastLatency},
		func(alive bool, networkType *common.NetworkType) {})
	c := &ControlPlane{}
	c.outbounds.Store(testOutboundTable([]*outbound.DialerGroup{g}))

	before := c.PrioritiesSnapshot()
	if len(before) != 1 || before[0].Dialers[0].PrioritySet {
		t.Fatalf("expected an unset line, got %+v", before)
	}

	if _, err := c.SetPriority("us", "btf", "", "1"); err != nil {
		t.Fatal(err)
	}
	after := c.PrioritiesSnapshot()
	got := after[0].Dialers[0]
	if !got.PrioritySet {
		t.Fatalf("priority still reported as unset after SetPriority: %+v", got)
	}
	if got.PrioritySpec != "1" || got.Priority != 1 {
		t.Fatalf("spec = %q priority = %d", got.PrioritySpec, got.Priority)
	}
}

// TestSetPriorityClear pins the "not set" direction at runtime: an empty spec
// removes the annotation so the panel shows the empty state again.
func TestSetPriorityClear(t *testing.T) {
	common.InitMetrics()
	option := &dialer.GlobalOption{CheckOptionsProvider: dialer.NewStaticCheckOptionsProvider(dialer.CheckOptions{UdpCheckDns: []string{"1.1.1.1:53"}, CheckInterval: time.Hour})}
	proxy := &raceStubProxy{}
	d := dialer.NewDialer(proxy, option, &dialer.Property{Property: D.Property{Name: "btf"}}, false)
	g := outbound.NewDialerGroup(option, "us", []*dialer.Dialer{d},
		[]*dialer.Annotation{{Priority: 2, HasPriority: true}},
		dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_MinLastLatency},
		func(alive bool, networkType *common.NetworkType) {})
	c := &ControlPlane{}
	c.outbounds.Store(testOutboundTable([]*outbound.DialerGroup{g}))

	if snap := c.PrioritiesSnapshot(); !snap[0].Dialers[0].PrioritySet {
		t.Fatalf("expected a set line: %+v", snap[0].Dialers[0])
	}
	if _, err := c.SetPriority("us", "btf", "", ""); err != nil {
		t.Fatal(err)
	}
	got := c.PrioritiesSnapshot()[0].Dialers[0]
	if got.PrioritySet {
		t.Fatalf("cleared line still reports set: %+v", got)
	}
	if got.Priority != 0 || got.PrioritySpec != "0" {
		t.Fatalf("cleared line should default to 0, got %+v", got)
	}
}

// TestFilterLineTexts pins the canonical rendering the write-back guard compares
// against: quotes are kept so values with spaces survive, and the annotation is not
// part of it.
func TestFilterLineTexts(t *testing.T) {
	sections, err := config_parser.Parse(`global {
    wan_interface: auto
}
routing {
    pname(NetworkManager) -> direct
}
group {
    g {
        policy: fixed(0)
        filter: subtag(x) && name(regex:'a b') [priority: '1']
    }
}
`)
	if err != nil {
		t.Fatal(err)
	}
	conf, err := config.New(sections)
	if err != nil {
		t.Fatal(err)
	}
	texts := filterLineTexts(conf.Group[0])
	if len(texts) != 1 {
		t.Fatalf("texts = %v", texts)
	}
	// Values keep their quotes (so spaces survive) and params use ", " / ": ".
	// The API normalizes both sides before comparing, so spacing is free.
	if texts[0] != `subtag("x") && name(regex: "a b")` {
		t.Fatalf("canonical text = %q", texts[0])
	}
}

// TestRetiredSnapshot pins the read-only retired view: removed outbound ids are
// listed in id order with their names, and only the retired wrappers still
// carrying live connections appear in the dialer list.
func TestRetiredSnapshot(t *testing.T) {
	common.InitMetrics()
	option := &dialer.GlobalOption{}
	active := dialer.NewDialer(ttlTestDialer{}, option,
		&dialer.Property{Property: D.Property{Name: "active"}, SubscriptionTag: "sub"}, false)
	l, r := net.Pipe()
	defer l.Close()
	defer r.Close()
	active.RegisterConn(l, r)
	active.Retire()

	closed := dialer.NewDialer(ttlTestDialer{}, option,
		&dialer.Property{Property: D.Property{Name: "closed"}, SubscriptionTag: "sub"}, false)
	_ = closed.Close()

	c := &ControlPlane{}
	c.outbounds.Store(&outboundTable{retired: map[consts.OutboundIndex]*outbound.DialerGroup{
		7: {Name: "old-proxy"},
		3: {Name: "old-auto"},
	}})
	c.retiredDialers.Store(active, struct{}{})
	c.retiredDialers.Store(closed, struct{}{})

	snap := c.RetiredSnapshot()
	wantOutbounds := []controlapi.RetiredOutbound{
		{ID: 3, Name: "old-auto"},
		{ID: 7, Name: "old-proxy"},
	}
	if !reflect.DeepEqual(snap.Outbounds, wantOutbounds) {
		t.Fatalf("outbounds = %+v, want %+v", snap.Outbounds, wantOutbounds)
	}
	if len(snap.Dialers) != 1 || snap.Dialers[0].Name != "active" || snap.Dialers[0].ActiveConnections != 1 {
		t.Fatalf("dialers = %+v, want only the active retired wrapper", snap.Dialers)
	}

	empty := (&ControlPlane{}).RetiredSnapshot()
	if empty.Outbounds == nil || empty.Dialers == nil {
		t.Fatalf("empty snapshot must carry empty slices: %+v", empty)
	}
}
