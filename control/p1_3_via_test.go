/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"context"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/dae/config"
	"github.com/daeuniverse/dae/pkg/config_parser"
	D "github.com/daeuniverse/outbound/dialer"
)

func TestValidateOutboundGroupDAG(t *testing.T) {
	tests := []struct {
		name    string
		groups  []config.Group
		wantErr string
	}{
		{
			name: "valid diamond DAG",
			groups: []config.Group{
				{Name: "edge"},
				{Name: "mid_a", Via: "edge"},
				{Name: "mid_b", Via: "edge"},
				{
					Name: "landing",
					FilterAnnotation: [][]*config_parser.Param{
						{{Key: dialer.AnnotationKey_Via, Val: "mid_a"}},
						{{Key: dialer.AnnotationKey_Via, Val: "mid_b"}},
						{{Key: dialer.AnnotationKey_Via, Val: "direct"}},
					},
				},
			},
		},
		{
			name:    "self loop",
			groups:  []config.Group{{Name: "a", Via: "a"}},
			wantErr: "a -> a",
		},
		{
			name: "two node cycle",
			groups: []config.Group{
				{Name: "a", Via: "b"},
				{Name: "b", Via: "a"},
			},
			wantErr: "a -> b -> a",
		},
		{
			name: "three node cycle via redirect and via",
			groups: []config.Group{
				{Name: "a", Via: "b"},
				{Name: "b", Redirect: "c"},
				{Name: "c", Via: "a"},
			},
			wantErr: "cycle detected",
		},
		{
			name: "filter annotation cycle",
			groups: []config.Group{
				{
					Name: "a",
					FilterAnnotation: [][]*config_parser.Param{
						{{Key: dialer.AnnotationKey_Via, Val: "b"}},
					},
				},
				{Name: "b", Via: "a"},
			},
			wantErr: "a -> b -> a",
		},
		{
			name:    "unknown target",
			groups:  []config.Group{{Name: "a", Via: "missing"}},
			wantErr: `unknown via group "missing"`,
		},
		{
			name:    "block target rejected",
			groups:  []config.Group{{Name: "a", Via: "block"}},
			wantErr: `via cannot be "block"`,
		},
		{
			name:    "redirect and via conflict",
			groups:  []config.Group{{Name: "a", Redirect: "b", Via: "b"}, {Name: "b"}},
			wantErr: "cannot set both redirect and via",
		},
		{
			name: "unknown redirect target preserves message",
			groups: []config.Group{
				{Name: "a", Redirect: "ghost"},
			},
			wantErr: `group "a" redirects to unknown outbound "ghost"`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := validateOutboundGroupDAG(tc.groups)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error %q does not contain %q", err.Error(), tc.wantErr)
			}
		})
	}
}

func TestPlanOutboundLayoutRejectsRemovingReferencedGroup(t *testing.T) {
	old := layoutGroups("upstream", "landing")
	_, err := planOutboundLayout(old, nil, nil, []config.Group{
		{Name: "landing", Via: "upstream"},
	})
	if err == nil || !strings.Contains(err.Error(), `unknown via group "upstream"`) {
		t.Fatalf("expected rejection removing referenced group, got: %v", err)
	}
}

func TestGroupDefinitionHashIncludesVia(t *testing.T) {
	a := config.Group{Name: "landing", Policy: "fixed(0)", Via: "up1"}
	b := config.Group{Name: "landing", Policy: "fixed(0)", Via: "up2"}
	c := config.Group{Name: "landing", Policy: "fixed(0)"}
	if groupDefinitionHash(a) == groupDefinitionHash(b) {
		t.Fatal("expected distinct hash for different Via values")
	}
	if groupDefinitionHash(a) == groupDefinitionHash(c) {
		t.Fatal("expected distinct hash when Via is cleared")
	}
}

func TestValidateAndSetRedirectRespectsViaCycles(t *testing.T) {
	cp := &ControlPlane{}
	groups := []*outbound.DialerGroup{
		{Name: consts.OutboundDirect.String()},
		{Name: consts.OutboundBlock.String()},
		outbound.NewDialerGroup(nil, "a", nil, nil, dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed}, nil),
		outbound.NewDialerGroup(nil, "b", nil, nil, dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed}, nil),
		outbound.NewDialerGroup(nil, "c", nil, nil, dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed}, nil),
		outbound.NewDialerGroup(nil, "backup", nil, nil, dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed}, nil),
	}
	tbl := testOutboundTable(groups)
	// a -> b -> c via via.
	tbl.viaDeps = map[consts.OutboundIndex][]consts.OutboundIndex{
		2: {3},
		3: {4},
	}
	cp.outbounds.Store(tbl)

	// 1-hop cycle: b -> a
	if err := cp.ValidateRedirect("b", "a"); err == nil {
		t.Fatal("expected ValidateRedirect to reject cycle b -> a via via")
	}
	// 2-hop cycle: c -> a
	if err := cp.SetRedirect("c", "a"); err == nil {
		t.Fatal("expected SetRedirect to reject cycle c -> a via via")
	}
	// Valid redirect: b -> backup
	if err := cp.SetRedirect("b", "backup"); err != nil {
		t.Fatalf("expected valid redirect b -> backup, got: %v", err)
	}
	if got := cp.resolveOutboundGroup("b"); got == nil || got.Name != "backup" {
		t.Fatalf("resolveOutboundGroup(b) = %v, want backup", got)
	}
	// Redirecting upstream to block makes resolveOutboundGroup return nil.
	if err := cp.SetRedirect("b", "block"); err != nil {
		t.Fatalf("expected valid redirect b -> block, got: %v", err)
	}
	if got := cp.resolveOutboundGroup("b"); got != nil {
		t.Fatalf("resolveOutboundGroup(b redirected to block) = %v, want nil", got)
	}
	// Clear redirect restores b.
	if err := cp.SetRedirect("b", ""); err != nil {
		t.Fatalf("clear redirect b: %v", err)
	}
	if got := cp.resolveOutboundGroup("b"); got == nil || got.Name != "b" {
		t.Fatalf("resolveOutboundGroup(b after clear) = %v, want b", got)
	}
}

func TestViaHotReloadRebuildsOnlyWhenTargetChanges(t *testing.T) {
	common.InitMetrics()
	runtimeStore := &runtimeConfigStore{}
	option := dialer.NewGlobalOption(&config.GlobalTrimmed{})
	option.CheckOptionsProvider = &globalCheckOptionsProvider{store: runtimeStore}
	directD := dialer.NewDialer(&raceStubProxy{}, option, &dialer.Property{Property: D.Property{Name: "direct"}}, false)
	blockD := dialer.NewDialer(&raceStubProxy{}, option, &dialer.Property{Property: D.Property{Name: "block"}}, false)
	directG := outbound.NewDialerGroup(option, "direct", []*dialer.Dialer{directD}, []*dialer.Annotation{{}},
		dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed}, nil)
	blockG := outbound.NewDialerGroup(option, "block", []*dialer.Dialer{blockD}, []*dialer.Annotation{{}},
		dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed}, nil)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	cp := &ControlPlane{
		core:           &controlPlaneCore{closed: ctx},
		groupDefHashes: make(map[string]uint64),
		config:         &config.ConfigTrimmed{Global: &config.GlobalTrimmed{}},
		runtimeStore:   runtimeStore,
	}

	links := map[string][]string{
		"sub": {
			"socks5://127.0.0.1:1081#up1",
			"socks5://127.0.0.1:1082#up2",
			"socks5://127.0.0.1:1083#land",
		},
	}
	initCfg := mustParseGroups(t, `group {
  g1 {
    filter: name(up1)
    policy: fixed(0)
  }
  g2 {
    filter: name(up2)
    policy: fixed(0)
  }
  landing {
    via: g1
    filter: name(land)
    policy: fixed(0)
  }
}`)
	oldSet := outbound.NewDialerSetFromLinks(option, links)
	oldSet.SetGroupResolver(cp.resolveOutboundGroup)
	groups := []*outbound.DialerGroup{directG, blockG}
	for _, g := range initCfg {
		members, err := buildOutboundGroupMembers(g, oldSet, option, directD, nil)
		if err != nil {
			t.Fatalf("build %q: %v", g.Name, err)
		}
		dg := outbound.NewDialerGroup(members.option, g.Name, members.dialers, members.annotations, members.policy, nil)
		groups = append(groups, dg)
		cp.groupDefHashes[g.Name] = groupDefinitionHash(g)
	}
	tbl := testOutboundTable(groups)
	tbl.viaDeps = buildViaDeps(initCfg, tbl.name2ID)
	cp.outbounds.Store(tbl)

	origLanding := groups[4].DialersSnapshot()[0]
	if origLanding.Property.Via != "g1" {
		t.Fatalf("initial landing Via = %q, want g1", origLanding.Property.Via)
	}

	// Update upstream g1 only: landing wrapper must be reused untouched.
	upUpdated := mustParseGroups(t, `group {
  g1 {
    filter: name(up2)
    policy: fixed(0)
  }
  g2 {
    filter: name(up2)
    policy: fixed(0)
  }
  landing {
    via: g1
    filter: name(land)
    policy: fixed(0)
  }
}`)
	layout1, err := planOutboundLayout(cp.outboundTable().groups, nil, cp.groupDefHashes, upUpdated)
	if err != nil {
		t.Fatalf("planOutboundLayout #1: %v", err)
	}
	set1 := outbound.NewDialerSetFromLinks(option, links)
	set1.SetGroupResolver(cp.resolveOutboundGroup)
	plans1, created1, err := cp.prepareOutboundGroups(layout1, upUpdated, set1, option)
	if err != nil {
		t.Fatalf("prepareOutboundGroups #1: %v", err)
	}
	oldInuse1 := cp.outboundTable().liveDialers()
	_, newInuse1 := cp.applyPreparedOutbounds(layout1, plans1)
	cp.closeReplacedDialerSet(oldInuse1, created1, newInuse1, "test1")
	afterUpLanding := cp.outboundTable().groups[layout1.ids["landing"]].DialersSnapshot()[0]
	if afterUpLanding != origLanding {
		t.Fatal("updating upstream group unexpectedly replaced downstream landing dialer wrapper")
	}

	// Switch landing via from g1 to g2: landing wrapper MUST be replaced.
	switched := mustParseGroups(t, `group {
  g1 {
    filter: name(up2)
    policy: fixed(0)
  }
  g2 {
    filter: name(up2)
    policy: fixed(0)
  }
  landing {
    via: g2
    filter: name(land)
    policy: fixed(0)
  }
}`)
	layout2, err := planOutboundLayout(cp.outboundTable().groups, nil, cp.groupDefHashes, switched)
	if err != nil {
		t.Fatalf("planOutboundLayout #2: %v", err)
	}
	set2 := outbound.NewDialerSetFromLinks(option, links)
	set2.SetGroupResolver(cp.resolveOutboundGroup)
	plans2, created2, err := cp.prepareOutboundGroups(layout2, switched, set2, option)
	if err != nil {
		t.Fatalf("prepareOutboundGroups #2: %v", err)
	}
	oldInuse2 := cp.outboundTable().liveDialers()
	_, newInuse2 := cp.applyPreparedOutbounds(layout2, plans2)
	cp.closeReplacedDialerSet(oldInuse2, created2, newInuse2, "test2")
	afterSwitchLanding := cp.outboundTable().groups[layout2.ids["landing"]].DialersSnapshot()[0]
	if afterSwitchLanding == origLanding || afterSwitchLanding.Property.Via != "g2" {
		t.Fatalf("expected new landing dialer bound to g2, got same=%v dp=%q", afterSwitchLanding == origLanding, afterSwitchLanding.Property.Via)
	}
}

func TestNotifyViaDependentsWakesChainedDialer(t *testing.T) {
	probe := &wakeProbeProxy{}
	probeOther := &wakeProbeProxy{}
	opt := &dialer.GlobalOption{
		CheckOptionsProvider: dialer.NewStaticCheckOptionsProvider(dialer.CheckOptions{
			UdpCheckDns:   []string{"1.1.1.1:53"},
			CheckInterval: time.Hour,
		}),
	}
	chained := dialer.NewDialer(probe, opt, &dialer.Property{
		Property: D.Property{Name: "land"},
		Via:      "up",
	}, true)
	chainedOther := dialer.NewDialer(probeOther, opt, &dialer.Property{
		Property: D.Property{Name: "land_other"},
		Via:      "other_up",
	}, true)
	defer chained.Close()
	defer chainedOther.Close()

	upGrp := outbound.NewDialerGroup(opt, "up", nil, nil,
		dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed}, nil)
	otherUpGrp := outbound.NewDialerGroup(opt, "other_up", nil, nil,
		dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed}, nil)
	landGrp := outbound.NewDialerGroup(opt, "land", []*dialer.Dialer{chained, chainedOther}, []*dialer.Annotation{{}, {}},
		dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed, FixedIndex: 0}, nil)
	defer upGrp.Close()
	defer otherUpGrp.Close()
	defer landGrp.Close()

	tbl := testOutboundTable([]*outbound.DialerGroup{
		{Name: "direct"},
		{Name: "block"},
		upGrp,
		otherUpGrp,
		landGrp,
	})
	tbl.viaDeps = map[consts.OutboundIndex][]consts.OutboundIndex{
		4: {2, 3},
	}
	cp := &ControlPlane{}
	cp.outbounds.Store(tbl)

	chained.ActivateCheck()
	chainedOther.ActivateCheck()
	deadline := time.Now().Add(2 * time.Second)
	for (probe.attempts.Load() < 2 || chained.Alive() || probeOther.attempts.Load() < 2 || chainedOther.Alive()) && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	before := probe.attempts.Load()
	beforeOther := probeOther.attempts.Load()
	if before < 2 || chained.Alive() || beforeOther < 2 || chainedOther.Alive() {
		t.Fatalf("chained dialers did not finish failed initial round: attempts=%d/%d alive=%v/%v", before, beforeOther, chained.Alive(), chainedOther.Alive())
	}
	// Wake dependents of "up" (id 2): only "land" should wake, not "land_other" (bound to "other_up").
	cp.notifyViaDependents(2)
	deadline = time.Now().Add(2 * time.Second)
	for probe.attempts.Load() <= before && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if probe.attempts.Load() <= before {
		t.Fatalf("expected notifyViaDependents to wake chained dialer, before=%d after=%d", before, probe.attempts.Load())
	}
	time.Sleep(30 * time.Millisecond)
	if probeOther.attempts.Load() != beforeOther {
		t.Fatalf("expected unrelated chained dialer bound to other_up to stay asleep, before=%d after=%d", beforeOther, probeOther.attempts.Load())
	}
}

func TestViaOuterRaceTagCandidates(t *testing.T) {
	opt := dialer.NewGlobalOption(&config.GlobalTrimmed{})
	upD := dialer.NewDialer(&wakeProbeProxy{}, opt, &dialer.Property{Property: D.Property{Name: "up"}}, false)
	upD.Update(true, 5*time.Millisecond, common.NETWORK_TCP4, nil)
	defer upD.Close()
	upGrp := outbound.NewDialerGroup(opt, "up", []*dialer.Dialer{upD}, []*dialer.Annotation{{}},
		dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed, FixedIndex: 0}, nil)
	defer upGrp.Close()

	resolver := func(name string) *outbound.DialerGroup {
		if name == "up" {
			return upGrp
		}
		return nil
	}
	l1 := dialer.NewDialer(outbound.NewGroupDialer("up", resolver), opt, &dialer.Property{Property: D.Property{Name: "l1"}, Via: "up"}, false)
	l2 := dialer.NewDialer(outbound.NewGroupDialer("up", resolver), opt, &dialer.Property{Property: D.Property{Name: "l2"}, Via: "up"}, false)
	l1.Update(true, 5*time.Millisecond, common.NETWORK_TCP4, nil)
	l2.Update(true, 10*time.Millisecond, common.NETWORK_TCP4, nil)
	defer l1.Close()
	defer l2.Close()

	landGrp := outbound.NewDialerGroup(opt, "landing",
		[]*dialer.Dialer{l1, l2},
		[]*dialer.Annotation{
			{RaceTag: "r", RaceDelay: 0, HasRaceDelay: true},
			{RaceTag: "r", RaceDelay: 50 * time.Millisecond, HasRaceDelay: true},
		},
		dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed, FixedIndex: 0}, nil)
	defer landGrp.Close()

	cands := landGrp.AppendRaceCandidates(nil, l1, common.NETWORK_TCP4, maxRaceCandidates)
	if len(cands) != 2 || cands[0].Dialer != l1 || cands[1].Dialer != l2 {
		t.Fatalf("unexpected outer race candidates for via landing group: %v", cands)
	}
}

type wakeProbeProxy struct {
	raceStubProxy
	attempts atomic.Int32
}

func (w *wakeProbeProxy) Alive() bool       { return true }
func (w *wakeProbeProxy) Connect() error    { return nil }
func (w *wakeProbeProxy) Disconnect() error { return nil }
func (w *wakeProbeProxy) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	w.attempts.Add(1)
	return nil, context.DeadlineExceeded
}
func (w *wakeProbeProxy) ListenPacket(ctx context.Context, address string) (net.PacketConn, error) {
	w.attempts.Add(1)
	return nil, context.DeadlineExceeded
}
