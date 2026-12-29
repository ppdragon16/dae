/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package outbound

import (
	"reflect"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	D "github.com/daeuniverse/outbound/dialer"
)

func setDialerState(d *dialer.Dialer, alive bool, supportedMask uint32) {
	v := reflect.ValueOf(d).Elem()
	if f := v.FieldByName("alive"); f.IsValid() {
		(*atomic.Bool)(unsafe.Pointer(f.UnsafeAddr())).Store(alive)
	}
	if f := v.FieldByName("supported"); f.IsValid() {
		(*atomic.Uint32)(unsafe.Pointer(f.UnsafeAddr())).Store(supportedMask)
	}
}

func newRaceTestDialer(option *dialer.GlobalOption, name string, alive bool, supportedMask uint32) *dialer.Dialer {
	d := dialer.NewDialer(&mockDialer{}, option, &dialer.Property{Property: D.Property{Name: name}}, true)
	setDialerState(d, alive, supportedMask)
	return d
}

func TestDialerGroupRaceCandidates(t *testing.T) {
	option := &dialer.GlobalOption{CheckOptionsProvider: dialer.NewStaticCheckOptionsProvider(dialer.CheckOptions{CheckInterval: time.Hour})}
	tcp4 := &common.NetworkType{L4Proto: consts.L4ProtoStr_TCP, IpVersion: consts.IpVersionStr_4}
	tcp6 := &common.NetworkType{L4Proto: consts.L4ProtoStr_TCP, IpVersion: consts.IpVersionStr_6}
	tcp4Bit := uint32(1) << common.NetworkTypeToIndex(tcp4)
	tcp6Bit := uint32(1) << common.NetworkTypeToIndex(tcp6)

	d1 := newRaceTestDialer(option, "hk-1", true, tcp4Bit|tcp6Bit)
	d2 := newRaceTestDialer(option, "hk-2", true, tcp4Bit)
	d3 := newRaceTestDialer(option, "hk-3", true, tcp4Bit|tcp6Bit)
	d4 := newRaceTestDialer(option, "hk-4", true, tcp4Bit|tcp6Bit)
	dDead := newRaceTestDialer(option, "hk-dead", false, tcp4Bit|tcp6Bit)
	dOther := newRaceTestDialer(option, "jp-1", true, tcp4Bit|tcp6Bit)
	dPlain := newRaceTestDialer(option, "plain", true, tcp4Bit|tcp6Bit)

	g := NewDialerGroup(
		option,
		"race-grp",
		[]*dialer.Dialer{d1, d2, d3, d4, dDead, dOther, dPlain},
		[]*dialer.Annotation{
			{RaceTag: "hk", RaceDelay: 0, HasRaceDelay: true, Priority: 2},
			{RaceTag: "hk", Priority: 1, AddLatency: 50 * time.Millisecond},
			{RaceTag: "hk", RaceDelay: 80 * time.Millisecond, HasRaceDelay: true, Priority: 3},
			{RaceTag: "hk", RaceDelay: 120 * time.Millisecond, HasRaceDelay: true, Priority: 1, AddLatency: 10 * time.Millisecond},
			{RaceTag: "hk", Priority: 5},
			{RaceTag: "jp"},
			{},
		},
		dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_MinLastLatency},
		nil,
	)

	// No race_tag -> nil.
	if cands := g.RaceCandidates(dPlain, tcp4, 3); cands != nil {
		t.Fatalf("expected nil for plain dialer, got %v", cands)
	}
	// Single member in tag -> nil.
	if cands := g.RaceCandidates(dOther, tcp4, 3); cands != nil {
		t.Fatalf("expected nil for single-member tag, got %v", cands)
	}

	// Primary d1 with explicit 0ms delay, capped at 3:
	// Backups alive for tcp4: d3 (pri 3, 80ms), d4 (pri 1, +10ms, 120ms), d2 (pri 1, +50ms); dDead skipped.
	cands := g.RaceCandidates(d1, tcp4, 3)
	if len(cands) != 3 || cands[0].Dialer != d1 || cands[1].Dialer != d3 || cands[2].Dialer != d4 {
		t.Fatalf("tcp4 candidates = [%s, %s, %s], want [hk-1, hk-3, hk-4]",
			cands[0].Dialer.Name, cands[1].Dialer.Name, cands[2].Dialer.Name)
	}
	if cands[0].Delay != 0 || cands[1].Delay != 80*time.Millisecond || cands[2].Delay != 120*time.Millisecond {
		t.Fatalf("tcp4 delays = [%v, %v, %v], want [0, 80ms, 120ms]",
			cands[0].Delay, cands[1].Delay, cands[2].Delay)
	}

	// tcp6 excludes d2 (only tcp4 supported); each candidate preserves its own delay.
	cands6 := g.RaceCandidates(d3, tcp6, 4)
	if len(cands6) != 3 || cands6[0].Dialer != d3 || cands6[1].Dialer != d1 || cands6[2].Dialer != d4 {
		t.Fatalf("unexpected tcp6 candidates: %v", cands6)
	}
	if cands6[0].Delay != 80*time.Millisecond || cands6[1].Delay != 0 || cands6[2].Delay != 120*time.Millisecond {
		t.Fatalf("tcp6 delays = [%v, %v, %v], want [80ms, 0, 120ms]",
			cands6[0].Delay, cands6[1].Delay, cands6[2].Delay)
	}

	// Default delay applies when race_delay is omitted.
	gDefault := NewDialerGroup(
		option,
		"default-delay-grp",
		[]*dialer.Dialer{d1, d2},
		[]*dialer.Annotation{{RaceTag: "sg"}, {RaceTag: "sg"}},
		dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed, FixedIndex: 0},
		nil,
	)
	if defCands := gDefault.RaceCandidates(d1, tcp4, 3); len(defCands) != 2 || defCands[0].Delay != dialer.DefaultRaceDelay || defCands[1].Delay != dialer.DefaultRaceDelay {
		t.Fatalf("expected default race delay %v on both candidates, got %v", dialer.DefaultRaceDelay, defCands)
	}

	// UpdatePriorities preserves RaceTag/RaceDelay.
	g.UpdatePriorities(func(d *dialer.Dialer) bool { return d == d1 }, 10, nil, true)
	if got := g.RaceCandidates(d1, tcp4, 3); len(got) != 3 || got[0].Delay != 0 || got[1].Delay != 80*time.Millisecond {
		t.Fatalf("UpdatePriorities lost RaceDelay: got %v", got)
	}

	// ReplaceDialers updates raceGroupsSnap (dropping race_tag clears it).
	g.ReplaceDialers([]*dialer.Dialer{d1, d2}, []*dialer.Annotation{{}, {}})
	if cands := g.RaceCandidates(d1, tcp4, 3); cands != nil {
		t.Fatalf("expected nil after ReplaceDialers cleared race_tag, got %v", cands)
	}
}
