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
			{RaceTag: "hk", Priority: 3},
			{RaceTag: "hk", Priority: 1, AddLatency: 10 * time.Millisecond},
			{RaceTag: "hk", Priority: 5},
			{RaceTag: "jp"},
			{},
		},
		dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_MinLastLatency},
		nil,
	)

	// No race_tag -> nil.
	if cands, _ := g.RaceCandidates(dPlain, tcp4, 3); cands != nil {
		t.Fatalf("expected nil for plain dialer, got %v", cands)
	}
	// Single member in tag -> nil.
	if cands, _ := g.RaceCandidates(dOther, tcp4, 3); cands != nil {
		t.Fatalf("expected nil for single-member tag, got %v", cands)
	}

	// Primary d1 with explicit 0ms delay, capped at 3:
	// Backups alive for tcp4: d3 (pri 3), d4 (pri 1, +10ms), d2 (pri 1, +50ms); dDead skipped.
	cands, delay := g.RaceCandidates(d1, tcp4, 3)
	if delay != 0 {
		t.Fatalf("delay = %v, want 0", delay)
	}
	if len(cands) != 3 || cands[0] != d1 || cands[1] != d3 || cands[2] != d4 {
		t.Fatalf("tcp4 candidates = [%s, %s, %s], want [hk-1, hk-3, hk-4]",
			cands[0].Name, cands[1].Name, cands[2].Name)
	}

	// tcp6 excludes d2 (only tcp4 supported); default delay when d3 is primary.
	cands6, delay6 := g.RaceCandidates(d3, tcp6, 4)
	if delay6 != dialer.DefaultRaceDelay {
		t.Fatalf("delay6 = %v, want %v", delay6, dialer.DefaultRaceDelay)
	}
	if len(cands6) != 3 || cands6[0] != d3 || cands6[1] != d1 || cands6[2] != d4 {
		t.Fatalf("unexpected tcp6 candidates: %v", cands6)
	}

	// UpdatePriorities preserves RaceTag/RaceDelay.
	g.UpdatePriorities(func(d *dialer.Dialer) bool { return d == d1 }, 10, nil, true)
	if _, gotDelay := g.RaceCandidates(d1, tcp4, 3); gotDelay != 0 {
		t.Fatalf("UpdatePriorities lost RaceDelay: got %v", gotDelay)
	}

	// ReplaceDialers updates raceGroupsSnap (dropping race_tag clears it).
	g.ReplaceDialers([]*dialer.Dialer{d1, d2}, []*dialer.Annotation{{}, {}})
	if cands, _ := g.RaceCandidates(d1, tcp4, 3); cands != nil {
		t.Fatalf("expected nil after ReplaceDialers cleared race_tag, got %v", cands)
	}
}
