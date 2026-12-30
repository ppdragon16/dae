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

	// No race_tag -> nil (or dst unchanged).
	if cands := g.AppendRaceCandidates(nil, dPlain, tcp4, 3); cands != nil {
		t.Fatalf("expected nil for plain dialer, got %v", cands)
	}
	var stackBuf [3]RaceCandidate
	if cands := g.AppendRaceCandidates(stackBuf[:0], dPlain, tcp4, 3); len(cands) != 0 {
		t.Fatalf("expected empty slice for plain dialer with stack buf, got %v", cands)
	}
	// Single member in tag -> nil.
	if cands := g.AppendRaceCandidates(nil, dOther, tcp4, 3); cands != nil {
		t.Fatalf("expected nil for single-member tag, got %v", cands)
	}

	// Primary d1 always gets Delay == 0; backups keep their own EffectiveRaceDelay:
	// Backups alive for tcp4: d3 (pri 3, 80ms), d4 (pri 1, +10ms, 120ms), d2 (pri 1, +50ms, default 200ms); dDead skipped.
	cands := g.AppendRaceCandidates(stackBuf[:0], d1, tcp4, 3)
	if len(cands) != 3 ||
		cands[0].Dialer != d1 || cands[0].Delay != 0 ||
		cands[1].Dialer != d3 || cands[1].Delay != 80*time.Millisecond ||
		cands[2].Dialer != d4 || cands[2].Delay != 120*time.Millisecond {
		t.Fatalf("tcp4 candidates = %+v, want [hk-1@0, hk-3@80ms, hk-4@120ms]", cands)
	}
	if &cands[0] != &stackBuf[0] {
		t.Fatal("AppendRaceCandidates reallocated even though stackBuf had capacity 3")
	}

	// maxCount == 0 returns all alive compatible candidates in rank order (used by DNS AAAA filtering).
	allCands := g.AppendRaceCandidates(nil, d1, tcp4, 0)
	if len(allCands) != 4 ||
		allCands[0].Dialer != d1 || allCands[0].Delay != 0 ||
		allCands[1].Dialer != d3 || allCands[1].Delay != 80*time.Millisecond ||
		allCands[2].Dialer != d4 || allCands[2].Delay != 120*time.Millisecond ||
		allCands[3].Dialer != d2 || allCands[3].Delay != dialer.DefaultRaceDelay {
		t.Fatalf("maxCount=0 tcp4 candidates = %+v, want [hk-1@0, hk-3@80ms, hk-4@120ms, hk-2@%v]", allCands, dialer.DefaultRaceDelay)
	}

	// tcp6 excludes d2 (only tcp4 supported); primary d3's own 80ms delay is ignored (Delay == 0).
	cands6 := g.AppendRaceCandidates(nil, d3, tcp6, 4)
	if len(cands6) != 3 ||
		cands6[0].Dialer != d3 || cands6[0].Delay != 0 ||
		cands6[1].Dialer != d1 || cands6[1].Delay != 0 ||
		cands6[2].Dialer != d4 || cands6[2].Delay != 120*time.Millisecond {
		t.Fatalf("unexpected tcp6 candidates: %+v", cands6)
	}

	// Default delay applies to backups omitting race_delay; primary still gets 0.
	gDefault := NewDialerGroup(
		option,
		"default-delay-grp",
		[]*dialer.Dialer{d1, d2},
		[]*dialer.Annotation{{RaceTag: "sg"}, {RaceTag: "sg"}},
		dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed, FixedIndex: 0},
		nil,
	)
	if defCands := gDefault.AppendRaceCandidates(nil, d1, tcp4, 3); len(defCands) != 2 || defCands[0].Delay != 0 || defCands[1].Delay != dialer.DefaultRaceDelay {
		t.Fatalf("expected primary=0 backup=%v, got %+v", dialer.DefaultRaceDelay, defCands)
	}

	// UpdatePriorities preserves RaceTag/RaceDelay.
	g.UpdatePriorities(func(d *dialer.Dialer) bool { return d == d1 }, 10, nil, true)
	if got := g.AppendRaceCandidates(nil, d1, tcp4, 3); len(got) != 3 || got[0].Delay != 0 || got[1].Delay != 80*time.Millisecond || got[2].Delay != 120*time.Millisecond {
		t.Fatalf("UpdatePriorities lost RaceDelay: got=%+v", got)
	}

	// ReplaceDialers updates raceGroupsSnap (dropping race_tag clears it).
	g.ReplaceDialers([]*dialer.Dialer{d1, d2}, []*dialer.Annotation{{}, {}})
	if cands := g.AppendRaceCandidates(nil, d1, tcp4, 3); cands != nil {
		t.Fatalf("expected nil after ReplaceDialers cleared race_tag, got %v", cands)
	}
}

func TestDialerGroupConnRTT(t *testing.T) {
	var nilGrp *DialerGroup
	nilGrp.RecordConnRTT(42)
	if got := nilGrp.LastConnRTT(time.Minute); got != 0 {
		t.Fatalf("nil LastConnRTT = %d, want 0", got)
	}

	option := &dialer.GlobalOption{CheckOptionsProvider: dialer.NewStaticCheckOptionsProvider(dialer.CheckOptions{CheckInterval: time.Hour})}
	d1 := newRaceTestDialer(option, "d1", true, 1)
	d2 := newRaceTestDialer(option, "d2", true, 1)
	g := NewDialerGroup(
		option,
		"rtt-grp",
		[]*dialer.Dialer{d1, d2},
		[]*dialer.Annotation{{}, {}},
		dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed, FixedIndex: 0},
		nil,
	)

	if got := g.LastConnRTT(time.Minute); got != 0 {
		t.Fatalf("initial LastConnRTT = %d, want 0", got)
	}
	g.RecordConnRTT(0)
	g.RecordConnRTT(-5)
	if got := g.LastConnRTT(time.Minute); got != 0 {
		t.Fatalf("non-positive RecordConnRTT should be ignored, got %d", got)
	}

	g.RecordConnRTT(int64(groupRTTValueMask) + 100)
	if got := g.LastConnRTT(time.Minute); got != groupRTTValueMask {
		t.Fatalf("clamped LastConnRTT = %d, want %d", got, groupRTTValueMask)
	}

	g.RecordConnRTT(73)
	if got := g.LastConnRTT(time.Minute); got != 73 {
		t.Fatalf("fresh LastConnRTT = %d, want 73", got)
	}
	time.Sleep(25 * time.Millisecond)
	if got := g.LastConnRTT(10 * time.Millisecond); got != 0 {
		t.Fatalf("stale LastConnRTT = %d, want 0", got)
	}
	if got := g.LastConnRTT(0); got != 73 {
		t.Fatalf("unbounded LastConnRTT(0) = %d, want 73", got)
	}

	// ReplaceDialers preserves RTT when all dialers are reused, clears it when any leaves.
	g.ReplaceDialers([]*dialer.Dialer{d1, d2}, []*dialer.Annotation{{}, {}})
	if got := g.LastConnRTT(time.Minute); got != 73 {
		t.Fatalf("ReplaceDialers with reused dialers cleared RTT: got %d, want 73", got)
	}
	g.ReplaceDialers([]*dialer.Dialer{d1}, []*dialer.Annotation{{}})
	if got := g.LastConnRTT(time.Minute); got != 0 {
		t.Fatalf("ReplaceDialers with departing dialer kept stale RTT: got %d, want 0", got)
	}
}
