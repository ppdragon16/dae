/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/daeuniverse/dae/common/consts"
)

func TestBpfStateNextRoutingEpochSlot(t *testing.T) {
	st := &bpfState{}

	next, prev, hasPrev := st.nextRoutingEpochSlot()
	if next != 0 || prev != 0 || hasPrev {
		t.Fatalf("cold start = (%d,%d,%v), want (0,0,false)", next, prev, hasPrev)
	}

	st.routingSlotInitialized = true
	st.activeRoutingSlot = 0
	if next, prev, hasPrev = st.nextRoutingEpochSlot(); next != 1 || prev != 0 || !hasPrev {
		t.Fatalf("from slot 0 = (%d,%d,%v), want (1,0,true)", next, prev, hasPrev)
	}

	st.activeRoutingSlot = 1
	if next, prev, hasPrev = st.nextRoutingEpochSlot(); next != 0 || prev != 1 || !hasPrev {
		t.Fatalf("from slot 1 = (%d,%d,%v), want (0,1,true)", next, prev, hasPrev)
	}

	st.activeRoutingSlot = 0
	if next, prev, hasPrev = st.nextRoutingEpochSlot(); next != 1 || prev != 0 || !hasPrev {
		t.Fatalf("second cycle from slot 0 = (%d,%d,%v), want (1,0,true)", next, prev, hasPrev)
	}
}

func TestBpfStateDrainAndClearEpochSlot(t *testing.T) {
	t.Run("epoch 0 waits grace period and clears slot-0 keys", func(t *testing.T) {
		var events []string
		st := &bpfState{
			slotNeedsGrace:   [consts.RoutingEpochSlots]bool{true, false},
			slotLpmTrieCount: [consts.RoutingEpochSlots]uint32{3, 2},
			waitGracePeriodFn: func() error {
				events = append(events, "grace")
				return nil
			},
		}
		if err := st.drainAndClearEpochSlot(0, func(mapKey uint32) error {
			events = append(events, fmt.Sprintf("key:%d", mapKey))
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		want := []string{"grace", "key:0", "key:1", "key:2"}
		if !slices.Equal(events, want) {
			t.Fatalf("events = %v, want %v", events, want)
		}
		if st.slotNeedsGrace[0] {
			t.Fatal("slotNeedsGrace[0] still true after drain")
		}
		if st.slotLpmTrieCount[0] != 0 || st.slotLpmTrieCount[1] != 2 {
			t.Fatalf("slotLpmTrieCount = %v, want [0 2]", st.slotLpmTrieCount)
		}
	})

	t.Run("superseded 0-LPM slot still waits grace period", func(t *testing.T) {
		graceCalls := 0
		resetCalls := 0
		st := &bpfState{
			slotNeedsGrace:   [consts.RoutingEpochSlots]bool{true, false},
			slotLpmTrieCount: [consts.RoutingEpochSlots]uint32{0, 2},
			waitGracePeriodFn: func() error {
				graceCalls++
				return nil
			},
		}
		if err := st.drainAndClearEpochSlot(0, func(uint32) error {
			resetCalls++
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if graceCalls != 1 || resetCalls != 0 {
			t.Fatalf("graceCalls=%d resetCalls=%d, want 1/0", graceCalls, resetCalls)
		}
		if st.slotNeedsGrace[0] {
			t.Fatal("slotNeedsGrace[0] still true after grace wait")
		}
	})

	t.Run("epoch 1 waits grace period and clears slot-1 keys", func(t *testing.T) {
		var events []string
		st := &bpfState{
			slotNeedsGrace:   [consts.RoutingEpochSlots]bool{false, true},
			slotLpmTrieCount: [consts.RoutingEpochSlots]uint32{1, 2},
			waitGracePeriodFn: func() error {
				events = append(events, "grace")
				return nil
			},
		}
		if err := st.drainAndClearEpochSlot(1, func(mapKey uint32) error {
			events = append(events, fmt.Sprintf("key:%d", mapKey))
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		want := []string{
			"grace",
			fmt.Sprintf("key:%d", consts.MaxMatchSetLen),
			fmt.Sprintf("key:%d", consts.MaxMatchSetLen+1),
		}
		if !slices.Equal(events, want) {
			t.Fatalf("events = %v, want %v", events, want)
		}
		if st.slotNeedsGrace[1] {
			t.Fatal("slotNeedsGrace[1] still true after drain")
		}
		if st.slotLpmTrieCount[0] != 1 || st.slotLpmTrieCount[1] != 0 {
			t.Fatalf("slotLpmTrieCount = %v, want [1 0]", st.slotLpmTrieCount)
		}
	})

	t.Run("clean slot skips grace period", func(t *testing.T) {
		graceCalls := 0
		resetCalls := 0
		st := &bpfState{
			slotNeedsGrace:   [consts.RoutingEpochSlots]bool{false, true},
			slotLpmTrieCount: [consts.RoutingEpochSlots]uint32{0, 4},
			waitGracePeriodFn: func() error {
				graceCalls++
				return nil
			},
		}
		if err := st.drainAndClearEpochSlot(0, func(uint32) error {
			resetCalls++
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if graceCalls != 0 || resetCalls != 0 {
			t.Fatalf("graceCalls=%d resetCalls=%d, want 0/0", graceCalls, resetCalls)
		}
	})

	t.Run("grace error prevents clearing and preserves flags and count", func(t *testing.T) {
		graceErr := errors.New("grace failed")
		resetCalled := false
		st := &bpfState{
			slotNeedsGrace:    [consts.RoutingEpochSlots]bool{true, false},
			slotLpmTrieCount:  [consts.RoutingEpochSlots]uint32{5, 0},
			waitGracePeriodFn: func() error { return graceErr },
		}
		err := st.drainAndClearEpochSlot(0, func(uint32) error {
			resetCalled = true
			return nil
		})
		if !errors.Is(err, graceErr) {
			t.Fatalf("err = %v, want wrapped %v", err, graceErr)
		}
		if resetCalled {
			t.Fatal("reset callback ran after grace barrier failure")
		}
		if !st.slotNeedsGrace[0] || st.slotLpmTrieCount[0] != 5 {
			t.Fatalf("state = grace:%v count:%d, want true/5", st.slotNeedsGrace[0], st.slotLpmTrieCount[0])
		}
	})

	t.Run("mid-cleanup error clears grace flag and preserves count for retry", func(t *testing.T) {
		resetErr := errors.New("reset failed")
		graceCalls := 0
		var keys []uint32
		st := &bpfState{
			slotNeedsGrace:   [consts.RoutingEpochSlots]bool{false, true},
			slotLpmTrieCount: [consts.RoutingEpochSlots]uint32{0, 4},
			waitGracePeriodFn: func() error {
				graceCalls++
				return nil
			},
		}
		err := st.drainAndClearEpochSlot(1, func(mapKey uint32) error {
			keys = append(keys, mapKey)
			if mapKey == consts.MaxMatchSetLen+2 {
				return resetErr
			}
			return nil
		})
		if !errors.Is(err, resetErr) {
			t.Fatalf("err = %v, want wrapped %v", err, resetErr)
		}
		if !strings.Contains(err.Error(), "epoch 1 index 2") {
			t.Fatalf("err = %v, want failing epoch and index", err)
		}
		want := []uint32{consts.MaxMatchSetLen, consts.MaxMatchSetLen + 1, consts.MaxMatchSetLen + 2}
		if !slices.Equal(keys, want) {
			t.Fatalf("keys = %v, want %v", keys, want)
		}
		if st.slotNeedsGrace[1] || st.slotLpmTrieCount[1] != 4 {
			t.Fatalf("state = grace:%v count:%d, want false/4", st.slotNeedsGrace[1], st.slotLpmTrieCount[1])
		}
		// Retry finishes clearing without waiting a redundant grace period.
		if err := st.drainAndClearEpochSlot(1, func(uint32) error { return nil }); err != nil {
			t.Fatalf("retry failed: %v", err)
		}
		if graceCalls != 1 || st.slotLpmTrieCount[1] != 0 {
			t.Fatalf("after retry: graceCalls=%d count=%d, want 1/0", graceCalls, st.slotLpmTrieCount[1])
		}
	})
}

func TestBuildKernspaceNilBpfGuards(t *testing.T) {
	rules := []bpfMatchSet{{Type: uint8(consts.MatchType_Fallback)}}
	for _, tc := range []struct {
		name string
		bpf  *bpfState
	}{
		{name: "nil bpfState", bpf: nil},
		{name: "nil bpfObjects", bpf: &bpfState{}},
		{name: "nil maps", bpf: &bpfState{bpfObjects: &bpfObjects{}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := &RoutingMatcherBuilder{bpf: tc.bpf, rules: rules}
			if err := b.BuildKernspace(); err == nil {
				t.Fatalf("BuildKernspace(%s) succeeded, want error", tc.name)
			}
		})
	}
}
