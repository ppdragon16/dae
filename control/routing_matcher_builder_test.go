/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestRoutingMatcherBuilderForEachStaleLpmSlot(t *testing.T) {
	tests := []struct {
		name           string
		previousCount  uint32
		currentCount   int
		wantIterations []uint32
	}{
		{name: "first activation leaves unused slots untouched", currentCount: 2},
		{name: "shrink visits only stale tail", previousCount: 4, currentCount: 2, wantIterations: []uint32{2, 3}},
		{name: "shrink to no tries visits every old slot", previousCount: 3, wantIterations: []uint32{0, 1, 2}},
		{name: "same size rebuild leaves unused slots untouched", previousCount: 2, currentCount: 2},
		{name: "growth leaves unused slots untouched", previousCount: 1, currentCount: 3},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			builder := &RoutingMatcherBuilder{
				bpf:               &bpfState{activeLpmTrieCount: tt.previousCount},
				simulatedLpmTries: make([][]netip.Prefix, tt.currentCount),
			}
			var iterations []uint32
			if err := builder.forEachStaleLpmSlot(func(i uint32) error {
				iterations = append(iterations, i)
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(iterations, tt.wantIterations) {
				t.Fatalf("iterations = %v, want %v", iterations, tt.wantIterations)
			}
		})
	}

	t.Run("callback failure stops iteration", func(t *testing.T) {
		builder := &RoutingMatcherBuilder{
			bpf:               &bpfState{activeLpmTrieCount: 5},
			simulatedLpmTries: make([][]netip.Prefix, 2),
		}
		callbackErr := errors.New("callback failed")
		var iterations []uint32
		err := builder.forEachStaleLpmSlot(func(i uint32) error {
			iterations = append(iterations, i)
			if i == 3 {
				return callbackErr
			}
			return nil
		})
		if !errors.Is(err, callbackErr) {
			t.Fatalf("error = %v, want wrapped callback error", err)
		}
		if !strings.Contains(err.Error(), "index 3") {
			t.Fatalf("error = %v, want failing slot index", err)
		}
		if want := []uint32{2, 3}; !slices.Equal(iterations, want) {
			t.Fatalf("iterations = %v, want %v", iterations, want)
		}
	})
}

func TestRoutingMatcherBuilderClearStaleLpmSlotsWaitsGracePeriod(t *testing.T) {
	t.Run("shrink waits grace period before clearing stale tail", func(t *testing.T) {
		var events []string
		builder := &RoutingMatcherBuilder{
			bpf: &bpfState{
				activeLpmTrieCount: 4,
				waitGracePeriodFn: func() error {
					events = append(events, "grace")
					return nil
				},
			},
			simulatedLpmTries: make([][]netip.Prefix, 2),
		}
		if err := builder.clearStaleLpmSlots(func(i uint32) error {
			events = append(events, fmt.Sprintf("slot:%d", i))
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		want := []string{"grace", "slot:2", "slot:3"}
		if !slices.Equal(events, want) {
			t.Fatalf("events = %v, want %v", events, want)
		}
	})

	for _, tc := range []struct {
		name          string
		previousCount uint32
		currentCount  int
	}{
		{name: "initial", previousCount: 0, currentCount: 2},
		{name: "equal", previousCount: 2, currentCount: 2},
		{name: "growth", previousCount: 1, currentCount: 3},
	} {
		t.Run(tc.name+" skips grace period", func(t *testing.T) {
			graceCalls := 0
			slotCalls := 0
			builder := &RoutingMatcherBuilder{
				bpf: &bpfState{
					activeLpmTrieCount: tc.previousCount,
					waitGracePeriodFn: func() error {
						graceCalls++
						return nil
					},
				},
				simulatedLpmTries: make([][]netip.Prefix, tc.currentCount),
			}
			if err := builder.clearStaleLpmSlots(func(uint32) error {
				slotCalls++
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if graceCalls != 0 || slotCalls != 0 {
				t.Fatalf("graceCalls=%d slotCalls=%d, want 0/0", graceCalls, slotCalls)
			}
		})
	}

	t.Run("grace barrier error prevents clearing stale slots", func(t *testing.T) {
		graceErr := errors.New("grace failed")
		slotCalled := false
		builder := &RoutingMatcherBuilder{
			bpf: &bpfState{
				activeLpmTrieCount: 5,
				waitGracePeriodFn:  func() error { return graceErr },
			},
			simulatedLpmTries: make([][]netip.Prefix, 2),
		}
		err := builder.clearStaleLpmSlots(func(uint32) error {
			slotCalled = true
			return nil
		})
		if !errors.Is(err, graceErr) {
			t.Fatalf("err = %v, want wrapped %v", err, graceErr)
		}
		if slotCalled {
			t.Fatal("stale slot callback ran after grace barrier failure")
		}
	})
}
