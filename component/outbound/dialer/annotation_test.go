/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package dialer

import (
	"testing"
	"time"

	"github.com/daeuniverse/dae/pkg/config_parser"
)

func TestNewAnnotationRaceTagAndDelay(t *testing.T) {
	t.Run("tag only uses default delay", func(t *testing.T) {
		a, err := NewAnnotation([]*config_parser.Param{
			{Key: AnnotationKey_RaceTag, Val: " hk "},
		})
		if err != nil {
			t.Fatalf("NewAnnotation: %v", err)
		}
		if a.RaceTag != "hk" {
			t.Fatalf("RaceTag = %q, want %q", a.RaceTag, "hk")
		}
		if a.HasRaceDelay {
			t.Fatal("HasRaceDelay = true, want false")
		}
		if got := a.EffectiveRaceDelay(); got != DefaultRaceDelay {
			t.Fatalf("EffectiveRaceDelay = %v, want %v", got, DefaultRaceDelay)
		}
	})

	t.Run("explicit zero delay before tag", func(t *testing.T) {
		a, err := NewAnnotation([]*config_parser.Param{
			{Key: AnnotationKey_RaceDelay, Val: "0ms"},
			{Key: AnnotationKey_RaceTag, Val: "sg"},
		})
		if err != nil {
			t.Fatalf("NewAnnotation: %v", err)
		}
		if a.RaceTag != "sg" || !a.HasRaceDelay || a.RaceDelay != 0 {
			t.Fatalf("unexpected annotation: %+v", a)
		}
		if got := a.EffectiveRaceDelay(); got != 0 {
			t.Fatalf("EffectiveRaceDelay = %v, want 0", got)
		}
	})

	t.Run("explicit positive delay", func(t *testing.T) {
		a, err := NewAnnotation([]*config_parser.Param{
			{Key: AnnotationKey_RaceTag, Val: "jp"},
			{Key: AnnotationKey_RaceDelay, Val: "150ms"},
		})
		if err != nil {
			t.Fatalf("NewAnnotation: %v", err)
		}
		if got := a.EffectiveRaceDelay(); got != 150*time.Millisecond {
			t.Fatalf("EffectiveRaceDelay = %v, want 150ms", got)
		}
	})

	t.Run("negative delay rejected", func(t *testing.T) {
		if _, err := NewAnnotation([]*config_parser.Param{
			{Key: AnnotationKey_RaceTag, Val: "hk"},
			{Key: AnnotationKey_RaceDelay, Val: "-10ms"},
		}); err == nil {
			t.Fatal("expected error for negative race_delay")
		}
	})

	t.Run("invalid delay rejected", func(t *testing.T) {
		if _, err := NewAnnotation([]*config_parser.Param{
			{Key: AnnotationKey_RaceTag, Val: "hk"},
			{Key: AnnotationKey_RaceDelay, Val: "fast"},
		}); err == nil {
			t.Fatal("expected error for invalid race_delay")
		}
	})

	t.Run("delay without race_tag rejected", func(t *testing.T) {
		if _, err := NewAnnotation([]*config_parser.Param{
			{Key: AnnotationKey_RaceDelay, Val: "100ms"},
		}); err == nil {
			t.Fatal("expected error for race_delay without race_tag")
		}
	})

	t.Run("nil annotation returns default delay", func(t *testing.T) {
		var a *Annotation
		if got := a.EffectiveRaceDelay(); got != DefaultRaceDelay {
			t.Fatalf("nil EffectiveRaceDelay = %v, want %v", got, DefaultRaceDelay)
		}
	})
}

func TestNewAnnotationVia(t *testing.T) {
	a, err := NewAnnotation([]*config_parser.Param{
		{Key: AnnotationKey_Via, Val: "  transit_hk  "},
	})
	if err != nil {
		t.Fatalf("NewAnnotation: %v", err)
	}
	if a.Via != "transit_hk" {
		t.Fatalf("Via = %q, want %q", a.Via, "transit_hk")
	}
}
