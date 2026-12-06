/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package consts

import (
	"strings"
	"testing"
)

// TestCrashBehaviorValues pins the wire values: the control plane writes them
// straight into crash_behavior_map, and control/kern/tproxy.c compares against
// its own enum crash_behavior. A renumbering on either side silently changes
// the crash policy, so the numbers are part of the contract.
func TestCrashBehaviorValues(t *testing.T) {
	for _, tc := range []struct {
		mode string
		want CrashBehavior
	}{
		{"bypass", 0},
		{"block", 1},
		{"respect_routing", 2},
	} {
		got, err := ParseCrashBehavior(tc.mode)
		if err != nil {
			t.Fatalf("ParseCrashBehavior(%q): %v", tc.mode, err)
		}
		if got != tc.want {
			t.Fatalf("ParseCrashBehavior(%q) = %d, want %d", tc.mode, got, tc.want)
		}
		if got.String() != tc.mode {
			t.Fatalf("CrashBehavior(%d).String() = %q, want %q", got, got.String(), tc.mode)
		}
	}
}

func TestParseCrashBehaviorRejectsUnknown(t *testing.T) {
	for _, bad := range []string{"", "allow", "respect-routing", "BYPASS", "bypass "} {
		if _, err := ParseCrashBehavior(bad); err == nil {
			t.Fatalf("ParseCrashBehavior(%q) was accepted", bad)
		} else if !strings.Contains(err.Error(), "bypass") {
			t.Fatalf("error for %q = %v, want it to list the accepted values", bad, err)
		}
	}
}

// TestCrashBehaviorZeroValueIsBypass keeps the legacy behavior the default of
// an unspecified setting: a config that never mentions the knob must not change
// what happens to traffic when the daemon dies.
func TestCrashBehaviorZeroValueIsBypass(t *testing.T) {
	var zero CrashBehavior
	if zero != CrashBehavior_Bypass {
		t.Fatalf("zero CrashBehavior = %d, want bypass (%d)", zero, CrashBehavior_Bypass)
	}
}
