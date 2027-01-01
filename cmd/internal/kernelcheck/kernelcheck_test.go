/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package kernelcheck

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// TestSummarize pins how a report becomes a verdict: only a required failure
// makes the kernel unusable, while warnings and skips (which is what a blocked
// bpf() turns the dependent probes into) must not.
func TestSummarize(t *testing.T) {
	report := &Report{Results: []Result{
		{Name: "a", Status: StatusPass, Required: true},
		{Name: "b", Status: StatusWarn},
		{Name: "c", Status: StatusSkip},
		{Name: "d", Status: StatusPass},
	}}
	summarize(report)
	if report.Passed != 2 || report.Warnings != 1 || report.Skipped != 1 || report.Failed != 0 {
		t.Fatalf("counters = pass %d, warn %d, skip %d, fail %d; want 2/1/1/0",
			report.Passed, report.Warnings, report.Skipped, report.Failed)
	}
	if !report.Ready {
		t.Fatal("a report without failures must be ready")
	}

	report = &Report{Results: []Result{
		{Name: "bpf() syscall", Status: StatusFail, Required: true},
	}}
	summarize(report)
	if report.Ready {
		t.Fatal("a required failure must make the kernel not ready")
	}
}

// TestIsPermissionError pins the split between "this process may not use
// bpf()" and "the kernel refused this object": the hint differs, and mixing
// them up sends the reader to the wrong place.
func TestIsPermissionError(t *testing.T) {
	for _, err := range []error{
		unix.EPERM,
		unix.EACCES,
		fmt.Errorf("map create: %w", unix.EPERM),
		errors.New("load program: operation not permitted"),
		errors.New("permission denied"),
	} {
		if !isPermissionError(err) {
			t.Fatalf("isPermissionError(%v) = false, want true", err)
		}
	}
	for _, err := range []error{
		nil,
		unix.EINVAL,
		errors.New("the verifier rejected the program: invalid instruction"),
	} {
		if isPermissionError(err) {
			t.Fatalf("isPermissionError(%v) = true, want false", err)
		}
	}
}

// TestFormat covers how a row is rendered: a hint is appended rather than
// replacing the detail, so a failure never loses what went wrong.
func TestFormat(t *testing.T) {
	for _, tc := range []struct {
		result Result
		want   string
	}{
		{Result{Detail: "detail"}, "detail"},
		{Result{Hint: "hint"}, "hint"},
		{Result{Detail: "detail", Hint: "hint"}, "detail — hint"},
		{Result{}, ""},
	} {
		if got := Format(tc.result); got != tc.want {
			t.Fatalf("Format(%+v) = %q, want %q", tc.result, got, tc.want)
		}
	}
}

// TestSkippedIsNotAFailure pins the contract the blocked-bpf() path relies on:
// skipping a dependent probe says "unknown", not "broken".
func TestSkippedIsNotAFailure(t *testing.T) {
	r := skipped("map types", "blocked: bpf() is not usable")
	if r.Status != StatusSkip {
		t.Fatalf("status = %v, want skip", r.Status)
	}
	if !strings.Contains(r.Detail, "blocked") {
		t.Fatalf("detail = %q, want the reason", r.Detail)
	}
	report := &Report{Results: []Result{r}}
	summarize(report)
	if !report.Ready {
		t.Fatal("a skipped probe must not make the report not-ready")
	}
}

// TestClsactProbeMissingInterface pins that a probe on an interface that does
// not exist fails with a message naming it, rather than panicking or being
// attributed to the kernel.
func TestClsactProbeMissingInterface(t *testing.T) {
	res := probeClsact("dae-no-such-if", false)
	if res.Status != StatusFail {
		t.Fatalf("status = %v, want fail", res.Status)
	}
	if !strings.Contains(res.Detail, "dae-no-such-if") {
		t.Fatalf("detail = %q, want it to name the interface", res.Detail)
	}
	if res.Hint == "" {
		t.Fatal("a missing interface should come with a hint")
	}
}

func TestLiveSkStorageProbes(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root privileges")
	}
	if _, err := os.Stat("/sys/kernel/btf/vmlinux"); err != nil {
		t.Skipf("requires kernel BTF: %v", err)
	}
	report := Run(context.Background())
	var sawMapTypes, sawSkStorageHelper bool
	for _, res := range report.Results {
		switch res.Name {
		case "map types":
			sawMapTypes = true
			if res.Status == StatusSkip {
				t.Skipf("bpf() unusable in this environment: %+v", res)
			}
			if res.Status != StatusPass {
				t.Fatalf("map types = %+v, want pass", res)
			}
			if !strings.Contains(res.Detail, "SK_STORAGE") {
				t.Fatalf("map types detail %q missing SK_STORAGE", res.Detail)
			}
			if !strings.Contains(res.Detail, "LRU_HASH") {
				t.Fatalf("map types detail %q missing LRU_HASH", res.Detail)
			}
		case "bpf_sk_storage_get helper":
			sawSkStorageHelper = true
			if res.Status == StatusSkip {
				t.Skipf("bpf() unusable in this environment: %+v", res)
			}
			if res.Status != StatusPass {
				t.Fatalf("bpf_sk_storage_get helper = %+v, want pass", res)
			}
		}
	}
	if !sawMapTypes || !sawSkStorageHelper {
		t.Fatalf("missing expected results: map_types=%v sk_storage_helper=%v", sawMapTypes, sawSkStorageHelper)
	}
}
