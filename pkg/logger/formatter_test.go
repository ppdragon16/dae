/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package logger

import (
	"errors"
	"math"
	"strings"
	"testing"
	"time"
)

func TestTextFormatterPlain(t *testing.T) {
	ts := []byte("Dec 29 08:30:45")
	cfg := &formatConfig{}
	fields := []Field{
		Str("z", "plain-val.1"),
		Str("a", "hello world"),
		Err(errors.New("boom now")),
		Str("time", "user-time"),
		Str("level", "user-level"),
		Str("msg", "user-msg"),
		Int("n", 42),
	}
	// Replace Err key "error" with "err" to match original test case.
	fields[2].Key = "err"

	out := formatRecord(nil, cfg, ts, InfoLevel, fields, "test message", nil, false)
	want := `time="Dec 29 08:30:45" level=info msg="test message" a="hello world" err="boom now" fields.level=user-level fields.msg=user-msg fields.time=user-time n=42 z=plain-val.1` + "\n"
	if string(out) != want {
		t.Fatalf("got:\n%s\nwant:\n%s", out, want)
	}
	// Caller's fields slice must not be mutated.
	if fields[3].Key != "time" {
		t.Fatalf("formatRecord mutated caller fields slice: %q", fields[3].Key)
	}

	// DisableTimestamp omits time=... and empty message omits msg=.
	cfgNoTS := &formatConfig{disableTimestamp: true}
	out2 := formatRecord(nil, cfgNoTS, nil, WarnLevel, []Field{Str("k", "v")}, "", nil, false)
	if got := string(out2); got != "level=warning k=v\n" {
		t.Fatalf("got %q, want %q", got, "level=warning k=v\n")
	}

	// Empty message with no fields must not leave a trailing space.
	outEmpty := formatRecord(nil, cfgNoTS, nil, InfoLevel, nil, "", nil, false)
	if got := string(outEmpty); got != "level=info\n" {
		t.Fatalf("got %q, want %q", got, "level=info\n")
	}

	// Special chars (quotes, backslash, newline, invalid UTF-8) and default
	// values with spaces must be escaped/quoted to prevent log injection.
	type strVal struct{ s string }
	errField := Err(errors.New("bad\nerr"))
	errField.Key = "err"
	outEsc := formatRecord(nil, cfgNoTS, nil, ErrorLevel, []Field{
		errField,
		Any("val", strVal{s: "a b"}),
	}, "line1\nline2 \"q\" \\ \xff", nil, false)
	wantEsc := `level=error msg="line1\nline2 \"q\" \\ \xff" err="bad\nerr" val="{a b}"` + "\n"
	if got := string(outEsc); got != wantEsc {
		t.Fatalf("escaped mismatch:\ngot:  %q\nwant: %q", got, wantEsc)
	}

	// Typed duration, uint, bool, float64 (including +Inf quoting), nil error.
	outTyped := formatRecord(nil, cfgNoTS, nil, InfoLevel, []Field{
		Dur("d", 12*time.Millisecond),
		Uint("u", 99),
		Bool("b", true),
		Float64("f", 1.5),
		Float64("inf", math.Inf(1)),
		Err(nil),
	}, "typed", nil, false)
	wantTyped := `level=info msg=typed b=true d=12ms error="<nil>" f=1.5 inf="+Inf" u=99` + "\n"
	if got := string(outTyped); got != wantTyped {
		t.Fatalf("typed mismatch:\ngot:  %q\nwant: %q", got, wantTyped)
	}
}

func TestTextFormatterTTY(t *testing.T) {
	ts := []byte("Dec 29 08:30:45")

	// Uncolored TTY with [prefix] extracted from message and Warn -> WARN.
	cfg := &formatConfig{
		forceFormatting: true,
		disableColors:   true,
	}
	out := formatRecord(nil, cfg, ts, WarnLevel, []Field{Int("b", 2), Int("a", 1)}, "[Reload] Finished", nil, false)
	want := "[Dec 29 08:30:45]  WARN Reload: Finished a=1 b=2\n"
	if string(out) != want {
		t.Fatalf("got %q, want %q", string(out), want)
	}

	// Byte-message prefix extraction.
	outB := formatRecord(nil, cfg, ts, InfoLevel, nil, "", []byte("[DNS] ready"), true)
	wantB := "[Dec 29 08:30:45]  INFO DNS: ready\n"
	if string(outB) != wantB {
		t.Fatalf("got %q, want %q", string(outB), wantB)
	}

	// Colored TTY with non-string prefix field must not panic.
	cfgC := &formatConfig{
		forceFormatting: true,
		forceColors:     true,
	}
	outC := formatRecord(nil, cfgC, ts, InfoLevel, []Field{Int("prefix", 123), Str("k", "v")}, "ready", nil, false)
	s := string(outC)
	if !strings.Contains(s, ansiGreen) || !strings.Contains(s, " INFO") || !strings.Contains(s, "ready") {
		t.Fatalf("unexpected colored output: %q", s)
	}
	if strings.Contains(s, "prefix=") {
		t.Fatalf("prefix field should be omitted from trailing k=v list: %q", s)
	}
}
