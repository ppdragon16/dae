/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package logger

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
)

func TestTextFormatterPlain(t *testing.T) {
	ts := time.Date(2026, 12, 29, 8, 30, 45, 0, time.UTC)
	f := &TextFormatter{TimestampFormat: "Jan 02 15:04:05"}
	data := logrus.Fields{
		"z":     "plain-val.1",
		"a":     "hello world",
		"err":   errors.New("boom now"),
		"time":  "user-time",
		"level": "user-level",
		"msg":   "user-msg",
		"n":     42,
	}
	entry := &logrus.Entry{
		Logger:  logrus.New(),
		Time:    ts,
		Level:   logrus.InfoLevel,
		Message: "test message",
		Data:    data,
	}

	out, err := f.Format(entry)
	if err != nil {
		t.Fatalf("Format: %v", err)
	}
	want := `time="Dec 29 08:30:45" level=info msg="test message" a="hello world" err="boom now" fields.level=user-level fields.msg=user-msg fields.time=user-time n=42 z=plain-val.1` + "\n"
	if string(out) != want {
		t.Fatalf("got:\n%s\nwant:\n%s", out, want)
	}
	// Caller's entry.Data must not be mutated.
	if _, ok := data["fields.time"]; ok {
		t.Fatal("Format mutated entry.Data")
	}
	if got := data["time"]; got != "user-time" {
		t.Fatalf("entry.Data[time] = %v, want user-time", got)
	}

	// DisableTimestamp omits time=... and empty message omits msg=.
	f2 := &TextFormatter{DisableTimestamp: true}
	entry2 := &logrus.Entry{Time: ts, Level: logrus.WarnLevel, Message: "", Data: logrus.Fields{"k": "v"}}
	out2, err := f2.Format(entry2)
	if err != nil {
		t.Fatalf("Format(DisableTimestamp): %v", err)
	}
	if got := string(out2); got != "level=warning k=v\n" {
		t.Fatalf("got %q, want %q", got, "level=warning k=v\n")
	}

	// Empty message with no fields must not leave a trailing space.
	outEmpty, err := f2.Format(&logrus.Entry{Time: ts, Level: logrus.InfoLevel})
	if err != nil {
		t.Fatalf("Format(empty): %v", err)
	}
	if got := string(outEmpty); got != "level=info\n" {
		t.Fatalf("got %q, want %q", got, "level=info\n")
	}

	// Special chars (quotes, backslash, newline, invalid UTF-8) and default
	// values with spaces must be escaped/quoted to prevent log injection.
	type strVal struct{ s string }
	outEsc, err := f2.Format(&logrus.Entry{
		Time:    ts,
		Level:   logrus.ErrorLevel,
		Message: "line1\nline2 \"q\" \\ \xff",
		Data: logrus.Fields{
			"err": errors.New("bad\nerr"),
			"val": strVal{s: "a b"},
		},
	})
	if err != nil {
		t.Fatalf("Format(escape): %v", err)
	}
	wantEsc := `level=error msg="line1\nline2 \"q\" \\ \xff" err="bad\nerr" val="{a b}"` + "\n"
	if got := string(outEsc); got != wantEsc {
		t.Fatalf("escaped mismatch:\ngot:  %q\nwant: %q", got, wantEsc)
	}
}

func TestTextFormatterTTY(t *testing.T) {
	ts := time.Date(2026, 12, 29, 8, 30, 45, 0, time.UTC)

	// Uncolored TTY with [prefix] extracted from message and Warn -> WARN.
	f := &TextFormatter{
		ForceFormatting: true,
		DisableColors:   true,
		TimestampFormat: "Jan 02 15:04:05",
	}
	out, err := f.Format(&logrus.Entry{
		Time:    ts,
		Level:   logrus.WarnLevel,
		Message: "[Reload] Finished",
		Data:    logrus.Fields{"b": 2, "a": 1},
	})
	if err != nil {
		t.Fatalf("Format: %v", err)
	}
	want := "[Dec 29 08:30:45]  WARN Reload: Finished a=1 b=2\n"
	if string(out) != want {
		t.Fatalf("got %q, want %q", string(out), want)
	}

	// Colored TTY with non-string prefix field must not panic.
	fc := &TextFormatter{
		ForceFormatting: true,
		ForceColors:     true,
		TimestampFormat: "Jan 02 15:04:05",
	}
	outC, err := fc.Format(&logrus.Entry{
		Time:    ts,
		Level:   logrus.InfoLevel,
		Message: "ready",
		Data:    logrus.Fields{"prefix": 123, "k": "v"},
	})
	if err != nil {
		t.Fatalf("Format(colored): %v", err)
	}
	s := string(outC)
	if !strings.Contains(s, ansiGreen) || !strings.Contains(s, " INFO") || !strings.Contains(s, "ready") {
		t.Fatalf("unexpected colored output: %q", s)
	}
	if strings.Contains(s, "prefix=") {
		t.Fatalf("prefix field should be omitted from trailing k=v list: %q", s)
	}
}
