/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package logger

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestParseLevel(t *testing.T) {
	cases := []struct {
		in   string
		want Level
	}{
		{"panic", PanicLevel},
		{"FATAL", FatalLevel},
		{"error", ErrorLevel},
		{"warn", WarnLevel},
		{"warning", WarnLevel},
		{"Info", InfoLevel},
		{"debug", DebugLevel},
		{"trace", TraceLevel},
	}
	for _, tc := range cases {
		got, err := ParseLevel(tc.in)
		if err != nil || got != tc.want {
			t.Fatalf("ParseLevel(%q) = (%v, %v), want (%v, nil)", tc.in, got, err, tc.want)
		}
	}
	if _, err := ParseLevel("bogus"); err == nil {
		t.Fatal("expected error for invalid level")
	}
}

func TestLoggerLevelsAndOutput(t *testing.T) {
	l := New()
	var buf bytes.Buffer
	l.SetOutput(&buf)
	if l.GetOutput() != &buf {
		t.Fatal("GetOutput did not return configured buffer")
	}
	l.SetDisableTimestamp(true)
	l.SetLevel(WarnLevel)

	l.Info("hidden")
	l.Debugf("hidden %d", 1)
	l.Warn("shown")
	l.Warn(1, 2)
	l.Warn("a=", 1, " b=", 2)
	l.WithError(errors.New("boom")).Error("failed")

	got := buf.String()
	want := "level=warning msg=shown\nlevel=warning msg=\"1 2\"\nlevel=warning msg=\"a=1 b=2\"\nlevel=error msg=failed error=boom\n"
	if got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestEntryDuplicateKeyAndOverflowNoAlias(t *testing.T) {
	l := New()
	var buf bytes.Buffer
	l.SetOutput(&buf)
	l.SetDisableTimestamp(true)

	base := l.WithStr("k0", "v0").
		WithStr("k1", "v1").
		WithStr("k2", "v2").
		WithStr("k3", "v3").
		WithStr("k4", "v4").
		WithStr("k5", "v5").
		WithStr("k6", "v6").
		WithStr("k7", "v7").
		WithStr("k8", "v8")

	// Sibling entries overflowing inline cap must not alias extra slice.
	a := base.WithStr("k9", "alpha").WithStr("k8", "v8-a")
	b := base.WithStr("k9", "beta").WithStr("k8", "v8-b")

	a.Info("A")
	b.Info("B")
	base.Info("BASE")

	lines := strings.Split(strings.TrimSuffix(buf.String(), "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 lines, got %d: %q", len(lines), buf.String())
	}
	if !strings.Contains(lines[0], "k8=v8-a") || !strings.Contains(lines[0], "k9=alpha") {
		t.Fatalf("line A unexpected: %q", lines[0])
	}
	if !strings.Contains(lines[1], "k8=v8-b") || !strings.Contains(lines[1], "k9=beta") {
		t.Fatalf("line B unexpected: %q", lines[1])
	}
	if !strings.Contains(lines[2], "k8=v8 ") && !strings.HasSuffix(lines[2], "k8=v8") {
		t.Fatalf("base mutated: %q", lines[2])
	}
	if strings.Contains(lines[2], "k9=") {
		t.Fatalf("base leaked sibling k9: %q", lines[2])
	}
}

func TestFatalAndPanic(t *testing.T) {
	l := New()
	var buf bytes.Buffer
	l.SetOutput(&buf)
	l.SetDisableTimestamp(true)
	exited := 0
	l.exitFunc = func(code int) { exited = code }

	l.Fatalf("fatal %d", 7)
	if exited != 1 {
		t.Fatalf("expected exit code 1, got %d", exited)
	}
	if !strings.Contains(buf.String(), `level=fatal msg="fatal 7"`) {
		t.Fatalf("unexpected fatal log: %q", buf.String())
	}

	func() {
		defer func() {
			r := recover()
			if r != "boom panic" {
				t.Fatalf("panic value = %v, want %q", r, "boom panic")
			}
		}()
		l.Panic("boom ", "panic")
	}()
	if !strings.Contains(buf.String(), `level=panic msg="boom panic"`) {
		t.Fatalf("unexpected panic log: %q", buf.String())
	}
}

func TestByteValidatorRejectsInvalidUTF8(t *testing.T) {
	var buf bytes.Buffer
	v := &ByteValidator{W: &buf}
	if n, err := v.Write([]byte("hello\n")); err != nil || n != 6 {
		t.Fatalf("valid write = (%d, %v)", n, err)
	}
	if n, err := v.Write([]byte{0xff, 0xfe}); err != nil || n != 2 {
		t.Fatalf("invalid write should pretend success: (%d, %v)", n, err)
	}
	if buf.String() != "hello\n" {
		t.Fatalf("validator let invalid bytes through: %q", buf.String())
	}
}

func TestConcurrentLoggingAndConfig(t *testing.T) {
	l := New()
	l.SetOutput(io.Discard)
	l.SetLevel(DebugLevel)

	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := range 200 {
				if j%50 == 0 {
					l.SetTimestampFormat("Jan 02 15:04:05")
				}
				if j%70 == 0 {
					l.SetTimestampFormat(time.RFC3339)
				}
				l.WithInt("g", id).WithInt("i", j).Info("concurrent")
				l.Log(DebugLevel, "raw", Str("k", "v"), Int("n", j))
			}
		}(i)
	}
	wg.Wait()
}

func TestZeroAllocs(t *testing.T) {
	l := New()
	l.SetOutput(io.Discard)
	l.SetLevel(InfoLevel)
	l.SetTimestampFormat("Jan 02 15:04:05")
	// Warm timestamp cache and sync.Pool.
	l.Info("warmup")
	errBoom := errors.New("boom")

	cases := []struct {
		name string
		fn   func()
	}{
		{"disabled Debug", func() { l.Debug("hidden") }},
		{"disabled Debugf", func() { l.Debugf("hidden %d", 42) }},
		{"disabled DebugKV", func() { l.DebugKV("hidden", "k", "v") }},
		{"disabled WithStr Debug", func() { l.WithStr("k", "v").Debug("hidden") }},
		{"Info string", func() { l.Info("hello") }},
		{"Infoln string", func() { l.Infoln("hello") }},
		{"WarnKV", func() { l.WarnKV("hello", "k", "v", "local", "127.0.0.1:80") }},
		{"Log typed fields", func() {
			l.Log(InfoLevel, "hello", Str("k", "v"), Int("n", 42), Uint("u", 7), Bool("b", true), Dur("d", 12*time.Millisecond))
		}},
		{"WithStr WithInt WithError Info", func() {
			l.WithStr("k", "v").WithInt("n", 42).WithError(errBoom).Info("hello")
		}},
		{"WithError Warn", func() {
			l.WithError(errBoom).Warn("hello")
		}},
	}

	for _, tc := range cases {
		allocs := testing.AllocsPerRun(100, tc.fn)
		if allocs != 0 {
			t.Errorf("%s: got %.2f allocs/op, want 0", tc.name, allocs)
		}
	}
}

func TestOutboundKVInterface(t *testing.T) {
	l := New()
	var buf bytes.Buffer
	l.SetOutput(&buf)
	l.SetDisableTimestamp(true)
	l.SetLevel(WarnLevel)

	if l.DebugEnabled() {
		t.Fatal("DebugEnabled() = true, want false")
	}
	if !l.WarnEnabled() {
		t.Fatal("WarnEnabled() = false, want true")
	}

	l.DebugKV("hidden", "k", "v")
	l.WarnKV("warn msg", "a", "1", "a", "2", "dangling")
	l.ErrorKV("err msg")

	got := buf.String()
	want := "level=warning msg=\"warn msg\" a=2 dangling=\"!MISSING\"\nlevel=error msg=\"err msg\"\n"
	if got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}

	// CachedTimestamp must expose cap == len so callers cannot corrupt shared cache.
	ts := l.CachedTimestamp()
	if cap(ts) != len(ts) {
		t.Fatalf("CachedTimestamp() cap=%d, len=%d; want cap == len", cap(ts), len(ts))
	}
}

type failToggleWriter struct {
	fail bool
	err  error
}

func (w *failToggleWriter) Write(p []byte) (int, error) {
	if w.fail {
		return 0, w.err
	}
	return len(p), nil
}

func TestWriteRawReportsErrorsThrottledAndRecovers(t *testing.T) {
	origStderr := stderrOut
	var errBuf bytes.Buffer
	stderrOut = &errBuf
	t.Cleanup(func() { stderrOut = origStderr })

	out := &failToggleWriter{fail: true, err: errors.New("disk full")}
	l := New()
	l.SetOutput(out)

	// Consecutive errors are throttled to a single report.
	l.WriteRaw([]byte("line 1\n"))
	l.WriteRaw([]byte("line 2\n"))
	if got := strings.Count(errBuf.String(), "disk full"); got != 1 {
		t.Fatalf("got %d stderr reports during burst failure, want 1: %q", got, errBuf.String())
	}

	// A successful write resets the throttle so a later failure reports again.
	out.fail = false
	l.WriteRaw([]byte("line 3\n"))
	out.fail = true
	l.WriteRaw([]byte("line 4\n"))
	if got := strings.Count(errBuf.String(), "disk full"); got != 2 {
		t.Fatalf("got %d stderr reports after recovery+failure, want 2: %q", got, errBuf.String())
	}

	// When output IS stderrOut itself, failing writes must not recurse/duplicate.
	errBuf.Reset()
	selfFail := &failToggleWriter{fail: true, err: errors.New("broken pipe")}
	stderrOut = selfFail
	l.SetOutput(selfFail)
	l.WriteRaw([]byte("line 5\n"))
	if l.writeErrAtNano != 0 {
		t.Fatalf("writeErrAtNano = %d when out == stderrOut, want 0", l.writeErrAtNano)
	}
}

func BenchmarkLoggerInfo(b *testing.B) {
	l := New()
	l.SetOutput(io.Discard)
	l.SetTimestampFormat("Jan 02 15:04:05")
	l.Info("warmup")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		l.Info("hello")
	}
}

func BenchmarkLoggerLogTypedFields(b *testing.B) {
	l := New()
	l.SetOutput(io.Discard)
	l.SetTimestampFormat("Jan 02 15:04:05")
	l.Info("warmup")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		l.Log(InfoLevel, "hello", Str("k", "v"), Int("n", 42), Uint("u", 7), Bool("b", true), Dur("d", 12*time.Millisecond))
	}
}

func BenchmarkLoggerEntryChain(b *testing.B) {
	l := New()
	l.SetOutput(io.Discard)
	l.SetTimestampFormat("Jan 02 15:04:05")
	errBoom := errors.New("boom")
	l.Info("warmup")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		l.WithStr("k", "v").WithInt("n", 42).WithError(errBoom).Info("hello")
	}
}
