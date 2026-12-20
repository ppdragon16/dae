// SPDX-License-Identifier: AGPL-3.0-only

package controlapi

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestStreamLogEventsDoesNotCorruptCarryOverlap verifies that when carry shares
// its backing array with buf = append(carry, data...), copying the trailing
// partial line into carry does not overwrite complete lines before they are
// split and emitted.
func TestStreamLogEventsDoesNotCorruptCarryOverlap(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "dae.log")
	if err := os.WriteFile(logPath, nil, 0644); err != nil {
		t.Fatal(err)
	}
	files := NewFilesImpl(filepath.Join(dir, "config.dae"), logPath, nil)
	s := New(Config{Token: "k", LogLevel: "info"}, nil, nil, files)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	req := httptest.NewRequest("GET", "/api/log/events?stream=1", nil).WithContext(ctx)
	req.Header.Set("Authorization", "Bearer k")
	rec := newSyncStreamRecorder()

	done := make(chan struct{})
	go func() {
		defer close(done)
		s.routes().ServeHTTP(rec, req)
	}()

	// Wait for the initial "started" frame so offset is positioned at 0.
	waitForStreamSubstring(t, rec, `"type":"started"`)

	// Tick 1: write a long partial line (> 64 bytes) so carry grows capacity.
	f, err := os.OpenFile(logPath, os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString("level=info msg=LONG_INITIAL_LINE_" + strings.Repeat("A", 120) + "\n"); err != nil {
		t.Fatal(err)
	}
	waitForStreamSubstring(t, rec, "LONG_INITIAL_LINE_")

	// Tick 2: write a partial fragment without newline, wait for poll to read it into carry.
	if _, err := f.WriteString("level=info msg=FIRST_PART_"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(450 * time.Millisecond)

	// Tick 3: finish the line AND append a new trailing partial line in the same tick.
	// Because carry already has spare capacity (>160 bytes), append(carry, data...)
	// reuses carry's backing array; overwriting carry[:0] too early would clobber
	// "level=info msg=FIRST_PART_SECOND_PART" with "level=info msg=TRAILING_OVERWRITE".
	if _, err := f.WriteString("SECOND_PART\nlevel=info msg=TRAILING_OVERWRITE"); err != nil {
		t.Fatal(err)
	}
	waitForStreamSubstring(t, rec, "FIRST_PART_SECOND_PART")

	// Finish the trailing line too.
	if _, err := f.WriteString("_DONE\n"); err != nil {
		t.Fatal(err)
	}
	waitForStreamSubstring(t, rec, "TRAILING_OVERWRITE_DONE")

	cancel()
	<-done

	var emitted []string
	sc := bufio.NewScanner(strings.NewReader(rec.String()))
	for sc.Scan() {
		var frame struct {
			Type  string   `json:"type"`
			Lines []string `json:"lines"`
		}
		if err := json.Unmarshal(sc.Bytes(), &frame); err == nil && frame.Type == "append" {
			emitted = append(emitted, frame.Lines...)
		}
	}
	want1 := "level=info msg=FIRST_PART_SECOND_PART"
	want2 := "level=info msg=TRAILING_OVERWRITE_DONE"
	found1, found2 := false, false
	for _, l := range emitted {
		if l == want1 {
			found1 = true
		}
		if l == want2 {
			found2 = true
		}
	}
	if !found1 || !found2 {
		t.Fatalf("emitted lines = %q; want both %q and %q intact", emitted, want1, want2)
	}
}

type syncStreamRecorder struct {
	mu     sync.Mutex
	header http.Header
	code   int
	buf    bytes.Buffer
}

func newSyncStreamRecorder() *syncStreamRecorder {
	return &syncStreamRecorder{header: make(http.Header)}
}

func (r *syncStreamRecorder) Header() http.Header  { return r.header }
func (r *syncStreamRecorder) WriteHeader(code int) { r.mu.Lock(); r.code = code; r.mu.Unlock() }
func (r *syncStreamRecorder) Flush()               {}
func (r *syncStreamRecorder) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.buf.Write(p)
}
func (r *syncStreamRecorder) String() string { r.mu.Lock(); defer r.mu.Unlock(); return r.buf.String() }

func waitForStreamSubstring(t *testing.T, rec *syncStreamRecorder, sub string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(rec.String(), sub) {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %q in stream output: %q", sub, rec.String())
}

// TestLogEventsWindowKeepsNewestLinesAndSkipsPartialHead verifies both that
// logEventsWindow skips a mid-line head when capped by maxBytes and that
// LogEvents keeps the NEWEST logEventsMaxLines lines rather than dropping them.
func TestLogEventsWindowKeepsNewestLinesAndSkipsPartialHead(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "small.log")
	content := "0123456789\nline-A\nline-B\nline-C\n"
	if err := os.WriteFile(p, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	// Byte window starts inside "0123456789\n" (floor = len-25 = 7 -> "789\nline-A\nline-B\nline-C\n").
	// Partial leading fragment "789\n" must be skipped.
	start, limit := logEventsWindow(f, int64(len(content)), 25, 100)
	got := content[start : start+limit]
	if got != "line-A\nline-B\nline-C\n" {
		t.Fatalf("mid-line head window = %q, want %q", got, "line-A\nline-B\nline-C\n")
	}

	// Line cap < total lines must keep the NEWEST 2 lines.
	start, limit = logEventsWindow(f, int64(len(content)), 1024, 2)
	got = content[start : start+limit]
	if got != "line-B\nline-C\n" {
		t.Fatalf("newest-2 window = %q, want %q", got, "line-B\nline-C\n")
	}

	// End-to-end LogEvents with > logEventsMaxLines lines must keep the newest lines.
	bigPath := filepath.Join(dir, "big.log")
	var b bytes.Buffer
	const totalLines = logEventsMaxLines + 500
	for i := 0; i < totalLines; i++ {
		fmt.Fprintf(&b, "level=info msg=event-%05d\n", i)
	}
	if err := os.WriteFile(bigPath, b.Bytes(), 0644); err != nil {
		t.Fatal(err)
	}
	files := NewFilesImpl(filepath.Join(dir, "config.dae"), bigPath, nil)
	events, total, err := files.LogEvents(LogFilter{Page: 1, PerPage: 5})
	if err != nil {
		t.Fatalf("LogEvents: %v", err)
	}
	if total != logEventsMaxLines {
		t.Fatalf("total = %d, want %d", total, logEventsMaxLines)
	}
	// Page 1 shows the earliest lines of the newest 20000 window: event-00500..event-00504.
	if len(events) != 5 || !strings.Contains(events[0].Line, "event-00500") {
		t.Fatalf("first window line = %+v, want event-00500", events)
	}
	// Querying for the newest event must find event-20499 (previously dropped!).
	newest, nTotal, err := files.LogEvents(LogFilter{Query: fmt.Sprintf("event-%05d", totalLines-1), Page: 1, PerPage: 5})
	if err != nil {
		t.Fatalf("LogEvents newest: %v", err)
	}
	if nTotal != 1 || len(newest) != 1 {
		t.Fatalf("newest event missing: total=%d events=%+v", nTotal, newest)
	}
}

// TestServerCloseCancelsStreamingConnectionsPromptly verifies that Close()
// cancels BaseContext so active NDJSON streams exit immediately instead of
// blocking Shutdown for the full 3-second timeout.
func TestServerCloseCancelsStreamingConnectionsPromptly(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "dae.log")
	if err := os.WriteFile(logPath, nil, 0644); err != nil {
		t.Fatal(err)
	}
	files := NewFilesImpl(filepath.Join(dir, "config.dae"), logPath, nil)
	s := New(Config{Listen: "127.0.0.1:0", Token: "k", LogLevel: "info"}, nil, nil, files)
	addr, err := s.Start()
	if err != nil {
		t.Fatalf("Start: %v", err)
	}

	req, err := http.NewRequest("GET", "http://"+addr+"/api/log/events?stream=1", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer k")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	defer resp.Body.Close()

	// Read the initial ready frame so we know the handler is inside its select loop.
	sc := bufio.NewScanner(resp.Body)
	if !sc.Scan() {
		t.Fatalf("failed reading initial stream frame: %v", sc.Err())
	}

	start := time.Now()
	s.Close()
	elapsed := time.Since(start)
	if elapsed > time.Second {
		t.Fatalf("Server.Close() took %v with active stream; expected prompt cancellation (<1s)", elapsed)
	}
}

// TestFilesImplPreservesMode0600AndRollsBackOnEntryReadError verifies:
//   - 0600 permissions on config files and .bak files are preserved (never widened to 0640)
//   - unreadable entry config during fragment validation triggers rollback + error
//   - concurrent WriteConfigFile calls do not race
func TestFilesImplPreservesMode0600AndRollsBackOnEntryReadError(t *testing.T) {
	dir := t.TempDir()
	entryPath := filepath.Join(dir, "config.dae")
	incDir := filepath.Join(dir, "config.d")
	if err := os.MkdirAll(incDir, 0700); err != nil {
		t.Fatal(err)
	}
	fragPath := filepath.Join(incDir, "sub.dae")

	entryContent := []byte("include {\n  config.d/*.dae\n}\n")
	fragOrig := []byte("group { proxy {} }\n")
	if err := os.WriteFile(entryPath, entryContent, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fragPath, fragOrig, 0600); err != nil {
		t.Fatal(err)
	}

	files := NewFilesImpl(entryPath, filepath.Join(dir, "dae.log"), func([]byte) error { return nil })

	// Write entry config and verify 0600 preserved on both entry and .bak.
	entryV2 := []byte("include {\n  config.d/*.dae\n}\n# updated\n")
	if err := files.WriteConfig(entryV2); err != nil {
		t.Fatalf("WriteConfig: %v", err)
	}
	for _, p := range []string{entryPath, entryPath + ".bak"} {
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatalf("stat %s: %v", p, err)
		}
		if fi.Mode().Perm() != 0600 {
			t.Fatalf("%s mode = %04o, want 0600", p, fi.Mode().Perm())
		}
	}

	// Write fragment and verify 0600 preserved on both fragment and .bak.
	fragV2 := []byte("group { proxy { policy: min } }\n")
	if err := files.WriteConfigFile("config.d/sub.dae", fragV2); err != nil {
		t.Fatalf("WriteConfigFile: %v", err)
	}
	for _, p := range []string{fragPath, fragPath + ".bak"} {
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatalf("stat %s: %v", p, err)
		}
		if fi.Mode().Perm() != 0600 {
			t.Fatalf("%s mode = %04o, want 0600", p, fi.Mode().Perm())
		}
	}

	// Concurrent fragment writes must serialize cleanly under -race.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_ = files.WriteConfigFile("config.d/sub.dae", []byte(fmt.Sprintf("group { proxy {} } # %d\n", i)))
		}(i)
	}
	wg.Wait()

	// If entry config becomes unreadable after resolve (e.g., deleted between calls
	// while includeCache still hits), validation must NOT silently pass; the fragment
	// must be rolled back and an error returned.
	beforeFrag, err := os.ReadFile(fragPath)
	if err != nil {
		t.Fatal(err)
	}
	// Warm includeCache, then remove entry file so os.ReadFile(f.cfgPath) fails.
	if _, err := files.ConfigFiles(); err != nil {
		t.Fatalf("ConfigFiles: %v", err)
	}
	// Replace entry with a directory of the same path so os.Stat succeeds (mtime/size
	// triggers refresh or ReadFile fails) — wait: even simpler, test via a helper
	// where validate is non-nil and entry is removed after resolveConfigFile fails?
	// Removing entry makes ConfigFiles fail; instead make entry a directory or test
	// via WriteConfigFile with a chmod-000 entry if non-root. Since tests may run as
	// root (where chmod 000 is still readable), verify by replacing entryPath with a
	// directory AFTER resolve via a custom validator isn't needed: a directory at
	// entryPath causes os.ReadFile(f.cfgPath) to return EISDIR even as root, while
	// os.Stat still succeeds!
	if err := os.Remove(entryPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(entryPath, 0700); err != nil {
		t.Fatal(err)
	}
	// Re-create a file-backed FilesImpl with cached include pattern so resolveConfigFile succeeds
	// and os.ReadFile(f.cfgPath) fails with EISDIR.
	fiDir, err := os.Stat(entryPath)
	if err != nil {
		t.Fatal(err)
	}
	files.incMu.Lock()
	files.incMtime = fiDir.ModTime()
	files.incSize = fiDir.Size()
	files.incPatterns = []string{"config.d/*.dae"}
	files.incCachedOk = true
	files.incMu.Unlock()

	if err := files.WriteConfigFile("config.d/sub.dae", []byte("BROKEN\n")); err == nil {
		t.Fatal("WriteConfigFile succeeded when entry config could not be read for validation")
	}
	afterFrag, err := os.ReadFile(fragPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(afterFrag, beforeFrag) {
		t.Fatalf("fragment was not rolled back on entry read error: got %q, want %q", afterFrag, beforeFrag)
	}
}
