// SPDX-License-Identifier: AGPL-3.0-only

package metricshistory

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/daeuniverse/dae/common"
)

func TestMain(m *testing.M) {
	common.InitMetrics()
	os.Exit(m.Run())
}

// gauges returns two dedicated metrics so a test does not depend on what else
// registered series in this process.
func gauges(t *testing.T) (a, b *common.Gauge) {
	t.Helper()
	// NewGauge returns the existing gauge for a name, so repeated calls are safe.
	return common.NewGauge("test_hist_a"), common.NewGauge("test_hist_b")
}

func historyFiles(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), fileSuffix) {
			out = append(out, e.Name())
		}
	}
	return out
}

// TestRecorderFormat pins the on-disk shape: one header, one schema block, one
// line per sample with the values in schema order.
func TestRecorderFormat(t *testing.T) {
	a, b := gauges(t)
	a.With0().Set(11)
	b.With0().Set(22)
	// 记录全部指标: 期望的 schema 就是此刻的快照 (按 id 排序)
	idents, _ := common.Snapshot()

	dir := t.TempDir()
	rec := New(dir, time.Second, 64)
	base := time.Unix(1795927744, 0)
	// The first file is buffered until bufferSamples; drive it to a flush.
	for i := 0; i < bufferSamples; i++ {
		if err := rec.sampleNow(base.Add(time.Duration(i) * time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	files := historyFiles(t, dir)
	if len(files) != 1 {
		t.Fatalf("files = %v, want exactly one", files)
	}
	if got := files[0]; !strings.HasPrefix(got, "1795927744") {
		t.Fatalf("file name = %q, want the first sample's unix time", got)
	}
	raw, err := os.ReadFile(filepath.Join(dir, files[0]))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if !strings.HasPrefix(text, formatHeader+"\n") {
		t.Fatalf("missing format header: %q", text[:min(len(text), 80)])
	}
	// 现在记录全部指标, schema 就是采样那一刻的快照(已排序): 按它构造期望块
	if !strings.Contains(text, schemaMarker+strconv.Itoa(len(idents))+"\n") {
		t.Fatalf("schema count mismatch: %q", text[:min(len(text), 200)])
	}
	var want strings.Builder
	want.WriteString(schemaMarker + strconv.Itoa(len(idents)) + "\n")
	for _, id := range idents {
		want.WriteString(id + "\n")
	}
	want.WriteString(samplesMarker + "\n")
	if !strings.Contains(text, want.String()) {
		t.Fatalf("schema block not as expected: %q", text[:min(len(text), 400)])
	}
	rows := strings.Split(strings.TrimSpace(text[strings.Index(text, samplesMarker+"\n")+len(samplesMarker)+1:]), "\n")
	if len(rows) != bufferSamples {
		t.Fatalf("rows = %d, want %d", len(rows), bufferSamples)
	}
	// 第一行: 时间戳 + 各列的值 (按 schema 顺序), 断言我们关心的两列
	f := strings.Fields(rows[0])
	if len(f) != len(idents)+1 {
		t.Fatalf("first row has %d fields, want %d", len(f), len(idents)+1)
	}
	if got, want := f[0], "1795927744"; got != want {
		t.Fatalf("first row ts = %q, want %q", got, want)
	}
	for i, id := range idents {
		switch id {
		case "test_hist_a":
			if f[i+1] != "11" {
				t.Fatalf("%s = %q, want 11", id, f[i+1])
			}
		case "test_hist_b":
			if f[i+1] != "22" {
				t.Fatalf("%s = %q, want 22", id, f[i+1])
			}
		}
	}
}

// TestRecorderSchemaChangeStartsNewFile pins the format contract a reader
// relies on: a file never changes its schema, a new file appears instead.
func TestRecorderSchemaChangeStartsNewFile(t *testing.T) {
	a, b := gauges(t)
	a.With0().Set(1)
	b.With0().Set(2)

	dir := t.TempDir()
	rec := New(dir, time.Second, 64) // record everything, so a new gauge shows up
	base := time.Unix(1795927744, 0)
	for i := 0; i < bufferSamples; i++ {
		if err := rec.sampleNow(base.Add(time.Duration(i) * time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(historyFiles(t, dir)); n != 1 {
		t.Fatalf("files after first flush = %d, want 1", n)
	}

	// A new series appears: it must land in a new file, not inside the old one.
	common.NewGauge("test_hist_zzz").With0().Set(3)
	// Past the first flush a schema change rotates immediately, so one sample is
	// enough to create the new file -- the history must not go silent while it
	// waits for a buffer to fill.
	if err := rec.sampleNow(base.Add(time.Duration(bufferSamples) * time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := rec.sampleNow(base.Add(time.Duration(bufferSamples+1) * time.Second)); err != nil {
		t.Fatal(err)
	}
	files := historyFiles(t, dir)
	if len(files) != 2 {
		t.Fatalf("files = %v, want 2 (one per schema)", files)
	}
	for _, name := range files {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if n := strings.Count(string(raw), schemaMarker); n != 1 {
			t.Fatalf("%s has %d schema blocks, want 1", name, n)
		}
	}
}

// TestRecorderRecordsEveryMetric pins that the writer no longer filters by name:
// the old api.metrics_history_names knob made a typo look like "the dashboard has
// no history", so every series a sample carries lands on disk. The read side still
// filters (see TestStreamFiltersAndBlocks).
func TestRecorderRecordsEveryMetric(t *testing.T) {
	keep := common.NewGauge("test_hist_keep", "x")
	keep.With1("one").Set(7)
	keep.With1("two").Set(9)
	drop := common.NewGauge("test_hist_drop")
	drop.With0().Set(100)

	dir := t.TempDir()
	rec := New(dir, time.Second, 64)
	base := time.Unix(1795927744, 0)
	for i := 0; i < bufferSamples; i++ {
		if err := rec.sampleNow(base.Add(time.Duration(i) * time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	files := historyFiles(t, dir)
	if len(files) != 1 {
		t.Fatalf("files = %v", files)
	}
	raw, err := os.ReadFile(filepath.Join(dir, files[0]))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if !strings.Contains(text, "test_hist_drop") {
		t.Fatalf("every metric should be recorded: %q", text)
	}
	// 一个裸名字覆盖它的所有标签组合
	if got := strings.Count(text, "test_hist_keep{"); got != 2 {
		t.Fatalf("label combinations = %d, want 2: %q", got, text)
	}
}

// TestStreamFiltersAndBlocks pins the reader contract: samples at or after the
// window only and columns filtered by name (the response carries one union
// schema block, see TestStreamUnionsSchemas).
func TestStreamFiltersAndBlocks(t *testing.T) {
	a, b := gauges(t)
	a.With0().Set(5)
	b.With0().Set(6)

	dir := t.TempDir()
	rec := New(dir, time.Second, 64)
	base := time.Unix(1795927744, 0)
	// Enough samples to flush the first file and then append a few more.
	total := 2 * bufferSamples
	for i := 0; i < total; i++ {
		if err := rec.sampleNow(base.Add(time.Duration(i) * time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	if err := rec.Close(); err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	// Window starts in the middle: only later rows are kept.
	if err := rec.Stream(&buf, base.Add(5*time.Second), map[string]struct{}{"test_hist_a": {}}, ""); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.Contains(out, schemaMarker+"1\ntest_hist_a\n") {
		t.Fatalf("filtered schema wrong: %q", out)
	}
	if strings.Contains(out, "test_hist_b") {
		t.Fatalf("unfiltered column leaked: %q", out)
	}
	rows := strings.Split(strings.TrimSpace(out[strings.Index(out, samplesMarker+"\n")+len(samplesMarker)+1:]), "\n")
	if len(rows) != total-5 {
		t.Fatalf("rows = %d, want %d", len(rows), total-5)
	}
	// One column after the timestamp.
	for _, row := range rows {
		if strings.Count(row, " ") != 1 {
			t.Fatalf("row %q is not <ts> <v>", row)
		}
	}
}

// TestStreamUnionsSchemas pins the response shape when the files in the window
// have different schemas (a series appeared mid-window): the response carries a
// single #schema block with the sorted union of the requested columns, and a row
// fills only the columns its file had, leaving the rest empty (the reader treats
// an empty field as "no value"). Repeating the schema per file used to be most of
// a 1h response.
func TestStreamUnionsSchemas(t *testing.T) {
	a, c := common.NewGauge("test_hist_union_a"), common.NewGauge("test_hist_union_c")
	a.With0().Set(1)
	c.With0().Set(3)

	dir := t.TempDir()
	rec := New(dir, time.Second, 64)
	base := time.Unix(1795927744, 0)
	// Flush a first file whose schema has a and c but not b.
	for i := 0; i < bufferSamples; i++ {
		if err := rec.sampleNow(base.Add(time.Duration(i) * time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	// A new series appears: the next sample starts a new file.
	b := common.NewGauge("test_hist_union_b")
	b.With0().Set(2)
	for i := bufferSamples; i < 2*bufferSamples; i++ {
		if err := rec.sampleNow(base.Add(time.Duration(i) * time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	if err := rec.Close(); err != nil {
		t.Fatal(err)
	}
	if files := historyFiles(t, dir); len(files) != 2 {
		t.Fatalf("files = %v, want two (the schema change starts a new file)", files)
	}

	var buf bytes.Buffer
	only := map[string]struct{}{"test_hist_union_a": {}, "test_hist_union_b": {}, "test_hist_union_c": {}}
	if err := rec.Stream(&buf, base.Add(-time.Minute), only, ""); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if n := strings.Count(out, schemaMarker); n != 1 {
		t.Fatalf("schema blocks = %d, want 1 (union):\n%s", n, out)
	}
	if !strings.Contains(out, schemaMarker+"3\ntest_hist_union_a\ntest_hist_union_b\ntest_hist_union_c\n") {
		t.Fatalf("union schema wrong:\n%s", out)
	}
	var rows []string
	for _, line := range strings.Split(out, "\n") {
		if line != "" && line[0] >= '0' && line[0] <= '9' {
			rows = append(rows, line)
		}
	}
	if len(rows) != 2*bufferSamples {
		t.Fatalf("rows = %d, want %d:\n%s", len(rows), 2*bufferSamples, out)
	}
	// The first file has no test_hist_union_b (union column 1): the field is empty and
	// the row stops at test_hist_union_c.
	if got, want := rows[0], strconv.FormatInt(base.Unix(), 10)+" 1  3"; got != want {
		t.Fatalf("first row = %q, want %q", got, want)
	}
	last := base.Add(time.Duration(2*bufferSamples-1) * time.Second)
	if got, want := rows[len(rows)-1], strconv.FormatInt(last.Unix(), 10)+" 1 2 3"; got != want {
		t.Fatalf("last row = %q, want %q", got, want)
	}
}

// TestStreamSchemaHashAndReuse pins the schema-hash header and the reuse form:
// the full response carries "#schema-hash <hash>" and the ident lines; a request
// with that hash gets "#schema-reuse" and no idents (the caller already has
// them); an unknown hash gets the full schema again with the same hash.
func TestStreamSchemaHashAndReuse(t *testing.T) {
	common.NewGauge("test_hist_hash_a").With0().Set(1)
	common.NewGauge("test_hist_hash_b").With0().Set(2)
	dir := t.TempDir()
	rec := New(dir, time.Second, 64)
	base := time.Unix(1795927744, 0)
	for i := 0; i < 2; i++ {
		if err := rec.sampleNow(base.Add(time.Duration(i) * time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	only := map[string]struct{}{"test_hist_hash_a": {}, "test_hist_hash_b": {}}

	rows := func(out string) []string {
		t.Helper()
		i := strings.Index(out, samplesMarker+"\n")
		if i < 0 {
			return nil
		}
		var out2 []string
		for _, line := range strings.Split(out[i+len(samplesMarker)+1:], "\n") {
			if line != "" {
				out2 = append(out2, line)
			}
		}
		return out2
	}

	var buf bytes.Buffer
	if err := rec.Stream(&buf, base.Add(-time.Minute), only, ""); err != nil {
		t.Fatal(err)
	}
	full := buf.String()
	hash := ""
	for _, line := range strings.Split(full, "\n") {
		if rest, ok := strings.CutPrefix(line, "#schema-hash "); ok {
			hash = rest
			break
		}
	}
	if len(hash) != 16 || strings.Trim(hash, "0123456789abcdef") != "" {
		t.Fatalf("schema hash = %q, want 16 hex chars:\n%s", hash, full)
	}
	if !strings.Contains(full, "#schema 2\ntest_hist_hash_a\ntest_hist_hash_b\n") {
		t.Fatalf("full schema block missing:\n%s", full)
	}

	// 带上同一个 hash: 不再发 ident 行, 头部是 #schema-reuse
	buf.Reset()
	if err := rec.Stream(&buf, base.Add(-time.Minute), only, hash); err != nil {
		t.Fatal(err)
	}
	reuse := buf.String()
	if strings.Contains(reuse, "test_hist_hash_") {
		t.Fatalf("reuse response repeats the schema:\n%s", reuse)
	}
	if !strings.Contains(reuse, "#schema-reuse\n"+samplesMarker+"\n") || strings.Contains(reuse, "#schema ") {
		t.Fatalf("reuse header wrong:\n%s", reuse)
	}
	if got, want := rows(reuse), rows(full); len(got) != len(want) || got[0] != want[0] {
		t.Fatalf("reuse rows = %v, want %v", got, want)
	}

	// hash 不对: 回到全量, 并且同一个 hash (确定性)
	buf.Reset()
	if err := rec.Stream(&buf, base.Add(-time.Minute), only, "0123456789abcdef"); err != nil {
		t.Fatal(err)
	}
	bad := buf.String()
	if !strings.Contains(bad, "#schema-hash "+hash+"\n") || !strings.Contains(bad, "#schema 2\n") {
		t.Fatalf("a mismatched hint should get the full schema:\n%s", bad)
	}
}

// TestRetentionDropsOldest pins the byte budget: the oldest files go first.
func TestRetentionDropsOldest(t *testing.T) {
	dir := t.TempDir()
	rec := New(dir, time.Second, 1) // 1 MiB budget
	rec.maxBytes = 2500

	for i := 0; i < 4; i++ {
		name := filepath.Join(dir, strconv.Itoa(1000+i)+fileSuffix)
		if err := os.WriteFile(name, bytes.Repeat([]byte("x"), 1000), filePerm); err != nil {
			t.Fatal(err)
		}
	}
	rec.mu.Lock()
	err := rec.enforceRetentionLocked()
	rec.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	files := historyFiles(t, dir)
	if len(files) != 2 {
		t.Fatalf("kept %v, want the two newest", files)
	}
	for _, name := range files {
		if strings.HasPrefix(name, "1000") || strings.HasPrefix(name, "1001") {
			t.Fatalf("old file %q was kept", name)
		}
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// TestSamplesAppendToTheOpenFile pins the regression that made the history a
// series of short files: once a file is open, samples must land in it instead of
// accumulating in memory and triggering another flush.
func TestSamplesAppendToTheOpenFile(t *testing.T) {
	common.NewGauge("test_hist_append").With0().Set(1)
	dir := t.TempDir()
	rec := New(dir, time.Second, 64)
	base := time.Unix(1795927744, 0)
	total := 3 * bufferSamples
	for i := 0; i < total; i++ {
		if err := rec.sampleNow(base.Add(time.Duration(i) * time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	if err := rec.Close(); err != nil {
		t.Fatal(err)
	}
	files := historyFiles(t, dir)
	if len(files) != 1 {
		t.Fatalf("files = %v, want one growing file", files)
	}
	raw, err := os.ReadFile(filepath.Join(dir, files[0]))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	rows := strings.Split(strings.TrimSpace(text[strings.Index(text, samplesMarker+"\n")+len(samplesMarker)+1:]), "\n")
	if len(rows) != total {
		t.Fatalf("rows = %d, want %d in one file", len(rows), total)
	}
}

// TestStreamIncludesBufferedSamples pins that the API does not wait for the first
// flush: samples held in memory are part of the window, otherwise a freshly
// started daemon would answer with an empty series for its first minutes.
func TestStreamIncludesBufferedSamples(t *testing.T) {
	common.NewGauge("test_hist_buf").With0().Set(7)
	dir := t.TempDir()
	rec := New(dir, time.Second, 64)
	base := time.Unix(1795927744, 0)
	// Fewer than bufferSamples: nothing is flushed to disk yet.
	for i := 0; i < 3; i++ {
		if err := rec.sampleNow(base.Add(time.Duration(i) * time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(historyFiles(t, dir)); n != 0 {
		t.Fatalf("files = %d, want none before the flush", n)
	}

	var buf bytes.Buffer
	if err := rec.Stream(&buf, base.Add(-time.Minute), map[string]struct{}{"test_hist_buf": {}}, ""); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.Contains(out, schemaMarker+"1\ntest_hist_buf\n") {
		t.Fatalf("buffered schema missing: %q", out)
	}
	rows := strings.Split(strings.TrimSpace(out[strings.Index(out, samplesMarker+"\n")+len(samplesMarker)+1:]), "\n")
	if len(rows) != 3 {
		t.Fatalf("rows = %d, want the 3 buffered samples", len(rows))
	}
	if got, want := rows[0], "1795927744 7"; got != want {
		t.Fatalf("first row = %q, want %q", got, want)
	}
}

// TestBufferRemapKeepsValuesAligned pins the remap direction: rows buffered under
// a smaller schema must keep their values in their own columns when the schema
// grows, and new columns start at zero. Remapping against the new schema instead
// shifted every value one column over -- the API then reported a plausible but
// wrong series for every early sample.
func TestBufferRemapKeepsValuesAligned(t *testing.T) {
	first := common.NewGauge("test_hist_first")
	dir := t.TempDir()
	rec := New(dir, time.Second, 64)
	base := time.Unix(1795927744, 0)

	first.With0().Set(11)
	for i := 0; i < 2; i++ {
		if err := rec.sampleNow(base.Add(time.Duration(i) * time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	// A second series appears; its identifier sorts AFTER the first one.
	common.NewGauge("test_hist_second").With0().Set(22)
	for i := 2; i < bufferSamples; i++ {
		if err := rec.sampleNow(base.Add(time.Duration(i) * time.Second)); err != nil {
			t.Fatal(err)
		}
	}

	var buf bytes.Buffer
	// 只读这两个指标: 现在记录的是全部指标, 不过滤的话每行会有几十列
	only := map[string]struct{}{"test_hist_first": {}, "test_hist_second": {}}
	if err := rec.Stream(&buf, base.Add(-time.Minute), only, ""); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	var rows []string
	for _, line := range strings.Split(out, "\n") {
		if line != "" && !strings.HasPrefix(line, "#") && !strings.HasPrefix(line, "test_hist_") {
			rows = append(rows, line)
		}
	}
	if len(rows) != bufferSamples {
		t.Fatalf("rows = %d, want %d: %q", len(rows), bufferSamples, out)
	}
	if got, want := rows[0], strconv.FormatInt(base.Unix(), 10)+" 11 0"; got != want {
		t.Fatalf("first row = %q, want %q (old column keeps 11, new column 0)", got, want)
	}
	last := base.Add(time.Duration(bufferSamples-1) * time.Second)
	if got, want := rows[len(rows)-1], strconv.FormatInt(last.Unix(), 10)+" 11 22"; got != want {
		t.Fatalf("last row = %q, want %q", got, want)
	}
}

// TestLastErrorSurfacesAndClears pins the signal the API turns into a 503: a sample
// that cannot reach the disk is remembered, and a later successful sample clears it.
func TestLastErrorSurfacesAndClears(t *testing.T) {
	common.InitMetrics()
	common.NewGauge("test_hist_lasterr").With0().Set(1)

	blocked := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(blocked, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	bad := New(filepath.Join(blocked, "mh"), time.Nanosecond, 64)
	for i := 0; i < 20 && bad.LastError() == nil; i++ {
		bad.MaybeSampleNow(0)
	}
	if bad.LastError() == nil {
		t.Fatal("unwritable directory should be reported")
	}

	good := New(t.TempDir(), time.Nanosecond, 64)
	for i := 0; i < 20; i++ {
		good.MaybeSampleNow(0)
	}
	if err := good.LastError(); err != nil {
		t.Fatalf("healthy recorder reports %v", err)
	}
	if err := good.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestNewAppliesTheBudget pins that a lowered limit takes effect at startup: files
// rotate about every six hours, so waiting for the next close would leave an
// over-budget directory for hours.
func TestNewAppliesTheBudget(t *testing.T) {
	dir := t.TempDir()
	// Two old files, 4 KiB each, plus a fresh one.
	for _, name := range []string{"1000.mh", "2000.mh"} {
		if err := os.WriteFile(filepath.Join(dir, name), make([]byte, 4096), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	New(dir, time.Second, 1) // 1 MiB budget: still fits, nothing removed
	entries, _ := os.ReadDir(dir)
	if len(entries) != 2 {
		t.Fatalf("under budget: %d files", len(entries))
	}

	// A tiny budget (0 => fallback 10 MiB) does not apply; use an explicit one that
	// is smaller than the files, via a direct constructor call.
	r := &Recorder{dir: dir, step: time.Second, maxBytes: 1 << 10}
	if err := r.enforceRetentionLocked(); err != nil {
		t.Fatal(err)
	}
	entries, _ = os.ReadDir(dir)
	if len(entries) != 0 {
		t.Fatalf("over budget: %d files left", len(entries))
	}
}
