// SPDX-License-Identifier: AGPL-3.0-only

// Package metricshistory keeps a short, compact time series of the gauges the
// daemon already publishes, so the dashboard can draw trends without Prometheus.
//
// The on-disk format is dae-internal, not Prometheus: the exposition repeats
// every label on every sample, which is wasteful when the identifier is the same
// for millions of samples. Instead one file holds
//
//	#dae-metrics-history v1
//	#schema 3
//	dae_rss_kb
//	dae_active_connections{outbound="us",subtag="ddo",dialer="ddo_us_any_v6",network="tcp4"}
//	dae_traffic_up_bytes
//	#samples
//	1795927744 52652 3 123456789
//	1795927774 52652 4 123459001
//
// i.e. identifiers once, then one line per sample with the values in schema
// order. Identifiers are sorted, so a file's schema is stable for its lifetime:
// when the set of series changes (a dialer or network appears), a NEW file is
// started rather than rewriting the header inside a file. A reader therefore
// never has to remap columns within a file, and a response may carry several
// #schema blocks, one per file.
package metricshistory

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/daeuniverse/dae/common"
	log "github.com/sirupsen/logrus"
)

const (
	formatHeader  = "#dae-metrics-history v1"
	schemaMarker  = "#schema "
	samplesMarker = "#samples"
	fileSuffix    = ".mh"

	// streamReadBuf is the reader size for either history file: one sample line
	// is ~7 bytes per column and the largest realistic schema is a few thousand
	// columns, so 64 KiB covers it with room to spare; a longer line is skipped
	// rather than buffered without limit. Kept small because a pool miss
	// allocates the whole buffer.
	streamReadBuf  = 64 << 10
	streamWriteBuf = 16 << 10

	// fileLimitBytes caps one file. At ~1 KiB per sample this is about 8.7 h,
	// so a one-hour window reads one or two files and a reader never has to
	// scan a huge file to skip past the window.
	fileLimitBytes = 1 << 20

	// A schema change while the current file is still tiny must not leave a
	// pile of one-sample files (right after boot, active-connection series
	// appear as traffic reaches new dialers). Samples are buffered in memory
	// until the file is worth writing, and a schema change remaps the buffer
	// instead of starting a file.
	bufferSamples = 8
	bufferMaxAge  = 2 * time.Minute

	// dirPerm/filePerm for the history directory and its files.
	dirPerm  = 0o750
	filePerm = 0o640
)

// Buffers for one stream request. A 1h window is a ~25 KB response but the
// readers and writers are far larger than the payload, so they are pooled: the
// dashboard polls this on a 64 MiB-goroutine-limit router.
var (
	streamWriterPool = sync.Pool{New: func() any {
		return bufio.NewWriterSize(io.Discard, streamWriteBuf)
	}}
	streamReaderPool = sync.Pool{New: func() any {
		return bufio.NewReaderSize(nil, streamReadBuf)
	}}
)

var (
	formatHeaderBytes  = []byte(formatHeader)
	schemaMarkerBytes  = []byte(schemaMarker)
	samplesMarkerBytes = []byte(samplesMarker)
)

// Recorder samples the metric registry into one file per schema epoch.
type Recorder struct {
	dir          string
	step         time.Duration
	maxBytes     int64
	beforeSample func() // republishes scrape-time gauges

	// dirCache holds the parsed, sorted file list keyed by the directory's
	// mtime: creating or rotating a file bumps it, while the per-request
	// history stream would otherwise re-scan (and re-stat) the whole directory
	// on every poll.
	dirMu    sync.Mutex
	dirMtime time.Time
	dirCache []historyFile

	mu        sync.Mutex
	schema    []string
	pending   []sample
	file      *os.File
	fileBytes int64
	fileStart int64
	// everFlushed reports whether a file was ever written. Only the first file
	// is buffered: at startup series appear one by one as traffic reaches new
	// dialers, and remapping a memory buffer beats creating a pile of tiny
	// files. Later schema changes rotate immediately, so the history never goes
	// silent while it waits for a flush.
	everFlushed bool
	lastAt      time.Time
	closed      bool
	lastWarn    time.Time
	lastErr     error
	buf         []byte
}

type sample struct {
	ts   int64
	vals []int64
}

// New builds a recorder. Empty dir (or a non-positive step) disables it, which
// is how the config expresses "no history".
func New(dir string, step time.Duration, maxSizeMB int) *Recorder {
	r := &Recorder{dir: dir, step: step, maxBytes: int64(maxSizeMB) << 20}
	if r.maxBytes <= 0 {
		r.maxBytes = 10 << 20 // matches the config default (metrics_history_max_size_mb: 10)
	}
	// Apply the budget now: otherwise a lowered limit only takes effect at the next
	// rotation, which can be hours away (one file holds about six hours of samples).
	_ = r.enforceRetentionLocked()
	return r
}

// SetBeforeSample installs the hook run at the start of every sample, used to
// republish gauges that are otherwise only refreshed on a Prometheus scrape
// (the traffic totals). Without it a sample taken between scrapes would record
// stale totals.
func (r *Recorder) SetBeforeSample(fn func()) { r.beforeSample = fn }

// Enabled reports whether the recorder was configured at all.
func (r *Recorder) Enabled() bool {
	return r != nil && r.dir != "" && r.step > 0
}

// LastError reports why the last sample attempt failed, or nil after a successful one.
// An unusable directory (missing, read-only, full) surfaces here.
func (r *Recorder) LastError() error {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.lastErr
}

// Step returns the sampling interval.
func (r *Recorder) Step() time.Duration {
	if r == nil {
		return 0
	}
	return r.step
}

// MaybeSampleNow records a sample when one is due, and does nothing otherwise.
// lead lets a caller that is about to be scraped (the /api/metrics handler)
// pull a sample forward by up to lead, so a scrape always sees a fresh one; the
// ticker then finds nothing to do. Both paths share the same "due" rule, so the
// interval stays regular and no sample is written twice.
func (r *Recorder) MaybeSampleNow(lead time.Duration) {
	if !r.Enabled() {
		return
	}
	if lead < 0 {
		lead = 0
	}
	now := time.Now()

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return
	}
	if !r.lastAt.IsZero() && now.Sub(r.lastAt) < r.step-lead {
		return
	}
	r.lastAt = now
	if err := r.sampleLocked(now); err != nil {
		// 记下最近一次失败, 让 /api/metrics/history 能回一个明确的 503, 而不是
		// 空着 200 (面板会画成"还没有数据", 用户无从知道目录写不进去)。
		r.lastErr = err
		r.warnLocked(now, err)
		return
	}
	r.lastErr = nil
}

// sampleNow records one sample immediately, bypassing the "due" check. Tests use
// it to drive the recorder without waiting for wall-clock steps.
func (r *Recorder) sampleNow(now time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return errors.New("recorder is closed")
	}
	r.lastAt = now
	return r.sampleLocked(now)
}

// Run samples on the configured step until ctx is cancelled.
func (r *Recorder) Run(ctx context.Context) {
	if !r.Enabled() {
		return
	}
	// Tick more often than the step so MaybeSampleNow's "due" check sees a
	// fresh clock; the check itself keeps the interval exact.
	tick := r.step / 4
	if tick < 100*time.Millisecond {
		tick = 100 * time.Millisecond
	}
	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			r.MaybeSampleNow(0)
		}
	}
}

// Close flushes pending samples, stops the recorder, and closes the open file.
func (r *Recorder) Close() error {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil
	}
	r.closed = true
	flushErr := r.flushLocked()
	closeErr := r.closeFileLocked()
	if flushErr != nil {
		return flushErr
	}
	return closeErr
}

// --- sampling ---

func (r *Recorder) sampleLocked(now time.Time) error {
	if r.beforeSample != nil {
		r.beforeSample()
	}
	idents, values := common.Snapshot()
	if len(idents) == 0 {
		return nil
	}

	switch {
	case r.schema == nil:
		r.schema = idents
	case !equalStrings(r.schema, idents):
		// Keep the old schema for the remap: the buffered rows are aligned to it,
		// and reading them with the new one would shift every value to the wrong
		// column.
		old := r.schema
		r.schema = idents
		switch {
		case r.file != nil:
			// One schema per file: close and let the next sample start a new one.
			if err := r.closeFileLocked(); err != nil {
				return err
			}
		case len(r.pending) > 0:
			// Still on the first (buffered) file: remap instead of rotating.
			r.pending = remapValues(old, r.pending, idents)
		}
	}

	s := sample{ts: now.Unix(), vals: values}
	if r.file != nil {
		return r.appendLocked(s)
	}
	if r.everFlushed {
		// A rotation (size or schema change): start the next file at once.
		if err := r.openFileLocked(s.ts); err != nil {
			return err
		}
		return r.appendLocked(s)
	}
	// First file: buffer it, so startup schema churn remaps memory instead of
	// creating one tiny file per newly used dialer.
	r.pending = append(r.pending, s)
	if len(r.pending) < bufferSamples && now.Sub(time.Unix(r.pending[0].ts, 0)) < bufferMaxAge {
		return nil
	}
	return r.flushLocked()
}

func (r *Recorder) flushLocked() error {
	if len(r.pending) == 0 {
		return nil
	}
	if r.file == nil {
		if err := r.openFileLocked(r.pending[0].ts); err != nil {
			return err
		}
	}
	for _, s := range r.pending {
		if err := r.appendLocked(s); err != nil {
			return err
		}
	}
	r.pending = nil
	return nil
}

func (r *Recorder) openFileLocked(start int64) error {
	if err := os.MkdirAll(r.dir, dirPerm); err != nil {
		return err
	}
	path := filepath.Join(r.dir, strconv.FormatInt(start, 10)+fileSuffix)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, filePerm)
	for i := 1; errors.Is(err, os.ErrExist); i++ {
		path = filepath.Join(r.dir, fmt.Sprintf("%d-%d%s", start, i, fileSuffix))
		f, err = os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, filePerm)
	}
	if err != nil {
		return err
	}

	r.file, r.fileStart, r.fileBytes = f, start, 0
	r.everFlushed = true
	r.buf = r.buf[:0]
	r.buf = append(r.buf, formatHeader+"\n"...)
	r.buf = append(r.buf, schemaMarker...)
	r.buf = strconv.AppendInt(r.buf, int64(len(r.schema)), 10)
	r.buf = append(r.buf, '\n')
	for _, id := range r.schema {
		r.buf = append(r.buf, id...)
		r.buf = append(r.buf, '\n')
	}
	r.buf = append(r.buf, samplesMarker+"\n"...)
	if _, err := f.Write(r.buf); err != nil {
		f.Close()
		r.file = nil
		return err
	}
	r.fileBytes = int64(len(r.buf))
	return nil
}

func (r *Recorder) appendLocked(s sample) error {
	if r.file == nil {
		return fmt.Errorf("no history file open")
	}
	r.buf = r.buf[:0]
	r.buf = strconv.AppendInt(r.buf, s.ts, 10)
	for _, v := range s.vals {
		r.buf = append(r.buf, ' ')
		r.buf = strconv.AppendInt(r.buf, v, 10)
	}
	r.buf = append(r.buf, '\n')
	if _, err := r.file.Write(r.buf); err != nil {
		return err
	}
	r.fileBytes += int64(len(r.buf))
	if r.fileBytes >= fileLimitBytes {
		if err := r.closeFileLocked(); err != nil {
			return err
		}
	}
	return nil
}

// closeFileLocked closes the open file and enforces the size budget.
func (r *Recorder) closeFileLocked() error {
	if r.file == nil {
		return nil
	}
	err := r.file.Close()
	r.file = nil
	if rErr := r.enforceRetentionLocked(); rErr != nil && err == nil {
		err = rErr
	}
	return err
}

func (r *Recorder) enforceRetentionLocked() error {
	entries, err := os.ReadDir(r.dir)
	if err != nil {
		return err
	}
	type file struct {
		path string
		ts   int64
		size int64
	}
	files := make([]file, 0, len(entries))
	var total int64
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), fileSuffix) {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		ts, err := strconv.ParseInt(strings.TrimSuffix(e.Name(), fileSuffix), 10, 64)
		if err != nil {
			// "1234-1.mh" variants from a same-second rotation.
			if dash := strings.IndexByte(e.Name(), '-'); dash > 0 {
				ts, err = strconv.ParseInt(e.Name()[:dash], 10, 64)
			}
			if err != nil {
				continue
			}
		}
		files = append(files, file{filepath.Join(r.dir, e.Name()), ts, info.Size()})
		total += info.Size()
	}
	sort.Slice(files, func(i, j int) bool { return files[i].ts < files[j].ts })
	for _, f := range files {
		if total <= r.maxBytes {
			break
		}
		if err := os.Remove(f.path); err != nil {
			continue
		}
		total -= f.size
	}
	return nil
}

func (r *Recorder) warnLocked(now time.Time, err error) {
	// A full or read-only directory must not spam the log every step.
	if now.Sub(r.lastWarn) < time.Minute {
		return
	}
	r.lastWarn = now
	log.Warnf("metrics history: %v", err)
}

// --- reading ---

// Stream writes the recorded samples with a timestamp at or after from, in the
// dae-internal format, keeping only the series whose metric name is in names
// (nil keeps every series). Each file contributes its own #schema block, so the
// output may contain several.
func (r *Recorder) Stream(w io.Writer, from time.Time, names map[string]struct{}) error {
	if r == nil || r.dir == "" {
		return errors.New("metrics history is not configured")
	}
	files, err := r.listHistoryFiles()
	if err != nil {
		return err
	}

	// The file that started just before the window may still contain samples
	// inside it; everything from that file on is a candidate.
	fromUnix := from.Unix()
	start := 0
	for i, f := range files {
		if f.ts <= fromUnix {
			start = i
			continue
		}
		break
	}

	// Samples still buffered in memory are the newest ones; they are not on disk
	// yet, so without them the window would end at the last flush.
	pendingSchema, pending := r.pendingSnapshot()

	bw := streamWriterPool.Get().(*bufio.Writer)
	bw.Reset(w)
	defer func() {
		_ = bw.Flush()
		bw.Reset(io.Discard)
		streamWriterPool.Put(bw)
	}()
	for _, f := range files[start:] {
		if err := streamFile(bw, f.path, fromUnix, names); err != nil {
			return err
		}
	}
	return streamSamples(bw, pendingSchema, pending, fromUnix, names)
}

// pendingSnapshot copies the not-yet-written samples. The schema slice is
// returned as-is: sampleLocked replaces r.schema wholesale and never mutates a
// published one, so the reader cannot observe a torn schema.
func (r *Recorder) pendingSnapshot() ([]string, []sample) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.pending) == 0 || len(r.schema) == 0 {
		return nil, nil
	}
	rows := make([]sample, len(r.pending))
	copy(rows, r.pending)
	return r.schema, rows
}

// streamSamples writes one #schema block for a set of in-memory samples,
// applying the same window and column filters as the on-disk reader.
func streamSamples(w *bufio.Writer, schema []string, rows []sample, fromUnix int64, names map[string]struct{}) error {
	if len(rows) == 0 || len(schema) == 0 {
		return nil
	}
	keep := keepColumnsStrings(schema, names, nil)
	if len(keep) == 0 {
		return nil
	}
	if err := writeBlockHeaderStrings(w, schema, keep); err != nil {
		return err
	}
	var buf []byte
	for _, s := range rows {
		if s.ts < fromUnix {
			continue
		}
		buf = buf[:0]
		buf = strconv.AppendInt(buf, s.ts, 10)
		for _, i := range keep {
			buf = append(buf, ' ')
			if i < len(s.vals) {
				buf = strconv.AppendInt(buf, s.vals[i], 10)
			} else {
				buf = append(buf, '0')
			}
		}
		buf = append(buf, '\n')
		if _, err := w.Write(buf); err != nil {
			return err
		}
	}
	return nil
}

// historyFile is one recorded file, sorted by its start timestamp.
type historyFile struct {
	path string
	ts   int64
}

// listHistoryFiles returns the directory's history files sorted by start time,
// reusing the previous scan while the directory's mtime is unchanged: creating
// or rotating a file bumps it, and appends to existing files do not need a
// re-scan because their contents are read anyway.
func (r *Recorder) listHistoryFiles() ([]historyFile, error) {
	st, err := os.Stat(r.dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	r.dirMu.Lock()
	defer r.dirMu.Unlock()
	if len(r.dirCache) > 0 && r.dirMtime.Equal(st.ModTime()) {
		return r.dirCache, nil
	}
	entries, err := os.ReadDir(r.dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	files := make([]historyFile, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), fileSuffix) {
			continue
		}
		name := strings.TrimSuffix(e.Name(), fileSuffix)
		if dash := strings.IndexByte(name, '-'); dash > 0 {
			name = name[:dash]
		}
		ts, err := strconv.ParseInt(name, 10, 64)
		if err != nil {
			continue
		}
		files = append(files, historyFile{filepath.Join(r.dir, e.Name()), ts})
	}
	sort.Slice(files, func(i, j int) bool { return files[i].ts < files[j].ts })
	r.dirCache, r.dirMtime = files, st.ModTime()
	return files, nil
}

// schemaArena holds one #schema block as bytes plus per-name spans: the names
// must survive the reused reader buffer, and one arena copy beats a string per
// name (a 1h window carries hundreds of names per file).
type schemaArena struct {
	buf   []byte
	spans []span
}

func (a *schemaArena) reset() {
	a.buf = a.buf[:0]
	a.spans = a.spans[:0]
}

func (a *schemaArena) append(b []byte) {
	start := len(a.buf)
	a.buf = append(a.buf, b...)
	a.spans = append(a.spans, span{start, len(a.buf)})
}

// hasName reports whether an identifier's metric name (the part before any
// label block) is selected by names.
func hasName(ident string, names map[string]struct{}) bool {
	if i := strings.IndexByte(ident, '{'); i >= 0 {
		ident = ident[:i]
	}
	_, ok := names[ident]
	return ok
}

// hasNameBytes is hasName over arena bytes. The map lookup uses a zero-copy
// view of the bytes: mapaccess never retains the key, so the string must not
// escape this call.
func hasNameBytes(ident []byte, names map[string]struct{}) bool {
	if i := bytes.IndexByte(ident, '{'); i >= 0 {
		ident = ident[:i]
	}
	if len(ident) == 0 {
		_, ok := names[""]
		return ok
	}
	_, ok := names[unsafe.String(unsafe.SliceData(ident), len(ident))]
	return ok
}

// streamScratch is the per-request working set of streamFile: grown slices are
// returned to the pool and reused by the next history request.
type streamScratch struct {
	schemaBuf   []byte
	schemaSpans []span
	rowBuf      []byte
	spans       []span
	keep        []int
}

var streamScratchPool = sync.Pool{New: func() any { return new(streamScratch) }}

// keepColumns returns the schema indexes a request keeps: all of them when names
// is nil, otherwise the ones whose metric name is selected.
func keepColumns(schema *schemaArena, names map[string]struct{}, keep []int) []int {
	keep = keep[:0]
	for i := range schema.spans {
		id := schema.buf[schema.spans[i].start:schema.spans[i].end]
		if names == nil || hasNameBytes(id, names) {
			keep = append(keep, i)
		}
	}
	return keep
}

// keepColumnsStrings is keepColumns for the in-memory schema, which is already
// a []string: no arena is needed for the buffered block.
func keepColumnsStrings(schema []string, names map[string]struct{}, keep []int) []int {
	keep = keep[:0]
	for i, id := range schema {
		if names == nil || hasName(id, names) {
			keep = append(keep, i)
		}
	}
	return keep
}

// writeBlockHeaderStrings is writeBlockHeader for a []string schema: the names
// are written straight from the strings, without a name+"\n" allocation.
func writeBlockHeaderStrings(w *bufio.Writer, schema []string, keep []int) error {
	if _, err := w.Write(formatHeaderBytes); err != nil {
		return err
	}
	if err := w.WriteByte('\n'); err != nil {
		return err
	}
	if _, err := w.Write(schemaMarkerBytes); err != nil {
		return err
	}
	var n [16]byte
	if _, err := w.Write(strconv.AppendInt(n[:0], int64(len(keep)), 10)); err != nil {
		return err
	}
	if err := w.WriteByte('\n'); err != nil {
		return err
	}
	for _, i := range keep {
		if _, err := w.WriteString(schema[i]); err != nil {
			return err
		}
		if err := w.WriteByte('\n'); err != nil {
			return err
		}
	}
	if _, err := w.Write(samplesMarkerBytes); err != nil {
		return err
	}
	return w.WriteByte('\n')
}

// writeBlockHeader writes one "#schema N" block header followed by the selected
// column names, the framing both the in-memory and the on-disk readers emit.
func writeBlockHeader(w *bufio.Writer, schema *schemaArena, keep []int) error {
	if _, err := w.Write(formatHeaderBytes); err != nil {
		return err
	}
	if err := w.WriteByte('\n'); err != nil {
		return err
	}
	if _, err := w.Write(schemaMarkerBytes); err != nil {
		return err
	}
	var n [16]byte
	if _, err := w.Write(strconv.AppendInt(n[:0], int64(len(keep)), 10)); err != nil {
		return err
	}
	if err := w.WriteByte('\n'); err != nil {
		return err
	}
	for _, i := range keep {
		if _, err := w.Write(schema.buf[schema.spans[i].start:schema.spans[i].end]); err != nil {
			return err
		}
		if err := w.WriteByte('\n'); err != nil {
			return err
		}
	}
	if _, err := w.Write(samplesMarkerBytes); err != nil {
		return err
	}
	return w.WriteByte('\n')
}

// streamFile copies one history file to w, keeping only the columns (and samples)
// the request asked for.
//
// The file is read through a pooled bufio.Reader and each line is parsed in place:
// a 1h window is ~25 KB of output, but a naive read (Scanner.Text copies the line,
// strings.Fields allocates a slice of it) threw away close to a megabyte per
// request. Only the schema names are copied out, because they are kept and compared.
func streamFile(w *bufio.Writer, path string, fromUnix int64, names map[string]struct{}) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	br := streamReaderPool.Get().(*bufio.Reader)
	br.Reset(f)
	defer func() {
		br.Reset(nil)
		streamReaderPool.Put(br)
	}()

	scratch := streamScratchPool.Get().(*streamScratch)
	defer streamScratchPool.Put(scratch)

	var (
		schema  schemaArena
		writing bool
	)
	schema.buf, schema.spans = scratch.schemaBuf[:0], scratch.schemaSpans[:0]
	rowBuf, spans := scratch.rowBuf[:0], scratch.spans[:0]
	keep := scratch.keep[:0]
	defer func() {
		// Keep the grown backing arrays for the next request.
		scratch.schemaBuf, scratch.schemaSpans = schema.buf[:0], schema.spans[:0]
		scratch.rowBuf, scratch.spans = rowBuf[:0], spans[:0]
		scratch.keep = keep[:0]
	}()
	expectSchema := 0
	for {
		line, readErr := br.ReadSlice('\n')
		if readErr == bufio.ErrBufferFull {
			// A single line longer than the reader buffer: not ours to keep.
			for readErr == bufio.ErrBufferFull {
				_, readErr = br.ReadSlice('\n')
			}
			if readErr != nil && readErr != io.EOF {
				return readErr
			}
			continue
		}
		if readErr != nil && readErr != io.EOF {
			return readErr
		}
		// Trim the newline (and a stray CR).
		line = bytes.TrimRight(line, "\r\n")

		switch {
		case expectSchema > 0:
			// The line points into the reused reader buffer, so the name is
			// copied into the arena; spans index it without per-name strings.
			schema.append(line)
			expectSchema--
			if expectSchema > 0 {
				goto nextLine
			}
			// Schema complete: decide which columns this window keeps.
			keep = keepColumns(&schema, names, keep)
			if len(keep) == 0 {
				return nil // nothing from this file is wanted
			}
			writing = true
			if err := writeBlockHeader(w, &schema, keep); err != nil {
				return err
			}
		case bytes.Equal(line, samplesMarkerBytes):
			// Marker line: nothing to do.
		case bytes.HasPrefix(line, schemaMarkerBytes):
			n, err := parseIntBytes(line[len(schemaMarkerBytes):])
			if err != nil || n < 0 {
				return fmt.Errorf("%s: bad schema header %q", path, line)
			}
			schema.reset()
			expectSchema = int(n)
			if n == 0 {
				writing = false
			}
		case len(line) > 0 && line[0] == '#':
			// Comment / format header.
		case !writing:
			// Nothing wanted from this file.
		default:
			ts, ok := parseLeadingTimestamp(line)
			if !ok || ts < fromUnix {
				goto nextLine
			}
			if names == nil {
				if _, err := w.Write(line); err != nil {
					return err
				}
				if err := w.WriteByte('\n'); err != nil {
					return err
				}
				goto nextLine
			}
			rowBuf, spans = appendSampleRow(rowBuf, spans, line, keep)
			if _, err := w.Write(rowBuf); err != nil {
				return err
			}
		}
	nextLine:
		if readErr == io.EOF {
			return nil
		}
	}
}

// parseLeadingTimestamp parses only the first whitespace-delimited token of a
// sample line so out-of-window rows are skipped without tokenizing every column.
func parseLeadingTimestamp(line []byte) (int64, bool) {
	i := 0
	for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
		i++
	}
	start := i
	for i < len(line) && line[i] != ' ' && line[i] != '\t' {
		i++
	}
	if i == start {
		return 0, false
	}
	ts, err := parseIntBytes(line[start:i])
	if err != nil {
		return 0, false
	}
	return ts, true
}

// span is one whitespace-separated field of a sample line.
type span struct{ start, end int }

// appendSampleRow renders "<ts> <kept columns...>" into dst (reused across lines).
// Caller has already validated the leading timestamp via parseLeadingTimestamp.
func appendSampleRow(dst []byte, spans []span, line []byte, keep []int) ([]byte, []span) {
	spans = spans[:0]
	i := 0
	for i < len(line) {
		for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
			i++
		}
		if i >= len(line) {
			break
		}
		start := i
		for i < len(line) && line[i] != ' ' && line[i] != '\t' {
			i++
		}
		spans = append(spans, span{start, i})
	}
	dst = dst[:0]
	dst = append(dst, line[spans[0].start:spans[0].end]...)
	for _, col := range keep {
		dst = append(dst, ' ')
		// Column i lives at field i+1 because field 0 is the timestamp.
		if col+1 < len(spans) {
			dst = append(dst, line[spans[col+1].start:spans[col+1].end]...)
		} else {
			dst = append(dst, '0')
		}
	}
	return append(dst, '\n'), spans
}

// parseIntBytes parses a base-10 non-negative integer without allocating.
func parseIntBytes(b []byte) (int64, error) {
	if len(b) == 0 {
		return 0, fmt.Errorf("empty number")
	}
	var n int64
	for _, c := range b {
		if c < '0' || c > '9' {
			return 0, fmt.Errorf("bad number %q", b)
		}
		n = n*10 + int64(c-'0')
	}
	return n, nil
}

// --- helpers ---

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// remapValues rewrites buffered samples from one schema to another, filling
// columns that did not exist yet with zero: a series only exists once its
// first value has been observed, and every metric here starts at zero.
func remapValues(old []string, rows []sample, next []string) []sample {
	pos := make(map[string]int, len(old))
	for i, id := range old {
		pos[id] = i
	}
	out := make([]sample, len(rows))
	for r, s := range rows {
		vals := make([]int64, len(next))
		for i, id := range next {
			if j, ok := pos[id]; ok && j < len(s.vals) {
				vals[i] = s.vals[j]
			}
		}
		out[r] = sample{ts: s.ts, vals: vals}
	}
	return out
}
