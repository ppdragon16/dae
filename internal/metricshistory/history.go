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
// never has to remap columns within a file.
//
// A response carries ONE #schema block: the sorted union of the requested
// columns across the files in the window. Files in one window usually have
// slightly different schemas, and repeating the whole schema per file made a 1h
// response mostly schema; with the union schema a row fills only the columns
// its file had and leaves the rest empty (an empty field means "no value").
package metricshistory

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/daeuniverse/dae/common"
	log "github.com/daeuniverse/dae/pkg/logger"
)

const (
	formatHeader  = "#dae-metrics-history v1"
	schemaMarker  = "#schema "
	samplesMarker = "#samples"
	// Response header lines that identify the union schema: the full form
	// carries "#schema-hash <hash>" (and the #schema block), the reuse form
	// "#schema-reuse" (the caller already has that schema).
	schemaHashMarker  = "#schema-hash "
	schemaReuseMarker = "#schema-reuse"
	fileSuffix        = ".mh"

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
	// maxPendingSamples caps in-memory pending rows if disk writes fail
	// persistently, preventing unbounded memory growth on routers.
	maxPendingSamples = 4096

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
	// everFlushed reports whether a file was ever written. Only the first file
	// is buffered: at startup series appear one by one as traffic reaches new
	// dialers, and remapping a memory buffer beats creating a pile of tiny
	// files. Later schema changes rotate immediately, so the history never goes
	// silent while it waits for a flush.
	everFlushed bool
	flushSeq    uint64 // bumped whenever flushLocked writes pending samples to disk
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
	if r.dir != "" {
		// Apply the budget now: otherwise a lowered limit only takes effect at the next
		// rotation, which can be hours away (one file holds about six hours of samples).
		_ = r.enforceRetentionLocked()
	}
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
	case !slices.Equal(r.schema, idents):
		// Keep the old schema for the remap: the buffered rows are aligned to it,
		// and reading them with the new one would shift every value to the wrong
		// column. Remap before closing the file so a close error cannot leave
		// r.pending misaligned with r.schema.
		old := r.schema
		r.schema = idents
		if len(r.pending) > 0 {
			r.pending = remapValues(old, r.pending, idents)
		}
		if r.file != nil {
			// One schema per file: close and let the next sample start a new one.
			if err := r.closeFileLocked(); err != nil {
				return err
			}
		}
	}

	s := sample{ts: now.Unix(), vals: values}
	if len(r.pending) == 0 {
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
	}
	// Buffer the first file so startup schema churn remaps in memory, or queue
	// behind pending rows left over from a prior failed flush.
	if len(r.pending) >= maxPendingSamples {
		// Replace the slice wholesale instead of mutating in place so any
		// concurrent pendingSnapshot reader keeps seeing an immutable slice.
		drop := len(r.pending) - maxPendingSamples + 1
		next := make([]sample, len(r.pending)-drop, maxPendingSamples)
		copy(next, r.pending[drop:])
		r.pending = next
	}
	r.pending = append(r.pending, s)
	if !r.everFlushed && len(r.pending) < bufferSamples && now.Sub(time.Unix(r.pending[0].ts, 0)) < bufferMaxAge {
		return nil
	}
	return r.flushLocked()
}

func (r *Recorder) invalidateDirCache() {
	r.dirMu.Lock()
	r.dirMtime = time.Time{}
	r.dirMu.Unlock()
}

func (r *Recorder) flushLocked() error {
	if len(r.pending) == 0 {
		return nil
	}
	flushed := 0
	for _, s := range r.pending {
		var err error
		if r.file == nil {
			err = r.openFileLocked(s.ts)
		}
		if err == nil {
			err = r.appendLocked(s)
		}
		if err != nil {
			if flushed > 0 {
				rem := make([]sample, len(r.pending)-flushed)
				copy(rem, r.pending[flushed:])
				r.pending = rem
				r.flushSeq++
			}
			return err
		}
		flushed++
	}
	r.pending = nil
	r.flushSeq++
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
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	r.file, r.fileBytes = f, int64(len(r.buf))
	r.everFlushed = true
	r.invalidateDirCache()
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

func parseHistoryFileName(name string) (ts int64, seq int64, ok bool) {
	if !strings.HasSuffix(name, fileSuffix) {
		return 0, 0, false
	}
	base := strings.TrimSuffix(name, fileSuffix)
	if dash := strings.IndexByte(base, '-'); dash > 0 {
		var err error
		if ts, err = strconv.ParseInt(base[:dash], 10, 64); err != nil {
			return 0, 0, false
		}
		if seq, err = strconv.ParseInt(base[dash+1:], 10, 64); err != nil || seq < 0 {
			return 0, 0, false
		}
		return ts, seq, true
	}
	ts, err := strconv.ParseInt(base, 10, 64)
	if err != nil {
		return 0, 0, false
	}
	return ts, 0, true
}

func (r *Recorder) enforceRetentionLocked() error {
	entries, err := os.ReadDir(r.dir)
	if err != nil {
		return err
	}
	type file struct {
		path string
		ts   int64
		seq  int64
		size int64
	}
	files := make([]file, 0, len(entries))
	var total int64
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		ts, seq, ok := parseHistoryFileName(e.Name())
		if !ok {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		files = append(files, file{filepath.Join(r.dir, e.Name()), ts, seq, info.Size()})
		total += info.Size()
	}
	slices.SortFunc(files, func(a, b file) int {
		return cmp.Or(cmp.Compare(a.ts, b.ts), cmp.Compare(a.seq, b.seq))
	})
	removedAny := false
	for _, f := range files {
		if total <= r.maxBytes {
			break
		}
		if err := os.Remove(f.path); err != nil {
			continue
		}
		removedAny = true
		total -= f.size
	}
	if removedAny {
		r.invalidateDirCache()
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
// (nil keeps every series). The response carries one #schema block — the sorted
// union of the requested columns across the window — and a row fills only the
// columns its file had, leaving the rest empty. The files in a window usually
// have slightly different schemas, so repeating the schema per file used to be
// most of the payload.
//
// schemaHint is the schema hash the caller already has (from an earlier
// response). When it matches this response's union schema the ident lines are
// omitted and the header says "#schema-reuse" instead; otherwise the header
// carries the new hash as "#schema-hash <hex>". A hint is only ever sent by
// clients that know the format, so a request without one always gets the full
// schema block (and older parsers never see the new lines).
func (r *Recorder) Stream(w io.Writer, from time.Time, names map[string]struct{}, schemaHint string) error {
	if r == nil || r.dir == "" {
		return errors.New("metrics history is not configured")
	}
	// Snapshot buffered samples BEFORE listing disk files so a concurrent
	// flushLocked cannot fall in the gap between listHistoryFiles and
	// pendingSnapshot. If a flush actually occurred during listHistoryFiles
	// (flushSeq advanced), re-snapshot and re-list so the flushed samples are
	// read from disk once with neither drops nor duplicates.
	pendingSchema, pending, flushSeq := r.pendingSnapshot()
	files, err := r.listHistoryFiles()
	if err != nil {
		return err
	}
	if len(pending) > 0 {
		if pSchema2, p2, seq2 := r.pendingSnapshot(); seq2 != flushSeq {
			pendingSchema, pending = pSchema2, p2
			files, err = r.listHistoryFiles()
			if err != nil {
				return err
			}
		}
	}

	// The file that started just before the window may still contain samples
	// inside it; everything from that file on is a candidate.
	fromUnix := from.Unix()
	start := 0
	for i, f := range files {
		if f.ts < fromUnix {
			start = i
			continue
		}
		break
	}

	us, err := collectUnion(files[start:], pendingSchema, pending, fromUnix, names)
	if err != nil {
		return err
	}
	if len(us.spans) == 0 {
		us.buf, us.spans = us.buf[:0], us.spans[:0]
		unionScratchPool.Put(us)
		return nil
	}
	unionHash(us)
	reuse := schemaHint != "" && hashMatches(us.hash, schemaHint)

	bw := streamWriterPool.Get().(*bufio.Writer)
	bw.Reset(w)
	defer func() {
		bw.Reset(io.Discard)
		streamWriterPool.Put(bw)
	}()
	err = writeUnionHeader(bw, us, reuse)
	if err == nil {
		for _, f := range files[start:] {
			if err = streamFileUnion(bw, f.path, fromUnix, names, us); err != nil {
				break
			}
		}
	}
	if err == nil {
		err = streamSamplesUnion(bw, pendingSchema, pending, fromUnix, names, us)
	}
	if err == nil {
		err = bw.Flush()
	}
	us.buf, us.spans = us.buf[:0], us.spans[:0]
	unionScratchPool.Put(us)
	return err
}

// pendingSnapshot returns the not-yet-written samples without copying: the
// recorder never mutates a row once it is buffered (a schema change remaps into
// a new slice, a flush only drops r.pending), so the reader can hold the slice
// after the lock is released. The schema slice is returned as-is for the same
// reason: sampleLocked replaces r.schema wholesale.
func (r *Recorder) pendingSnapshot() ([]string, []sample, uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.pending) == 0 || len(r.schema) == 0 {
		return nil, nil, r.flushSeq
	}
	return r.schema, r.pending, r.flushSeq
}

// streamSamplesUnion writes the buffered (not yet on disk) samples remapped
// onto the union schema, the same shape streamFileUnion emits.
func streamSamplesUnion(w *bufio.Writer, schema []string, rows []sample, fromUnix int64, names map[string]struct{}, us *unionScratch) error {
	if len(rows) == 0 || len(schema) == 0 {
		return nil
	}
	scratch := streamScratchPool.Get().(*streamScratch)
	defer streamScratchPool.Put(scratch)
	src := resetNegOne(scratch.src, len(us.spans))
	defer func() { scratch.src = src[:0] }()
	last := -1
	for col, id := range schema {
		if names != nil && !hasName(id, names) {
			continue
		}
		u, ok := unionFind(us, unsafe.Slice(unsafe.StringData(id), len(id)))
		if !ok {
			continue
		}
		src[u] = int32(col)
		if u > last {
			last = u
		}
	}
	if last < 0 {
		return nil
	}
	buf := scratch.rowBuf[:0]
	defer func() { scratch.rowBuf = buf[:0] }()
	for _, s := range rows {
		if s.ts < fromUnix {
			continue
		}
		buf = buf[:0]
		buf = strconv.AppendInt(buf, s.ts, 10)
		for u := 0; u <= last; u++ {
			buf = append(buf, ' ')
			c := src[u]
			if c < 0 {
				continue
			}
			if int(c) < len(s.vals) {
				buf = strconv.AppendInt(buf, s.vals[c], 10)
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

// historyFile is one recorded file, sorted by its start timestamp and sequence.
type historyFile struct {
	path string
	ts   int64
	seq  int64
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
	// The scan time is recorded even for an empty directory (the first flush has
	// not happened yet), so an empty list is cached too instead of re-scanning
	// on every poll.
	if !r.dirMtime.IsZero() && r.dirMtime.Equal(st.ModTime()) {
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
		if e.IsDir() {
			continue
		}
		ts, seq, ok := parseHistoryFileName(e.Name())
		if !ok {
			continue
		}
		files = append(files, historyFile{filepath.Join(r.dir, e.Name()), ts, seq})
	}
	slices.SortFunc(files, func(a, b historyFile) int {
		return cmp.Or(cmp.Compare(a.ts, b.ts), cmp.Compare(a.seq, b.seq))
	})
	r.dirCache, r.dirMtime = files, st.ModTime()
	return files, nil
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
	_, ok := names[unsafeString(ident)]
	return ok
}

// streamScratch is the per-request working set of streamFileUnion: the row
// buffer, its field spans and the union-column mapping, reused across files.
type streamScratch struct {
	rowBuf []byte
	spans  []span
	src    []int32 // union column -> file column (-1 = this file has no such column)
}

var streamScratchPool = sync.Pool{New: func() any { return new(streamScratch) }}

// unsafeString is a zero-copy view of b for map lookups. A map lookup does not
// retain the key, so the view does not escape the call (creating new entries
// from it must copy the bytes first).
func unsafeString(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	return unsafe.String(unsafe.SliceData(b), len(b))
}

// unionScratch is the union schema of one response: the identifier bytes in
// one arena plus their spans, kept in sorted (byte) order — the same order the
// recorder writes a file's schema in. Pooled and reused, so building the
// response schema allocates nothing.
type unionScratch struct {
	buf   []byte
	spans []span
	hash  [16]byte // FNV-1a over the identifiers (in sorted order, newline-terminated)
	num   [16]byte // scratch for the decimal column count
}

var unionScratchPool = sync.Pool{New: func() any { return new(unionScratch) }}

// unionFind binary-searches the sorted union for id and reports its column
// position. id may be a zero-copy view of a reader buffer: only the comparison
// reads it.
func unionFind(us *unionScratch, id []byte) (int, bool) {
	lo, hi := 0, len(us.spans)
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		sp := us.spans[mid]
		switch c := bytes.Compare(us.buf[sp.start:sp.end], id); {
		case c < 0:
			lo = mid + 1
		case c > 0:
			hi = mid
		default:
			return mid, true
		}
	}
	return lo, false
}

// unionAdd inserts id into the sorted union unless it is already there; the
// bytes are copied into the arena only for a new identifier.
func unionAdd(us *unionScratch, id []byte) {
	i, ok := unionFind(us, id)
	if ok {
		return
	}
	start := len(us.buf)
	us.buf = append(us.buf, id...)
	us.spans = append(us.spans, span{})
	copy(us.spans[i+1:], us.spans[i:])
	us.spans[i] = span{start, len(us.buf)}
}

// collectUnion builds the one schema a response carries: the sorted union of
// the requested identifiers across the files in the window and the buffered
// samples. Only the file headers are read (the cheap first pass).
func collectUnion(files []historyFile, pendingSchema []string, pending []sample, fromUnix int64, names map[string]struct{}) (*unionScratch, error) {
	us := unionScratchPool.Get().(*unionScratch)
	us.buf, us.spans = us.buf[:0], us.spans[:0]
	for _, f := range files {
		if err := addFileSchema(us, f.path, names); err != nil {
			us.buf, us.spans = us.buf[:0], us.spans[:0]
			unionScratchPool.Put(us)
			return nil, err
		}
	}
	hasPending := false
	for _, s := range pending {
		if s.ts >= fromUnix {
			hasPending = true
			break
		}
	}
	if hasPending {
		for _, id := range pendingSchema {
			if names != nil && !hasName(id, names) {
				continue
			}
			unionAdd(us, unsafe.Slice(unsafe.StringData(id), len(id)))
		}
	}
	return us, nil
}

// readLineSkipLong reads one newline-delimited line from br without allocating.
// Lines exceeding the reader's buffer are discarded and skipped.
func readLineSkipLong(br *bufio.Reader) (line []byte, eof bool, err error) {
	for {
		line, readErr := br.ReadSlice('\n')
		if readErr == bufio.ErrBufferFull {
			for readErr == bufio.ErrBufferFull {
				_, readErr = br.ReadSlice('\n')
			}
			if readErr != nil && readErr != io.EOF {
				return nil, false, readErr
			}
			if readErr == io.EOF {
				return nil, true, nil
			}
			continue
		}
		if readErr != nil && readErr != io.EOF {
			return nil, false, readErr
		}
		return bytes.TrimRight(line, "\r\n"), readErr == io.EOF, nil
	}
}

func resetNegOne(src []int32, n int) []int32 {
	if cap(src) < n {
		src = make([]int32, n)
	} else {
		src = src[:n]
	}
	for i := range src {
		src[i] = -1
	}
	return src
}

// addFileSchema reads one history file's schema and adds its requested
// identifiers to the union, then stops: the samples are not read. It is the
// cheap first pass that builds the union schema before any rows are written.
func addFileSchema(us *unionScratch, path string, names map[string]struct{}) error {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	defer f.Close()

	br := streamReaderPool.Get().(*bufio.Reader)
	br.Reset(f)
	defer func() {
		br.Reset(nil)
		streamReaderPool.Put(br)
	}()
	expect := 0
	for {
		line, eof, readErr := readLineSkipLong(br)
		if readErr != nil {
			return readErr
		}
		if eof && len(line) == 0 {
			return nil
		}
		switch {
		case expect > 0:
			if names == nil || hasNameBytes(line, names) {
				unionAdd(us, line)
			}
			expect--
			if expect == 0 {
				return nil
			}
		case bytes.HasPrefix(line, schemaMarkerBytes):
			n, perr := parseIntBytes(line[len(schemaMarkerBytes):])
			if perr != nil || n < 0 {
				return fmt.Errorf("%s: bad schema header %q", path, line)
			}
			expect = int(n)
			if n == 0 {
				return nil
			}
		case bytes.Equal(line, samplesMarkerBytes):
			return nil
		}
		if eof {
			return nil
		}
	}
}

// unionHash fills us.hash with the schema hash: FNV-1a over the union
// identifiers (in their sorted order, newline-terminated) as 16 lowercase hex
// characters. It is deterministic, so the same union schema always has the same
// hash and a client can hand it back to skip the ident lines. The hash lives in
// the pooled scratch so writing it to the response does not allocate.
func unionHash(us *unionScratch) {
	const (
		offset64 = 14695981039346656037
		prime64  = 1099511628211
	)
	h := uint64(offset64)
	for _, sp := range us.spans {
		for _, c := range us.buf[sp.start:sp.end] {
			h ^= uint64(c)
			h *= prime64
		}
		h ^= '\n'
		h *= prime64
	}
	const digits = "0123456789abcdef"
	for i := range 16 {
		us.hash[15-i] = digits[h&0xf]
		h >>= 4
	}
}

// hashMatches reports whether s is the 16-character hex form of hash. It
// compares bytes instead of building a string from the array: taking the
// array's address for a string view makes it escape to the heap.
func hashMatches(hash [16]byte, s string) bool {
	if len(s) != len(hash) {
		return false
	}
	for i := range len(hash) {
		if s[i] != hash[i] {
			return false
		}
	}
	return true
}

// writeUnionHeader writes the response header. The full form carries the schema
// hash and the #schema block (the union columns); the reuse form — sent only
// when the caller's schemaHint matched — omits the ident lines and says
// "#schema-reuse". Both end with the #samples marker.
func writeUnionHeader(w *bufio.Writer, us *unionScratch, reuse bool) error {
	if _, err := w.Write(formatHeaderBytes); err != nil {
		return err
	}
	if err := w.WriteByte('\n'); err != nil {
		return err
	}
	if reuse {
		if _, err := w.WriteString(schemaReuseMarker); err != nil {
			return err
		}
		if err := w.WriteByte('\n'); err != nil {
			return err
		}
		if _, err := w.Write(samplesMarkerBytes); err != nil {
			return err
		}
		return w.WriteByte('\n')
	}
	if _, err := w.WriteString(schemaHashMarker); err != nil {
		return err
	}
	// The array lives in the pooled scratch, so its slice does not escape.
	if _, err := w.Write(us.hash[:]); err != nil {
		return err
	}
	if err := w.WriteByte('\n'); err != nil {
		return err
	}
	if _, err := w.Write(schemaMarkerBytes); err != nil {
		return err
	}
	if _, err := w.Write(strconv.AppendInt(us.num[:0], int64(len(us.spans)), 10)); err != nil {
		return err
	}
	if err := w.WriteByte('\n'); err != nil {
		return err
	}
	for _, sp := range us.spans {
		if _, err := w.Write(us.buf[sp.start:sp.end]); err != nil {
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

// streamFileUnion copies one history file's rows, remapped onto the union
// schema: every union column this file has gets its value, the others stay
// empty. Rows before fromUnix are skipped.
func streamFileUnion(w *bufio.Writer, path string, fromUnix int64, names map[string]struct{}, us *unionScratch) error {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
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

	src := resetNegOne(scratch.src, len(us.spans))
	rowBuf, spans := scratch.rowBuf[:0], scratch.spans[:0]
	defer func() {
		scratch.rowBuf, scratch.spans = rowBuf[:0], spans[:0]
		scratch.src = src[:0]
	}()

	var (
		writing bool
		last    = -1 // highest union column this file has (trailing trim)
		col     = -1 // file column being read
		expect  = 0
	)
	for {
		line, eof, readErr := readLineSkipLong(br)
		if readErr != nil {
			return readErr
		}
		if eof && len(line) == 0 {
			return nil
		}

		switch {
		case expect > 0:
			// A schema line: map this file column onto its union column.
			col++
			if names == nil || hasNameBytes(line, names) {
				if u, ok := unionFind(us, line); ok {
					src[u] = int32(col)
					if u > last {
						last = u
					}
				}
			}
			expect--
			if expect > 0 {
				goto nextLine
			}
			if last < 0 {
				return nil // nothing from this file is wanted
			}
			writing = true
		case bytes.Equal(line, samplesMarkerBytes):
			// Marker line: nothing to do.
		case bytes.HasPrefix(line, schemaMarkerBytes):
			n, err := parseIntBytes(line[len(schemaMarkerBytes):])
			if err != nil || n < 0 {
				return fmt.Errorf("%s: bad schema header %q", path, line)
			}
			for i := range src {
				src[i] = -1
			}
			col, last, writing = -1, -1, false
			expect = int(n)
		case len(line) > 0 && line[0] == '#':
			// Comment / format header.
		case !writing:
			// Nothing wanted from this file.
		default:
			ts, ok := parseLeadingTimestamp(line)
			if !ok || ts < fromUnix {
				goto nextLine
			}
			rowBuf, spans = appendUnionRow(rowBuf, spans, line, src, last)
			if _, err := w.Write(rowBuf); err != nil {
				return err
			}
		}
	nextLine:
		if eof {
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

// appendUnionRow renders "<ts> <union columns...>" into dst (reused across
// lines). Columns this file does not have are left empty; the line stops at the
// last column the file has. An empty field parses as "no value" on the reader
// side, so the response keeps the contract of a value per column.
func appendUnionRow(dst []byte, spans []span, line []byte, src []int32, last int) ([]byte, []span) {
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
	for u := 0; u <= last; u++ {
		dst = append(dst, ' ')
		c := src[u]
		if c < 0 {
			continue
		}
		if col := int(c) + 1; col < len(spans) {
			dst = append(dst, line[spans[col].start:spans[col].end]...)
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
