// SPDX-License-Identifier: AGPL-3.0-only

package controlapi

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/pkg/config_parser"
)

// LogEvent is one log line classified for the activity dashboard.
type LogEvent struct {
	Line string `json:"line"`
}

// LogFilter selects log lines for the events endpoint.
type LogFilter struct {
	Query   string // lowercase substring match
	Level   string // "info"|"warning"|"error"|"debug"|"trace"; "" = all
	Page    int
	PerPage int
}

// FilesImpl serves the real config file and log file. It validates config
// writes through the provided validator (the same decode+patch pipeline the
// daemon uses) and keeps a .bak of the previous content.
type FilesImpl struct {
	cfgPath  string
	logPath  string
	validate func(content []byte) error

	// writeMu serializes config writes and fragment validation/rollback so
	// concurrent PUTs cannot clobber each other or roll back the wrong version.
	writeMu sync.Mutex

	// includeCache caches the entry file's include patterns keyed by the
	// entry's mtime+size: listing the editable files is a polled operation,
	// and re-parsing the whole entry config for it is the expensive part.
	incMu       sync.Mutex
	incMtime    time.Time
	incSize     int64
	incPatterns []string
	incCachedOk bool
}

// NewFilesImpl builds a Files implementation. validate may be nil (writes
// then only back up, never verify).
func NewFilesImpl(cfgPath, logPath string, validate func([]byte) error) *FilesImpl {
	return &FilesImpl{cfgPath: cfgPath, logPath: logPath, validate: validate}
}

func (f *FilesImpl) ConfigPath() string { return f.cfgPath }
func (f *FilesImpl) LogPath() string    { return f.logPath }

// ValidateConfigContent validates proposed config content with the daemon's own
// load pipeline: the content is written to a temp file next to the real config
// and handed to load. Two details matter.
//
// The temp name must keep the .dae suffix: dae's config merger rejects any
// other entry name ("must has suffix .dae"), so a name like
// config.dae.api-validate rejects *every* input and the API can never save a
// config. The temp file also has to live in the config's directory, because
// relative `include` entries are resolved against the entry file's directory
// and checked to stay inside it.
func ValidateConfigContent(cfgFile string, content []byte, load func(path string) error) error {
	if load == nil {
		return nil
	}
	// CreateTemp: a fixed name lets two concurrent PUTs validate each other's
	// content (one write overwrites the file the other is about to load).
	dir := filepath.Dir(cfgFile)
	f, err := os.CreateTemp(dir, "*.dae")
	if err != nil {
		return fmt.Errorf("write temp config: %w", err)
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(content); err != nil {
		f.Close()
		return fmt.Errorf("write temp config: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("write temp config: %w", err)
	}
	return load(f.Name())
}

// configFileMode preserves stricter permissions on an existing config file
// (such as 0600) while clamping to at most 0640 so the loader never refuses
// group-writable or world-readable files.
func configFileMode(path string) os.FileMode {
	const maxMode = os.FileMode(0640)
	fi, err := os.Stat(path)
	if err != nil {
		return maxMode
	}
	perm := fi.Mode().Perm() & maxMode
	if perm == 0 {
		return maxMode
	}
	return perm
}

// WriteConfig validates, backs up and writes the entry config. The file is only
// replaced after validation passes, so a bad edit can never leave the daemon
// unable to start on next restart.
func (f *FilesImpl) WriteConfig(content []byte) error {
	f.writeMu.Lock()
	defer f.writeMu.Unlock()
	return f.writeConfigLocked(content)
}

func (f *FilesImpl) writeConfigLocked(content []byte) error {
	if f.validate != nil {
		if err := f.validate(content); err != nil {
			return fmt.Errorf("config validation failed: %w", err)
		}
	}
	mode := configFileMode(f.cfgPath)
	old, err := os.ReadFile(f.cfgPath)
	if err == nil && len(old) > 0 {
		_ = f.installConfigFile(f.cfgPath+".bak", old, mode)
	}
	if err := f.installConfigFile(f.cfgPath, content, mode); err != nil {
		return err
	}
	f.incMu.Lock()
	f.incCachedOk = false
	f.incMu.Unlock()
	return nil
}

// Log scanning runs over the whole file per request (twice for the paginated
// view), so the scanner's buffer is borrowed from a pool and the newline write is
// shared: a page fetch used to leave ~650 KB of garbage for a 2 MB log.
var (
	newlineBytes = []byte("\n")
	logBufPool   = sync.Pool{New: func() any {
		b := make([]byte, 0, 32<<10)
		return &b
	}}
	logPageBufPool = sync.Pool{New: func() any {
		return new(bytes.Buffer)
	}}
)

// newLogScanner builds a scanner over r that borrows its buffer from the pool;
// the returned func gives it back. A line longer than the borrowed buffer still
// works (the scanner grows up to the 1 MiB limit, and that grown buffer is simply
// dropped instead of being returned).
func newLogScanner(r io.Reader) (*bufio.Scanner, func()) {
	p := logBufPool.Get().(*[]byte)
	sc := bufio.NewScanner(r)
	sc.Buffer((*p)[:0], 1<<20)
	return sc, func() { logBufPool.Put(p) }
}

// LogFileSize returns the current size of the daemon log, used by the streaming
// tail to detect new bytes and rotation (a size smaller than the reader's offset
// means the file was rotated or truncated).
func (f *FilesImpl) LogFileSize() (int64, error) {
	st, err := os.Stat(f.logPath)
	if err != nil {
		return 0, err
	}
	return st.Size(), nil
}

// LogReadFrom reads up to max bytes of the daemon log starting at offset.
func (f *FilesImpl) LogReadFrom(offset, max int64) ([]byte, error) {
	file, err := os.Open(f.logPath)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	if _, err := file.Seek(offset, io.SeekStart); err != nil {
		return nil, err
	}
	buf := make([]byte, max)
	n, err := io.ReadFull(file, buf)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return nil, err
	}
	return buf[:n], nil
}

// TailLogStream writes the last n lines of the log file to w as plain text
// with constant memory: it scans backwards from EOF in pooled 32 KiB chunks to
// locate the n-th newline, then streams from that offset via io.CopyBuffer.
func (f *FilesImpl) TailLogStream(w io.Writer, lines int) error {
	if lines <= 0 {
		return nil
	}
	file, err := os.Open(f.logPath)
	if err != nil {
		return err
	}
	defer file.Close()

	st, err := file.Stat()
	if err != nil {
		return err
	}
	size := st.Size()
	if size == 0 {
		return nil
	}

	bp := logBufPool.Get().(*[]byte)
	buf := (*bp)[:cap(*bp)]
	defer logBufPool.Put(bp)

	var last [1]byte
	if _, err := file.ReadAt(last[:], size-1); err != nil {
		return err
	}
	hasTrailingNL := last[0] == '\n'

	// Start searching before any trailing newline so the final line terminator
	// does not count as an extra empty line.
	pos := size
	if hasTrailingNL {
		pos--
	}
	start := int64(0)
	found := 0
	for pos > 0 && found < lines {
		from := pos - int64(len(buf))
		if from < 0 {
			from = 0
		}
		n := int(pos - from)
		if _, err := file.ReadAt(buf[:n], from); err != nil {
			return err
		}
		sub := buf[:n]
		for len(sub) > 0 {
			i := bytes.LastIndexByte(sub, '\n')
			if i < 0 {
				break
			}
			found++
			if found == lines {
				start = from + int64(i) + 1
				break
			}
			sub = sub[:i]
		}
		pos = from
	}

	if _, err := file.Seek(start, io.SeekStart); err != nil {
		return err
	}
	if _, err := io.CopyBuffer(w, io.LimitReader(file, size-start), buf); err != nil {
		return err
	}
	if !hasTrailingNL && size > start {
		_, err = w.Write(newlineBytes)
		return err
	}
	return nil
}

// Scan a bounded tail: at most 20000 lines / 8 MiB, so one events request
// never reads an unbounded file.
const logEventsMaxLines = 20000
const logEventsMaxBytes = 8 << 20

// LineMatcher decides whether one raw log line passes a LogFilter. Build it
// once per request: the query is lowered and the level needle prepared a single
// time. Both the paged endpoint and the streaming follow use it, so "what
// matches" has exactly one definition.
type LineMatcher struct {
	levelNeedle   []byte // "level=" + filter.Level
	levelEndsWord bool   // whether levelNeedle ends on a \w byte
	lowered       []byte // strings.ToLower(filter.Query)
}

func isWordByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

// NewLineMatcher compiles a filter into a reusable per-line predicate.
func NewLineMatcher(filter LogFilter) *LineMatcher {
	m := &LineMatcher{}
	if filter.Level != "" {
		needle := make([]byte, len("level=")+len(filter.Level))
		copy(needle, "level=")
		copy(needle[len("level="):], filter.Level)
		m.levelNeedle = needle
		m.levelEndsWord = isWordByte(needle[len(needle)-1])
	}
	if filter.Query != "" {
		m.lowered = []byte(strings.ToLower(filter.Query))
	}
	return m
}

// Match reports whether line passes the filter.
func (m *LineMatcher) Match(line []byte) bool {
	if m == nil {
		return true
	}
	if len(m.levelNeedle) > 0 {
		rem := line
		matched := false
		for {
			idx := bytes.Index(rem, m.levelNeedle)
			if idx < 0 {
				break
			}
			end := idx + len(m.levelNeedle)
			nextIsWord := end < len(rem) && isWordByte(rem[end])
			if m.levelEndsWord != nextIsWord {
				matched = true
				break
			}
			rem = rem[idx+1:]
		}
		if !matched {
			return false
		}
	}
	if m.lowered != nil && !containsFoldASCIILower(line, m.lowered) {
		return false
	}
	return true
}

// completeTailLen returns how many bytes from start to EOF make up whole lines.
// A log whose last line has not been terminated yet counts up to the previous
// newline, so readers never see a half-written record.
func completeTailLen(file *os.File, size, start int64, buf []byte) int64 {
	if size <= start {
		return 0
	}
	// Fast path: the file ends with a newline.
	var last [1]byte
	if _, err := file.ReadAt(last[:], size-1); err == nil && last[0] == '\n' {
		return size - start
	}
	// Walk backwards for the last newline (at most a line's worth of bytes).
	chunk := int64(len(buf))
	if chunk > 4096 {
		chunk = 4096
	}
	end := size - 1
	for end >= start {
		from := end - chunk + 1
		if from < start {
			from = start
		}
		n := end - from + 1
		if _, err := file.ReadAt(buf[:n], from); err != nil {
			return 0
		}
		if i := bytes.LastIndexByte(buf[:n], '\n'); i >= 0 {
			return from + int64(i) + 1 - start
		}
		end = from - 1
	}
	return 0
}

// logEventsWindow finds the byte range [start, start+limit) covering the
// newest at most maxLines complete lines within the last maxBytes of file.
// When the byte budget starts mid-line (floor > 0 and byte floor-1 != '\n'),
// the leading partial line is skipped so callers never see a truncated head.
func logEventsWindow(file *os.File, size, maxBytes int64, maxLines int) (start, limit int64) {
	if size <= 0 || maxLines <= 0 || maxBytes <= 0 {
		return 0, 0
	}
	floor := int64(0)
	if size > maxBytes {
		floor = size - maxBytes
	}

	bp := logBufPool.Get().(*[]byte)
	buf := (*bp)[:cap(*bp)]
	defer logBufPool.Put(bp)

	tailLen := completeTailLen(file, size, floor, buf)
	if tailLen <= 0 {
		return floor, 0
	}
	endOffset := floor + tailLen // exclusive; byte at endOffset-1 is '\n'

	chunk := int64(len(buf))
	newlines := 0
	earliestNL := int64(-1)
	pos := endOffset
	for pos > floor {
		from := pos - chunk
		if from < floor {
			from = floor
		}
		n := int(pos - from)
		if _, err := file.ReadAt(buf[:n], from); err != nil {
			return floor, 0
		}
		sub := buf[:n]
		for len(sub) > 0 {
			i := bytes.LastIndexByte(sub, '\n')
			if i < 0 {
				break
			}
			newlines++
			nlOff := from + int64(i)
			earliestNL = nlOff
			if newlines > maxLines {
				start = nlOff + 1
				return start, endOffset - start
			}
			sub = sub[:i]
		}
		pos = from
	}
	start = floor
	if floor > 0 {
		var prev [1]byte
		if _, err := file.ReadAt(prev[:], floor-1); err == nil && prev[0] != '\n' {
			// floor landed inside a line; skip past its terminating newline.
			if earliestNL < 0 || earliestNL+1 >= endOffset {
				return endOffset, 0
			}
			start = earliestNL + 1
		}
	}
	return start, endOffset - start
}

func (f *FilesImpl) matchLogLines(filter LogFilter, from, to int, w io.Writer, out *[]LogEvent) (int, error) {
	file, err := os.Open(f.logPath)
	if err != nil {
		return 0, err
	}
	defer file.Close()

	// Scan the newest bounded tail (at most logEventsMaxLines complete lines
	// within the last logEventsMaxBytes), excluding any partial head or tail line.
	var reader io.Reader = file
	if st, err := file.Stat(); err == nil {
		start, limit := logEventsWindow(file, st.Size(), logEventsMaxBytes, logEventsMaxLines)
		if start > 0 {
			if _, err := file.Seek(start, io.SeekStart); err != nil {
				return 0, err
			}
		}
		reader = io.LimitReader(file, limit)
	}
	matcher := NewLineMatcher(filter)

	sc, release := newLogScanner(reader)
	defer release()
	total, idx := 0, 0
	for sc.Scan() {
		idx++
		if idx > logEventsMaxLines {
			break
		}
		line := sc.Bytes()
		if !matcher.Match(line) {
			continue
		}
		total++
		if total <= from || (to > from && total > to) {
			continue // outside the requested page
		}
		switch {
		case w != nil:
			// Stream mode: write the matching line as-is (no allocations).
			if _, werr := w.Write(line); werr != nil {
				return total, werr
			}
			if _, werr := w.Write(newlineBytes); werr != nil {
				return total, werr
			}
		case out != nil:
			*out = append(*out, LogEvent{Line: string(line)})
		}
	}
	return total, sc.Err()
}

// containsFoldASCIILower reports whether pre-lowercased needle b appears in a,
// treating A-Z in a as lowercase. Uses a first-byte fast skip (SIMD IndexByte
// for non-letters) and avoids redundant lowercasing of b.
func containsFoldASCIILower(a, b []byte) bool {
	blen := len(b)
	if blen == 0 {
		return true
	}
	if len(a) < blen {
		return false
	}
	b0 := b[0]
	limit := len(a) - blen
	if b0 < 'a' || b0 > 'z' {
		for i := 0; i <= limit; {
			off := bytes.IndexByte(a[i:limit+1], b0)
			if off < 0 {
				return false
			}
			i += off
			ok := true
			for j := 1; j < blen; j++ {
				ca := a[i+j]
				if ca >= 'A' && ca <= 'Z' {
					ca += 'a' - 'A'
				}
				if ca != b[j] {
					ok = false
					break
				}
			}
			if ok {
				return true
			}
			i++
		}
		return false
	}
	b0Upper := b0 - ('a' - 'A')
	for i := 0; i <= limit; i++ {
		c := a[i]
		if c != b0 && c != b0Upper {
			continue
		}
		ok := true
		for j := 1; j < blen; j++ {
			ca := a[i+j]
			if ca >= 'A' && ca <= 'Z' {
				ca += 'a' - 'A'
			}
			if ca != b[j] {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

// pageRange computes the unclamped [start, end) match ordinal range for filter.
func pageRange(filter LogFilter) (int, int) {
	perPage := filter.PerPage
	if perPage <= 0 {
		perPage = 50
	}
	page := filter.Page
	if page < 1 {
		page = 1
	}
	start := (page - 1) * perPage
	return start, start + perPage
}

// LogEvents scans the log tail once, filters by level and substring, and
// returns the requested page together with the total match count in the window.
func (f *FilesImpl) LogEvents(filter LogFilter) ([]LogEvent, int, error) {
	start, end := pageRange(filter)
	var out []LogEvent
	total, err := f.matchLogLines(filter, start, end, nil, &out)
	if err != nil {
		return nil, 0, err
	}
	return out, total, nil
}

// LogEventsPageSinglePass counts all matching lines in the bounded window while
// buffering the requested page into dst in a single file scan.
func (f *FilesImpl) LogEventsPageSinglePass(filter LogFilter, dst *bytes.Buffer) (int, error) {
	start, end := pageRange(filter)
	return f.matchLogLines(filter, start, end, dst, nil)
}

// LogEventsCount returns the number of matching lines in the bounded window
// without allocating per line. Callers use it to send pagination headers
// before streaming the body.
func (f *FilesImpl) LogEventsCount(filter LogFilter) (int, error) {
	return f.matchLogLines(filter, 0, 0, nil, nil)
}

// LogEventsPage streams the requested page of matching lines as raw text
// with constant memory (no per-line allocations, no intermediate slices).
// It must be called after the response headers are written.
func (f *FilesImpl) LogEventsPage(w io.Writer, filter LogFilter, total int) error {
	start, end := pageWindow(filter, total)
	if start >= end {
		return nil
	}
	_, err := f.matchLogLines(filter, start, end, w, nil)
	return err
}

// pageWindow maps a 1-based page onto the clamped half-open match range [start, end).
func pageWindow(filter LogFilter, total int) (int, int) {
	start, end := pageRange(filter)
	return min(start, total), min(end, total)
}

// OpsImpl implements Ops through the same signal + progress-file protocol
// the dae CLI uses (dae reload / dae update-sub / systemctl restart), so the
// API's behaviour matches the commands exactly, including in-flight guards.
type OpsImpl struct {
	// opMu serializes operations: they share one progress file, so two
	// concurrent ops would overwrite each other's codes and waitForDone could
	// observe the other's terminal state.
	opMu sync.Mutex
	// ProgressPath is /var/run/dae.progress by default.
	ProgressPath string
	// SignalReload / SignalUpdateSubs / SignalUpdateDns / SignalUpdateRouting
	// are the send functions (one per dae update target).
	SignalReload        func(ctx context.Context) error
	SignalUpdateSubs    func(ctx context.Context) error
	SignalUpdateDns     func(ctx context.Context) error
	SignalUpdateRouting func(ctx context.Context) error
	SignalUpdateGlobal  func(ctx context.Context) error
	SignalUpdateApi     func(ctx context.Context) error
	SignalUpdateSmart   func(ctx context.Context) error
	// RestartFunc runs the service restart, detached.
	RestartFunc func(ctx context.Context) error
}

// runSignalOp serializes one signal-based operation and waits for its own
// terminal progress code. name is used only in the "not wired" error.
func (o *OpsImpl) runSignalOp(ctx context.Context, name string, send func(context.Context) error, wants ...opResult) error {
	o.opMu.Lock()
	defer o.opMu.Unlock()
	if send == nil {
		return fmt.Errorf("%s is not wired", name)
	}
	if err := send(ctx); err != nil {
		return err
	}
	return waitForDone(o.ProgressPath, ctx, wants...)
}

// Reload waits until the reload finishes, mirroring `dae reload`'s loop.
func (o *OpsImpl) Reload(ctx context.Context) error {
	return o.runSignalOp(ctx, "reload", o.SignalReload, reloadResult)
}

// UpdateDns sends the update-dns signal: it rebuilds the DNS controller,
// clearing its caches, and re-applies the dns config section.
func (o *OpsImpl) UpdateDns(ctx context.Context) error {
	return o.runSignalOp(ctx, "update-dns", o.SignalUpdateDns, updateDnsResult)
}

// UpdateRouting sends the update-routing signal: it re-resolves the routing
// ruleset (geoip/geosite providers) without a full reload.
func (o *OpsImpl) UpdateRouting(ctx context.Context) error {
	return o.runSignalOp(ctx, "update-routing", o.SignalUpdateRouting, updateRoutingResult)
}

// UpdateGlobal sends the update-global signal: it re-applies the hot-updatable
// subset of the global config section.
func (o *OpsImpl) UpdateGlobal(ctx context.Context) error {
	return o.runSignalOp(ctx, "update-global", o.SignalUpdateGlobal, updateGlobalResult)
}

// UpdateSmart compares the config file with the live config and applies the
// changed hot-updatable sections; an unsupported change makes the daemon fall
// back to a full reload, whose terminal code is also accepted here.
func (o *OpsImpl) UpdateSmart(ctx context.Context) error {
	return o.runSignalOp(ctx, "update-smart", o.SignalUpdateSmart, updateSmartResult, reloadResult)
}

// UpdateApi sends the update-api signal. Applying api settings restarts the
// control API server, so this returns after the signal is sent instead of
// waiting for a terminal code; validation happens in the signal function.
func (o *OpsImpl) UpdateApi(ctx context.Context) error {
	o.opMu.Lock()
	defer o.opMu.Unlock()
	if o.SignalUpdateApi == nil {
		return fmt.Errorf("update-api is not wired")
	}
	return o.SignalUpdateApi(ctx)
}

// UpdateSubs waits until the subscription update finishes.
func (o *OpsImpl) UpdateSubs(ctx context.Context) error {
	return o.runSignalOp(ctx, "update-sub", o.SignalUpdateSubs, updateSubResult)
}

// Restart fires the detached restart.
func (o *OpsImpl) Restart(ctx context.Context) error {
	if o.RestartFunc == nil {
		return errors.New("restart is not wired")
	}
	return o.RestartFunc(ctx)
}

// opResult names the two terminal progress-file codes an operation reports.
// Waiting for its own pair is what keeps a wrong signal from looking like
// success: a reload result must never satisfy an update-sub wait.
type opResult struct{ done, failed byte }

var (
	reloadResult        = opResult{consts.ReloadDone, consts.ReloadError}
	updateSubResult     = opResult{consts.UpdateSubDone, consts.UpdateSubError}
	updateDnsResult     = opResult{consts.UpdateDnsDone, consts.UpdateDnsError}
	updateRoutingResult = opResult{consts.UpdateRoutingDone, consts.UpdateRoutingError}
	updateGlobalResult  = opResult{consts.UpdateGlobalDone, consts.UpdateGlobalError}
	updateSmartResult   = opResult{consts.UpdateSmartDone, consts.UpdateSmartError}
)

// progressCodeNames maps every terminal code to the operation that writes it.
var progressCodeNames = map[byte]string{
	consts.ReloadDone:         "reload",
	consts.ReloadError:        "reload",
	consts.UpdateSubDone:      "update-sub",
	consts.UpdateSubError:     "update-sub",
	consts.UpdateDnsDone:      "update-dns",
	consts.UpdateDnsError:     "update-dns",
	consts.UpdateRoutingDone:  "update-routing",
	consts.UpdateRoutingError: "update-routing",
	consts.UpdateGlobalDone:   "update-global",
	consts.UpdateGlobalError:  "update-global",
	consts.UpdateApiDone:      "update-api",
	consts.UpdateApiError:     "update-api",
	consts.UpdateSmartDone:    "update-smart",
	consts.UpdateSmartError:   "update-smart",
	consts.DieDone:            "die",
	consts.DieError:           "die",
}

// waitForDone polls the progress file until the signalled operation reports
// its own terminal code, mirroring the loop the dae CLI commands run. Another
// operation's result is an error, not success: the daemon dispatches on the
// signal, so seeing the reload's code after signalling update-sub means the
// request never reached the intended handler.
func waitForDone(progressPath string, ctx context.Context, wants ...opResult) error {
	if len(wants) == 0 {
		return errors.New("no expected operation result")
	}
	const poll = 200 * time.Millisecond
	deadline := time.Now().Add(60 * time.Second)
	for {
		b, err := os.ReadFile(progressPath)
		if err == nil && len(b) > 0 {
			firstLine, rest, _ := strings.Cut(string(b), "\n")
			if len(firstLine) == 1 {
				code := firstLine[0]
				for _, want := range wants {
					if code == want.done {
						return nil
					}
					if code == want.failed {
						if rest != "" {
							return errors.New(rest)
						}
						return fmt.Errorf("operation failed (code %c)", code)
					}
				}
				if progressCodeNames[code] != "" {
					return fmt.Errorf("unexpected result: dae finished %s instead of %s (%q)",
						progressCodeNames[code], progressCodeNames[wants[0].done], rest)
				}
			}
		}
		if time.Now().After(deadline) {
			return errors.New("timed out waiting for the operation to finish")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(poll):
		}
	}
}

// ConfigFile is one file the config panel can edit: the entry config plus every
// .dae file its include globs resolve to (dae's split-config layout), and any
// other .dae sitting in those include directories.
type ConfigFile struct {
	// Name is relative to the entry config's directory, slash separated, e.g.
	// "config.dae" or "config.d/dns.dae". It is the identifier used by the API.
	Name string `json:"name"`
	// Kind is "entry" for the file passed to `dae run -c`, "include" for a file
	// the entry includes, "dir" for a .dae found in an include directory that no
	// glob currently matches.
	Kind string `json:"kind"`
	// Included reports whether a merge of the entry file actually loads it.
	Included  bool  `json:"included"`
	Size      int64 `json:"size"`
	ModUnixMs int64 `json:"mod_unix_ms"`
}

// includePatterns returns the glob patterns the entry file's include sections
// name. Relative patterns are resolved against the entry's directory, exactly
// like dae's config merger does.
func (f *FilesImpl) includePatterns() []string {
	st, statErr := os.Stat(f.cfgPath)
	f.incMu.Lock()
	defer f.incMu.Unlock()
	if f.incCachedOk && statErr == nil && f.incMtime.Equal(st.ModTime()) && f.incSize == st.Size() {
		return f.incPatterns
	}
	b, err := os.ReadFile(f.cfgPath)
	if err != nil {
		return nil
	}
	sections, err := config_parser.Parse(string(b))
	if err != nil {
		return nil
	}
	dir := filepath.Dir(f.cfgPath)
	var out []string
	for _, sec := range sections {
		if sec.Name != "include" {
			continue
		}
		for _, item := range sec.Items {
			p, ok := item.Value.(*config_parser.Param)
			if !ok || item.Type != config_parser.ItemType_Param {
				continue
			}
			out = append(out, filepath.Join(dir, p.Val))
		}
	}
	if statErr == nil {
		f.incMtime, f.incSize, f.incPatterns, f.incCachedOk = st.ModTime(), st.Size(), out, true
	}
	return out
}

// ConfigFiles lists what the panel can edit, entry first. It is the authority
// for ReadConfigFile/WriteConfigFile: a name that is not listed is rejected, so
// the API can never read or write an arbitrary path.
func (f *FilesImpl) ConfigFiles() ([]ConfigFile, error) {
	dir := filepath.Dir(f.cfgPath)
	entryName := filepath.Base(f.cfgPath)

	type state struct {
		kind     string
		included bool
	}
	seen := map[string]*state{entryName: {kind: "entry", included: true}}
	order := []string{}

	add := func(path, kind string, included bool) {
		rel, err := filepath.Rel(dir, path)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return // outside the entry directory: not ours to expose
		}
		rel = filepath.ToSlash(rel)
		if cur, ok := seen[rel]; ok {
			cur.included = cur.included || included
			return
		}
		seen[rel] = &state{kind: kind, included: included}
		order = append(order, rel)
	}

	patterns := f.includePatterns()
	// Pass 1: record every included match across all patterns first so a file
	// matched by a later glob in the same directory is never misclassified as
	// kind="dir" by an earlier glob's directory scan.
	seenDirs := make(map[string]struct{}, len(patterns))
	var globDirs []string
	for _, pattern := range patterns {
		matches, err := filepath.Glob(pattern)
		if err != nil {
			continue
		}
		for _, m := range matches {
			if !strings.HasSuffix(m, ".dae") {
				continue
			}
			if fi, err := os.Stat(m); err != nil || fi.IsDir() {
				continue
			}
			add(m, "include", true)
		}
		globDir := filepath.Dir(pattern)
		if _, ok := seenDirs[globDir]; !ok {
			seenDirs[globDir] = struct{}{}
			globDirs = append(globDirs, globDir)
		}
	}
	// Pass 2: surface any remaining .dae files in those include directories
	// (or conventional config.d/conf.d when no include patterns exist).
	if len(patterns) == 0 {
		globDirs = []string{filepath.Join(dir, "config.d"), filepath.Join(dir, "conf.d")}
	}
	for _, globDir := range globDirs {
		entries, err := os.ReadDir(globDir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".dae") {
				continue
			}
			add(filepath.Join(globDir, e.Name()), "dir", false)
		}
	}

	out := make([]ConfigFile, 0, len(order)+1)
	appendOne := func(rel string) {
		path := filepath.Join(dir, filepath.FromSlash(rel))
		fi, err := os.Stat(path)
		if err != nil {
			return
		}
		st := seen[rel]
		out = append(out, ConfigFile{
			Name:      rel,
			Kind:      st.kind,
			Included:  st.included,
			Size:      fi.Size(),
			ModUnixMs: fi.ModTime().UnixMilli(),
		})
	}
	appendOne(entryName)
	for _, rel := range order {
		appendOne(rel)
	}
	return out, nil
}

// resolveConfigFile maps an API name onto a real path, refusing anything that is
// not currently listed (which also covers traversal and absolute paths).
func (f *FilesImpl) resolveConfigFile(name string) (string, ConfigFile, error) {
	files, err := f.ConfigFiles()
	if err != nil {
		return "", ConfigFile{}, err
	}
	want := filepath.ToSlash(strings.TrimSpace(name))
	for _, cf := range files {
		if cf.Name == want {
			return filepath.Join(filepath.Dir(f.cfgPath), filepath.FromSlash(cf.Name)), cf, nil
		}
	}
	return "", ConfigFile{}, fmt.Errorf("unknown config file %q", name)
}

// ReadConfigFile returns the content of one listed config file.
func (f *FilesImpl) ReadConfigFile(name string) ([]byte, error) {
	path, _, err := f.resolveConfigFile(name)
	if err != nil {
		return nil, err
	}
	return os.ReadFile(path)
}

// ErrConfigConflict is returned by WriteConfigFileCAS when the file on disk
// no longer matches the caller's expected SHA-256 digest.
var ErrConfigConflict = errors.New("config file changed on disk; reload and retry")

func configContentSHA256(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// WriteConfigFile saves one listed config file. An include file cannot be
// validated on its own (a fragment has no global section), so the candidate is
// installed first and the entry config is then re-validated as a whole: the
// merger sees the new fragment and any error rolls the file back. The previous
// content is also kept next to it as .bak.
func (f *FilesImpl) WriteConfigFile(name string, content []byte) error {
	return f.WriteConfigFileCAS(name, content, "")
}

// WriteConfigFileCAS saves one listed config file only if its current on-disk
// SHA-256 matches expectSHA256 (when non-empty). Both the check and write run
// under writeMu so concurrent saves cannot clobber each other.
func (f *FilesImpl) WriteConfigFileCAS(name string, content []byte, expectSHA256 string) error {
	f.writeMu.Lock()
	defer f.writeMu.Unlock()
	return f.writeConfigFileLocked(name, content, expectSHA256)
}

func (f *FilesImpl) writeConfigFileLocked(name string, content []byte, expectSHA256 string) error {
	path, cf, err := f.resolveConfigFile(name)
	if err != nil {
		return err
	}
	if expectSHA256 != "" {
		cur, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if !strings.EqualFold(configContentSHA256(cur), expectSHA256) {
			return ErrConfigConflict
		}
	}
	if cf.Kind == "entry" {
		return f.writeConfigLocked(content) // validation + backup + atomic replace
	}

	old, readErr := os.ReadFile(path)
	mode := configFileMode(path)
	if err := f.installConfigFile(path, content, mode); err != nil {
		return err
	}
	if f.validate != nil {
		entryContent, err := os.ReadFile(f.cfgPath)
		if err != nil {
			if readErr == nil {
				_ = f.installConfigFile(path, old, mode)
			}
			return fmt.Errorf("read entry config for validation: %w", err)
		}
		if verr := f.validate(entryContent); verr != nil {
			// Roll back so a bad fragment cannot break the next reload.
			if readErr == nil {
				_ = f.installConfigFile(path, old, mode)
			}
			return fmt.Errorf("config validation failed: %w", verr)
		}
	}
	if readErr == nil && len(old) > 0 {
		_ = f.installConfigFile(path+".bak", old, mode)
	}
	return nil
}

// uniqueFileMatch tracks included file matches without heap allocation on
// 0- or 1-match paths; extra is allocated only on a second (ambiguous) match.
type uniqueFileMatch struct {
	first string
	extra []string
}

func (m *uniqueFileMatch) add(name string) {
	if m.first == "" {
		m.first = name
		return
	}
	if m.extra == nil {
		m.extra = []string{m.first, name}
	} else {
		m.extra = append(m.extra, name)
	}
}

// findConfigBlockFile locates the unique included editable config file for
// section (and optionally child inside section) in a single pass with zero
// string copies. When fallbackToSection is true and no included file defines
// child inside section, it falls back to the unique included file defining
// section.
func (f *FilesImpl) findConfigBlockFile(section, child string, fallbackToSection bool) (name string, err error) {
	files, err := f.ConfigFiles()
	if err != nil {
		return "", err
	}
	cfgDir := filepath.Dir(f.cfgPath)
	var childMatch, secMatch uniqueFileMatch
	for _, cf := range files {
		if !cf.Included {
			continue
		}
		b, err := os.ReadFile(filepath.Join(cfgDir, filepath.FromSlash(cf.Name)))
		if err != nil {
			continue
		}
		text := unsafe.String(unsafe.SliceData(b), len(b))
		_, _, _, _, hasSection, hasChild, err := findSectionChild(text, section, child)
		if err != nil {
			continue
		}
		if hasChild {
			childMatch.add(cf.Name)
		} else if fallbackToSection && hasSection && childMatch.first == "" {
			secMatch.add(cf.Name)
		}
	}
	if child != "" {
		switch {
		case len(childMatch.extra) > 0:
			if !fallbackToSection {
				return "", fmt.Errorf("%s %q is defined in several config files: %v", section, child, childMatch.extra)
			}
			return "", fmt.Errorf("config block %q is defined in several files: %v", section+"."+child, childMatch.extra)
		case childMatch.first != "":
			return childMatch.first, nil
		case !fallbackToSection:
			return "", fmt.Errorf("%s %q is not defined in any config file", section, child)
		}
	}
	switch {
	case len(secMatch.extra) > 0:
		return "", fmt.Errorf("config section %q is defined in several files: %v", section, secMatch.extra)
	case secMatch.first != "":
		return secMatch.first, nil
	default:
		return "", fmt.Errorf("config section %q is not defined in any file", section)
	}
}

// FindSectionFilePreferChild locates the unique included config file defining
// child inside section (e.g. dns.static in split configs), falling back to the
// unique included file defining section when no file defines child.
func (f *FilesImpl) FindSectionFilePreferChild(section, child string) (name string, err error) {
	return f.findConfigBlockFile(section, child, true)
}

// FindGroupFile locates the one editable config file that defines a group.
func (f *FilesImpl) FindGroupFile(group string) (name string, err error) {
	return f.findConfigBlockFile("group", group, false)
}

// PatchConfigFile applies edit to the content of one editable file and saves it
// through the normal validated path (backup, atomic replace, rollback on a
// config that no longer parses). The file is re-read first so a concurrent
// change is never clobbered by a stale buffer.
func (f *FilesImpl) PatchConfigFile(name string, edit func(content string) (string, error)) error {
	f.writeMu.Lock()
	defer f.writeMu.Unlock()

	old, err := f.ReadConfigFile(name)
	if err != nil {
		return err
	}
	patched, err := edit(string(old))
	if err != nil {
		return err
	}
	if patched == string(old) {
		return nil
	}
	return f.writeConfigFileLocked(name, []byte(patched), "")
}

// installConfigFile atomically replaces path: a temp file in the same directory,
// then a rename. mode is the permission the file must end up with.
func (f *FilesImpl) installConfigFile(path string, content []byte, mode os.FileMode) error {
	tmpFile, err := os.CreateTemp(filepath.Dir(path), "*.api.tmp")
	if err != nil {
		return fmt.Errorf("write temp file: %w", err)
	}
	tmp := tmpFile.Name()
	if _, err := tmpFile.Write(content); err != nil {
		tmpFile.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := os.Chmod(tmp, mode); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("replace config file: %w", err)
	}
	return nil
}
