// SPDX-License-Identifier: AGPL-3.0-only

package controlapi

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/daeuniverse/dae/common/consts"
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
	tmp := cfgFile + ".api-validate.dae"
	if err := os.WriteFile(tmp, content, 0640); err != nil {
		return fmt.Errorf("write temp config: %w", err)
	}
	defer os.Remove(tmp)
	return load(tmp)
}

// ReadConfig returns the raw config file.
func (f *FilesImpl) ReadConfig() ([]byte, error) {
	return os.ReadFile(f.cfgPath)
}

// WriteConfig validates, backs up and writes the new config. The config file
// is only replaced after validation passes, so a bad edit can never leave the
// daemon unable to start on next restart.
func (f *FilesImpl) WriteConfig(content []byte) error {
	if f.validate != nil {
		if err := f.validate(content); err != nil {
			return fmt.Errorf("config validation failed: %w", err)
		}
	}
	old, err := os.ReadFile(f.cfgPath)
	if err == nil && len(old) > 0 {
		_ = os.WriteFile(f.cfgPath+".bak", old, 0640)
	}
	tmp := f.cfgPath + ".api.tmp"
	if err := os.WriteFile(tmp, content, 0640); err != nil {
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := os.Rename(tmp, f.cfgPath); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("replace config: %w", err)
	}
	return nil
}

// TailLogStream writes the last n lines of the log file to w as plain text
// with constant memory: pass 1 counts lines (no per-line allocations), the
// file is rewound, and pass 2 skips to the tail and streams the rest. The
// output is one copy of the requested lines -- no intermediate join, no JSON
// escaping -- which matters on the router (GOMEMLIMIT=64MiB) when the panel
// pulls multi-megabyte tails.
func (f *FilesImpl) TailLogStream(w io.Writer, lines int) error {
	file, err := os.Open(f.logPath)
	if err != nil {
		return err
	}
	defer file.Close()

	total := 0
	sc := bufio.NewScanner(file)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		total++
	}
	if err := sc.Err(); err != nil {
		return err
	}
	skip := total - lines
	if skip < 0 {
		skip = 0
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return err
	}
	sc = bufio.NewScanner(file)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	i := 0
	wrote := false
	for sc.Scan() {
		i++
		if i <= skip {
			continue
		}
		if wrote {
			if _, err := w.Write([]byte("\n")); err != nil {
				return err
			}
		}
		if _, err := w.Write(sc.Bytes()); err != nil {
			return err
		}
		wrote = true
	}
	if wrote {
		_, err = w.Write([]byte("\n"))
		return err
	}
	return nil
}

// Scan a bounded tail: at most 20000 lines / 8 MiB, so one events request
// never reads an unbounded file.
const logEventsMaxLines = 20000
const logEventsMaxBytes = 8 << 20

// matchLogLines runs one scan of the bounded events window. from/to select
// a half-open range of match ordinals (0-based, to<=from = no upper bound);
// when w is non-nil the selected lines are streamed to it as-is, when out is
// non-nil they are collected, and when both are nil the pass only counts.
// Filtering runs on the scanner's bytes, so counting never allocates per
// line. The returned total counts every match in the window.
func (f *FilesImpl) matchLogLines(filter LogFilter, from, to int, w io.Writer, out *[]LogEvent) (int, error) {
	file, err := os.Open(f.logPath)
	if err != nil {
		return 0, err
	}
	defer file.Close()

	if st, err := file.Stat(); err == nil && st.Size() > logEventsMaxBytes {
		if _, err := file.Seek(-logEventsMaxBytes, io.SeekEnd); err != nil {
			return 0, err
		}
	}
	var levelRe *regexp.Regexp
	if filter.Level != "" {
		levelRe, err = regexp.Compile(`level=(` + regexp.QuoteMeta(filter.Level) + `)\b`)
		if err != nil {
			return 0, err
		}
	}
	// Lower the query once; per-line matching is allocation-free.
	lowered := []byte(strings.ToLower(filter.Query))

	sc := bufio.NewScanner(file)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	total, idx := 0, 0
	for sc.Scan() {
		idx++
		if idx > logEventsMaxLines {
			break
		}
		line := sc.Bytes()
		if levelRe != nil && !levelRe.Match(line) {
			continue
		}
		if lowered != nil && !containsFoldASCII(line, lowered) {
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
			if _, werr := w.Write([]byte("\n")); werr != nil {
				return total, werr
			}
		case out != nil:
			*out = append(*out, LogEvent{Line: string(line)})
		}
	}
	return total, sc.Err()
}

// containsFoldASCII reports whether b appears in a, treating A-Z as their
// lowercase forms. Allocation-free on the no-match path.
func containsFoldASCII(a, b []byte) bool {
	if len(b) == 0 {
		return true
	}
	n := len(a) - len(b)
	for i := 0; i <= n; i++ {
		ok := true
		for j := 0; j < len(b); j++ {
			ca, cb := a[i+j], b[j]
			if ca >= 'A' && ca <= 'Z' {
				ca += 'a' - 'A'
			}
			if cb >= 'A' && cb <= 'Z' {
				cb += 'a' - 'A'
			}
			if ca != cb {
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

// LogEvents scans the log tail (bounded to keep the request cheap), filters
// by level and substring, and returns one page. total is the number of
// matched lines within the scanned window.
func (f *FilesImpl) LogEvents(filter LogFilter) ([]LogEvent, int, error) {
	total, err := f.matchLogLines(filter, 0, 0, nil, nil)
	if err != nil {
		return nil, 0, err
	}
	start, end := pageWindow(filter, total)
	var out []LogEvent
	if start < end {
		if _, err := f.matchLogLines(filter, start, end, nil, &out); err != nil {
			return nil, 0, err
		}
	}
	return out, total, nil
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

// pageWindow maps a 1-based page onto the half-open match range [start, end).
func pageWindow(filter LogFilter, total int) (int, int) {
	perPage := filter.PerPage
	if perPage <= 0 {
		perPage = 50
	}
	page := filter.Page
	if page < 1 {
		page = 1
	}
	start := (page - 1) * perPage
	if start > total {
		start = total
	}
	end := start + perPage
	if end > total {
		end = total
	}
	return start, end
}

// OpsImpl implements Ops through the same signal + progress-file protocol
// the dae CLI uses (dae reload / dae update-sub / systemctl restart), so the
// API's behaviour matches the commands exactly, including in-flight guards.
type OpsImpl struct {
	// ProgressPath is /var/run/dae.progress by default.
	ProgressPath string
	// SendFunc writes a *Send code and signals the daemon (SIGUSR1 /
	// SIGHUP+code). Provided by cmd glue.
	SendFunc func(ctx context.Context, code byte) error
	// SignalReload / SignalUpdateSubs / SignalUpdateDns / SignalUpdateRouting
	// are the send functions (one per dae update target).
	SignalReload        func(ctx context.Context) error
	SignalUpdateSubs    func(ctx context.Context) error
	SignalUpdateDns     func(ctx context.Context) error
	SignalUpdateRouting func(ctx context.Context) error
	// RestartFunc runs the service restart, detached.
	RestartFunc func(ctx context.Context) error
}

// Reload waits until the reload finishes, mirroring `dae reload`'s loop.
func (o *OpsImpl) Reload(ctx context.Context) error {
	if o.SignalReload == nil {
		return errors.New("reload is not wired")
	}
	if err := o.SignalReload(ctx); err != nil {
		return err
	}
	return waitForDone(o.ProgressPath, ctx, reloadResult)
}

// UpdateDns sends the update-dns signal: it rebuilds the DNS controller,
// clearing its caches, and re-applies the dns config section.
func (o *OpsImpl) UpdateDns(ctx context.Context) error {
	if o.SignalUpdateDns == nil {
		return errors.New("update-dns is not wired")
	}
	if err := o.SignalUpdateDns(ctx); err != nil {
		return err
	}
	return waitForDone(o.ProgressPath, ctx, updateDnsResult)
}

// UpdateRouting sends the update-routing signal: it re-resolves the routing
// ruleset (geoip/geosite providers) without a full reload.
func (o *OpsImpl) UpdateRouting(ctx context.Context) error {
	if o.SignalUpdateRouting == nil {
		return errors.New("update-routing is not wired")
	}
	if err := o.SignalUpdateRouting(ctx); err != nil {
		return err
	}
	return waitForDone(o.ProgressPath, ctx, updateRoutingResult)
}

// UpdateSubs waits until the subscription update finishes.
func (o *OpsImpl) UpdateSubs(ctx context.Context) error {
	if o.SignalUpdateSubs == nil {
		return errors.New("update-sub is not wired")
	}
	if err := o.SignalUpdateSubs(ctx); err != nil {
		return err
	}
	return waitForDone(o.ProgressPath, ctx, updateSubResult)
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
}

// waitForDone polls the progress file until the signalled operation reports
// its own terminal code, mirroring the loop the dae CLI commands run. Another
// operation's result is an error, not success: the daemon dispatches on the
// signal, so seeing the reload's code after signalling update-sub means the
// request never reached the intended handler.
func waitForDone(progressPath string, ctx context.Context, want opResult) error {
	const poll = 200 * time.Millisecond
	deadline := time.Now().Add(60 * time.Second)
	for {
		b, err := os.ReadFile(progressPath)
		if err == nil && len(b) > 0 {
			firstLine, rest, _ := strings.Cut(string(b), "\n")
			if len(firstLine) == 1 {
				code := firstLine[0]
				switch {
				case code == want.done:
					return nil
				case code == want.failed:
					if rest != "" {
						return errors.New(rest)
					}
					return fmt.Errorf("operation failed (code %c)", code)
				case progressCodeNames[code] != "":
					return fmt.Errorf("unexpected result: dae finished %s instead of %s (%q)",
						progressCodeNames[code], progressCodeNames[want.done], rest)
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
