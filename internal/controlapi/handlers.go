// SPDX-License-Identifier: AGPL-3.0-only

package controlapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/daeuniverse/dae/common"
	bufpool "github.com/daeuniverse/outbound/pool"
	logrus "github.com/sirupsen/logrus"
)

// route is one API endpoint. The table is the single source of truth: register()
// mounts it and /api/status advertises it, so the two cannot drift apart (they
// had: the advertised list was missing several write endpoints).
type route struct {
	method  string
	pattern string // without the method, e.g. "/api/status"
	// guard answers 503 when the dependency this endpoint needs is missing.
	guard   func(http.HandlerFunc) http.HandlerFunc
	handler http.HandlerFunc
}

// apiRoutes lists the endpoints behind auth(), grouped by the page they serve.
func (s *Server) apiRoutes() []route {
	return []route{
		// Discovery / status
		{"GET", "/api/status", nil, s.handleStatus},

		// Config & lifecycle (dae_conf.html)
		{"GET", "/api/config/files", s.guardFiles, s.handleConfigFiles},
		{"GET", "/api/config/file", s.guardFiles, s.handleConfigFileGet},
		{"PUT", "/api/config/file", s.guardFiles, s.handleConfigFilePut},
		{"POST", "/api/config/reload", s.guardOps, s.handleReload},
		// No target: `dae update` (smart diff update). One endpoint per dae target:
		// `dae update sub|dns|routing|global|api`.
		{"POST", "/api/config/update", s.guardOps, s.handleConfigUpdateSmart},
		{"POST", "/api/config/update/{target}", s.guardOps, s.handleConfigUpdate},
		{"POST", "/api/system/restart", s.guardOps, s.handleRestart},

		// Redirects (dae_redir.html)
		{"GET", "/api/redirects", s.guardPlane, s.handleRedirectsGet},
		{"PUT", "/api/redirects/{outbound}", s.guardPlane, s.handleRedirectPut},

		// Priorities (dae_pri.html)
		{"GET", "/api/dialers", s.guardPlane, s.handleDialersGet},
		{"PUT", "/api/dialers", s.guardPlane, s.handleDialerPut},
		// Retired dialers (read-only): wrappers no live group selects any more
		// but which still drain established connections / UDP endpoints.
		{"GET", "/api/dialers/retired", s.guardPlane, s.handleRetiredDialersGet},

		// Logs (dae.log / dae_log.html); ?stream=1 follows in both cases
		{"GET", "/api/log/raw", s.guardFiles, s.handleLogRaw},
		{"GET", "/api/log/events", s.guardFiles, s.handleLogEvents},

		// Diagnostics
		{"GET", "/api/lookup/{ip}", s.guardPlane, s.handleLookup},
		// Routing explanation for the connection panel: same matcher the dial
		// path uses, evaluated in userspace with no side effects.
		{"POST", "/api/explain", s.guardPlane, s.handleExplain},
		{"GET", "/api/static", s.guardPlane, s.handleStaticList},
		{"GET", "/api/static/{name}", s.guardPlane, s.handleStaticGet},
		{"PUT", "/api/static/{name}", s.guardPlane, s.handleStaticPut},
		{"DELETE", "/api/static/{name}", s.guardPlane, s.handleStaticDelete},
		{"GET", "/api/buffer", s.guardPlane, s.handleBuffer},
		{"GET", "/api/traffic", s.guardPlane, s.handleTraffic},
		// Per-second overview payload: connection count, traffic rate, memory
		// and RTT samples (the overview polls this every second; cumulative
		// totals and the check latency come from /api/metrics every 30s).
		{"GET", "/api/realtime", s.guardPlane, s.handleRealtime},
		// Native same-origin Prometheus output: no separate listener and no port
		// config, token-checked like every other /api route.
		{"GET", "/api/metrics", nil, s.handleMetrics},
		// Metrics history: the internal time series, not Prometheus format.
		{"GET", "/api/metrics/history", nil, s.handleMetricsHistory},
		// DNS top domains: eTLD+1 counts per hourly slot, ranked over a window.
		{"GET", "/api/dns", nil, s.handleDNS},
		// Address -> client name for the log/connection panels: needs the
		// host's lease and neighbour tables, not the plane, so guardFiles.
		{"GET", "/api/clients", s.guardFiles, s.handlerClients},
		{"GET", "/api/connections", s.guardPlane, s.handleConnections},
		{"DELETE", "/api/connections", s.guardPlane, s.handleConnectionsDelete},
		{"DELETE", "/api/connections/{id}", s.guardPlane, s.handleConnectionClose},
	}
}

// authRoutes are mounted on the outer mux: login is the request that earns the
// credential, so it cannot sit behind auth().
func (s *Server) authRoutes() []route {
	return []route{
		{"POST", "/api/auth/login", nil, s.handleAuthLogin},
		{"POST", "/api/auth/logout", nil, s.handleAuthLogout},
	}
}

// mount registers the routes on mux, applying each guard.
func mount(mux *http.ServeMux, routes []route) {
	for _, rt := range routes {
		h := rt.handler
		if rt.guard != nil {
			h = rt.guard(h)
		}
		mux.HandleFunc(rt.method+" "+rt.pattern, h)
	}
}

// apiEndpoints lists the advertised endpoints as "METHOD /path", the form a
// client can copy into curl.
func (s *Server) apiEndpoints() []string {
	routes := append(s.apiRoutes(), s.authRoutes()...)
	out := make([]string, 0, len(routes))
	for _, rt := range routes {
		out = append(out, rt.method+" "+rt.pattern)
	}
	return out
}

// guardWired answers 503 when a dependency is not wired into the API, so the
// handler itself can assume everything it needs is present. The check runs per
// request (not at registration) so a Server that is wired after construction
// still works.
func guardWired(ok func() bool, code, msg string, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !ok() {
			writeErr(w, http.StatusServiceUnavailable, code, msg)
			return
		}
		h(w, r)
	}
}

func (s *Server) guardPlane(h http.HandlerFunc) http.HandlerFunc {
	return guardWired(func() bool { return s.currentPlane() != nil },
		"plane_unavailable", "control plane is not wired into the API", h)
}

func (s *Server) requirePlane(w http.ResponseWriter) Plane {
	p := s.currentPlane()
	if p == nil {
		writeErr(w, http.StatusServiceUnavailable, "plane_unavailable", "control plane is not wired into the API")
	}
	return p
}

func (s *Server) guardOps(h http.HandlerFunc) http.HandlerFunc {
	return guardWired(func() bool { return s.ops != nil },
		"ops_unavailable", "lifecycle operations are not wired into the API", h)
}

func (s *Server) guardFiles(h http.HandlerFunc) http.HandlerFunc {
	return guardWired(func() bool { return s.files != nil },
		"files_unavailable", "file access is not wired into the API", h)
}

// ---- status ----

// statusResponse is a typed body: the map it replaced allocated on every poll
// (1/s with a dashboard open) and boxed each value.
type statusResponse struct {
	Service   string   `json:"service"`
	Endpoints []string `json:"endpoints"`
	StartedAt int64    `json:"started_at,omitempty"`
	UptimeS   int64    `json:"uptime_s,omitempty"`
	// LogLevel is the daemon's global.log_level; LogEventsBlocked says whether it
	// is above info, i.e. /api/log/events has nothing to show. The dashboard uses
	// the latter to mark its log entry instead of letting it fail.
	LogLevel         string `json:"log_level,omitempty"`
	LogEventsBlocked bool   `json:"log_events_blocked,omitempty"`
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	body := statusResponse{Service: "dae-control-api", Endpoints: s.endpoints}
	// Uptime lets a dashboard write "since <start>" next to a cumulative total
	// (traffic, the per-group pie) without guessing.
	if !s.cfg.StartedAt.IsZero() {
		body.StartedAt = s.cfg.StartedAt.Unix()
		body.UptimeS = int64(time.Since(s.cfg.StartedAt).Seconds())
	}
	body.LogLevel = s.currentLogLevel()
	body.LogEventsBlocked, _ = s.logEventsBlocked()
	writeJSON(w, http.StatusOK, body)
}

// ---- config & lifecycle ----

// persistStaticEntry writes one entry into dns.static of the config file.
func (s *Server) persistStaticEntry(name string, entry StaticEntry, expect *StaticEntry) (*PersistResult, error) {
	if s.files == nil {
		return nil, fmt.Errorf("config files are not available")
	}
	fileName, _, err := s.files.FindSectionFile("dns")
	if err != nil {
		return nil, err
	}
	if err := s.files.PatchConfigFile(fileName, func(text string) (string, error) {
		return PatchStaticEntry(text, name, entry, expect)
	}); err != nil {
		return nil, err
	}
	return &PersistResult{File: fileName}, nil
}

// PersistResult describes where a persisted change landed.
type PersistResult struct {
	File            string `json:"file"`
	Line            int    `json:"line,omitempty"`
	DialersOnLine   int    `json:"dialers_on_line,omitempty"`
	FilterLineCount int    `json:"filter_line_count,omitempty"`
}

// persistRedirect rewrites the group's `redirect:` value in its config file.
// The file is located among the editable ones (entry + include fragments) and
// validated as a whole before it is replaced.
func (s *Server) persistRedirect(outbound, target string, expect *string) (*PersistResult, error) {
	if s.files == nil {
		return nil, fmt.Errorf("config files are not available")
	}
	name, _, err := s.files.FindGroupFile(outbound)
	if err != nil {
		return nil, err
	}
	err = s.files.PatchConfigFile(name, func(text string) (string, error) {
		return PatchRedirect(text, outbound, target, expect)
	})
	if err != nil {
		return nil, err
	}
	return &PersistResult{File: name}, nil
}

// persistPriority rewrites the [priority: ...] annotation of the filter line
// that owns the dialer. One line can cover several dialers; the result reports
// how many, so the panel can say so.
func (s *Server) persistPriority(plane Plane, outbound, dialerName, subtag, spec string, expect *string) (*PersistResult, error) {
	if s.files == nil {
		return nil, fmt.Errorf("config files are not available")
	}
	lineIndex, onLine, _, err := plane.ResolvePriorityOwner(outbound, dialerName, subtag)
	if err != nil {
		return nil, err
	}
	name, content, err := s.files.FindGroupFile(outbound)
	if err != nil {
		return nil, err
	}
	if n, err := FilterLineCount(string(content), outbound); err == nil && lineIndex >= n {
		return nil, fmt.Errorf("config now has %d filter lines for %q; refusing to patch line %d (reload and retry)", n, outbound, lineIndex)
	}
	// The index is only meaningful if the line still holds what the daemon
	// parsed: an edit that inserted or rewrote a filter line would otherwise
	// receive the annotation that belongs to another dialer.
	if expected, ok := plane.FilterLineText(outbound, lineIndex); ok {
		actual, err := FilterLineValue(string(content), outbound, lineIndex)
		if err != nil {
			return nil, err
		}
		if NormalizeFilterLine(actual) != NormalizeFilterLine(expected) {
			return nil, &ConflictError{Area: "filter line", Current: actual, Expected: expected}
		}
	}
	if err := s.files.PatchConfigFile(name, func(text string) (string, error) {
		return PatchPriority(text, outbound, lineIndex, spec, expect)
	}); err != nil {
		return nil, err
	}
	return &PersistResult{File: name, Line: lineIndex, DialersOnLine: onLine}, nil
}

// writePersistErr maps a write-back failure onto a response: a compare-and-swap
// conflict is 409 (the caller's view is stale), anything else is a plain error.
func writePersistErr(w http.ResponseWriter, err error) {
	var conflict *ConflictError
	if errors.As(err, &conflict) {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error":    "config_conflict",
			"message":  conflict.Error(),
			"area":     conflict.Area,
			"current":  conflict.Current,
			"expected": conflict.Expected,
		})
		return
	}
	writeErr(w, http.StatusBadRequest, "persist_failed", err.Error())
}

// handleConfigFiles lists the entry config and the split-config fragments the
// panel can edit (dae's separate-config layout).
func (s *Server) handleConfigFiles(w http.ResponseWriter, r *http.Request) {
	files, err := s.files.ConfigFiles()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "read_failed", err.Error())
		return
	}
	if files == nil {
		files = []ConfigFile{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"entry": s.files.ConfigPath(),
		"files": files,
	})
}

// configFileName pulls the ?name= selector of the per-file endpoints.
func configFileName(r *http.Request) string {
	return strings.TrimSpace(r.URL.Query().Get("name"))
}

func (s *Server) handleConfigFileGet(w http.ResponseWriter, r *http.Request) {
	name := configFileName(r)
	if name == "" {
		writeErr(w, http.StatusBadRequest, "bad_request", "name is required")
		return
	}
	content, err := s.files.ReadConfigFile(name)
	if err != nil {
		writeErr(w, http.StatusNotFound, "not_found", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"name": name, "content": string(content)})
}

func (s *Server) handleConfigFilePut(w http.ResponseWriter, r *http.Request) {
	name := configFileName(r)
	if name == "" {
		writeErr(w, http.StatusBadRequest, "bad_request", "name is required")
		return
	}
	var body struct {
		Content string `json:"content"`
	}
	if err := readJSONBody(r, &body, 4<<20); err != nil {
		badJSON(w, err)
		return
	}
	if err := s.files.WriteConfigFile(name, []byte(body.Content)); err != nil {
		writeErr(w, http.StatusBadRequest, "validation_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"name": name, "status": "saved"})
}

func (s *Server) handleReload(w http.ResponseWriter, r *http.Request) {
	if err := s.ops.Reload(r.Context()); err != nil {
		writeErr(w, http.StatusInternalServerError, "reload_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "reloaded"})
}

// updateTargets maps the URL segment to the dae command it performs. The names
// follow `dae update sub|dns|routing` rather than clash's `/dns/flush`: dae's
// update-dns rebuilds the DNS controller and re-applies the dns section, which
// is more than flushing a resolver cache.
var updateTargets = map[string]func(Ops) func(context.Context) error{
	"sub":     func(o Ops) func(context.Context) error { return o.UpdateSubs },
	"dns":     func(o Ops) func(context.Context) error { return o.UpdateDns },
	"routing": func(o Ops) func(context.Context) error { return o.UpdateRouting },
	"global":  func(o Ops) func(context.Context) error { return o.UpdateGlobal },
	"api":     func(o Ops) func(context.Context) error { return o.UpdateApi },
}

func (s *Server) handleConfigUpdateSmart(w http.ResponseWriter, r *http.Request) {
	if err := s.ops.UpdateSmart(r.Context()); err != nil {
		writeErr(w, http.StatusInternalServerError, "update_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "updated"})
}

func (s *Server) handleConfigUpdate(w http.ResponseWriter, r *http.Request) {
	target := r.PathValue("target")
	pick, ok := updateTargets[target]
	if !ok {
		writeErr(w, http.StatusNotFound, "unknown_target",
			fmt.Sprintf("unknown update target %q; want sub, dns, routing, global, api, or no target for a smart update", target))
		return
	}
	if err := pick(s.ops)(r.Context()); err != nil {
		writeErr(w, http.StatusInternalServerError, "update_failed", err.Error())
		return
	}
	if target == "api" {
		// The API server restarts asynchronously; the caller may lose this
		// connection while it does, so this is an accepted request, not a
		// completed update.
		writeJSON(w, http.StatusAccepted, map[string]string{"status": "updating", "target": target})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "updated", "target": target})
}

func (s *Server) handleRestart(w http.ResponseWriter, r *http.Request) {
	// Restart kills this process; answer before it happens and let the
	// dashboard poll /api/status after a few seconds.
	if err := s.ops.Restart(r.Context()); err != nil {
		writeErr(w, http.StatusInternalServerError, "restart_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{
		"status":  "restarting",
		"message": "the daemon is restarting; poll /api/status until it answers again",
	})
}

// ---- redirects ----

func (s *Server) handleRedirectsGet(w http.ResponseWriter, r *http.Request) {
	plane := s.requirePlane(w)
	if plane == nil {
		return
	}
	// Already ordered by the plane (config declaration order); writing it
	// directly keeps the dashboard's row order stable across refreshes.
	out := plane.Redirects()
	if out == nil {
		out = []RedirectEntry{}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleRedirectPut(w http.ResponseWriter, r *http.Request) {
	outbound := r.PathValue("outbound")
	if outbound == "" {
		writeErr(w, http.StatusBadRequest, "bad_request", "outbound path segment is empty")
		return
	}
	var body struct {
		// To is the new target; "" clears the redirect.
		To string `json:"to"`
		// From is the value the caller believes the config file holds. The write
		// back is refused when the file says something else, so an edit made
		// elsewhere (and not applied yet) is never silently overwritten. Omit it
		// to skip the check.
		From *string `json:"from"`
		// Persist also rewrites the group's `redirect:` line in its config file,
		// so `dae update sub` cannot resurrect the old target.
		Persist bool `json:"persist"`
	}
	if err := readJSONBody(r, &body, 4096); err != nil {
		badJSON(w, err)
		return
	}
	if outbound == "direct" || outbound == "block" {
		writeErr(w, http.StatusBadRequest, "set_failed", fmt.Sprintf("cannot redirect from reserved outbound %q", outbound))
		return
	}
	if body.To != "" && body.To == outbound {
		writeErr(w, http.StatusBadRequest, "set_failed", fmt.Sprintf("cannot redirect outbound %q to itself", outbound))
		return
	}

	plane := s.requirePlane(w)
	if plane == nil {
		return
	}
	// Validate against live runtime before touching disk so an invalid
	// outbound/target never leaves a broken redirect persisted on disk.
	if v, ok := plane.(interface{ ValidateRedirect(from, to string) error }); ok {
		if err := v.ValidateRedirect(outbound, body.To); err != nil {
			writeErr(w, http.StatusBadRequest, "set_failed", err.Error())
			return
		}
	}

	// Persist first: a conflict must leave both the file and the runtime alone.
	var persisted *PersistResult
	if body.Persist {
		var err error
		persisted, err = s.persistRedirect(outbound, body.To, body.From)
		if err != nil {
			writePersistErr(w, err)
			return
		}
	}
	if err := plane.SetRedirect(outbound, body.To); err != nil {
		writeErr(w, http.StatusBadRequest, "set_failed", err.Error())
		return
	}
	resp := map[string]any{"status": "ok", "to": body.To}
	if persisted != nil {
		resp["persisted"] = persisted
	}
	writeJSON(w, http.StatusOK, resp)
}

// ---- dialers ----

func (s *Server) handleDialersGet(w http.ResponseWriter, r *http.Request) {
	plane := s.requirePlane(w)
	if plane == nil {
		return
	}
	writeJSON(w, http.StatusOK, plane.PrioritiesSnapshot())
}

func (s *Server) handleRetiredDialersGet(w http.ResponseWriter, r *http.Request) {
	plane := s.requirePlane(w)
	if plane == nil {
		return
	}
	writeJSON(w, http.StatusOK, plane.RetiredDialers())
}

func (s *Server) handleDialerPut(w http.ResponseWriter, r *http.Request) {
	var body struct {
		// Outbound is the dialer group to change (path segment in the old
		// /api/priorities/{outbound} shape).
		Outbound string `json:"outbound"`
		Dialer   string `json:"dialer"` // substring match, as the text API
		Subtag   string `json:"subtag"` // exact match, as the text API
		// Priority is the config syntax ("5" or "0,2(,300ms)"); "" removes the
		// annotation, i.e. the line goes back to the default (0).
		Priority string `json:"priority"`
		// From is the priority spec the caller believes the config file holds
		// ("" = the line carries no annotation). Omit to skip the check.
		From *string `json:"from"`
		// Persist also rewrites the [priority: ...] annotation of the config
		// filter line that owns this dialer, so `dae update sub` keeps the edit.
		Persist bool `json:"persist"`
	}
	if err := readJSONBody(r, &body, 4096); err != nil {
		badJSON(w, err)
		return
	}
	if body.Outbound == "" {
		writeErr(w, http.StatusBadRequest, "bad_request", "outbound is required")
		return
	}
	if body.Dialer == "" && body.Subtag == "" {
		writeErr(w, http.StatusBadRequest, "bad_request", "dialer and subtag cannot be both empty")
		return
	}

	plane := s.requirePlane(w)
	if plane == nil {
		return
	}
	// Validate against live runtime before touching disk so an invalid
	// outbound or priority syntax never gets persisted to disk.
	if v, ok := plane.(interface {
		ValidatePriority(outbound, dialer, subtag, priority string) error
	}); ok {
		if err := v.ValidatePriority(body.Outbound, body.Dialer, body.Subtag, body.Priority); err != nil {
			writeErr(w, http.StatusBadRequest, "set_failed", err.Error())
			return
		}
	}

	// Persist first: a conflict must leave both the file and the runtime alone.
	var persisted *PersistResult
	if body.Persist {
		var err error
		persisted, err = s.persistPriority(plane, body.Outbound, body.Dialer, body.Subtag, body.Priority, body.From)
		if err != nil {
			writePersistErr(w, err)
			return
		}
	}
	n, err := plane.SetPriority(body.Outbound, body.Dialer, body.Subtag, body.Priority)
	if err != nil {
		writeErr(w, http.StatusNotFound, "set_failed", err.Error())
		return
	}
	resp := map[string]any{"status": "ok", "matched": n}
	if persisted != nil {
		resp["persisted"] = persisted
	}
	writeJSON(w, http.StatusOK, resp)
}

// ---- logs ----

// handleLogRaw serves the raw log either as one tail (default) or as a live
// stream (?stream=1): the client loads the file once, then keeps one connection
// open and receives only the bytes appended since, one line-delimited JSON
// message per tick. It replaces the polling loop the pages used to run -- for
// dae_log_raw that loop re-fetched a tail window every 2s and merged it by
// hand, and for dae_log it re-checked the event total every 5s.
func (s *Server) handleLogRaw(w http.ResponseWriter, r *http.Request) {
	if r.URL.Query().Get("stream") != "" {
		s.streamLogRaw(w, r)
		return
	}
	// ?stat=1 answers "how big is it" without reading a line: the raw view asks
	// before downloading so a phone on mobile data can decline a multi-megabyte
	// log. A plain stat, no scan.
	if r.URL.Query().Get("stat") != "" {
		size, err := s.files.LogFileSize()
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "log_stat_failed", err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"bytes": size})
		return
	}
	// The raw view (dae_log_raw.html) deliberately pulls the whole file, so the
	// ceiling is high enough to cover a multi-MB rotated log rather than a
	// page-sized tail. It is still bounded: an unbounded value would let one
	// request read an arbitrarily large file.
	lines := clampInt(queryInt(r, "lines"), 20, 200000, 200)
	// Streamed as text/plain with constant memory (no JSON escaping of the
	// whole tail); dae.py's api_log_lines reads the body as text.
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_ = s.files.TailLogStream(w, lines)
}

// streamLogEvents follows the log like streamLogRaw, but only lines matching
// filter are pushed. Same ticker, same rotation handling, same NDJSON framing;
// the difference is one LineMatcher pass per complete line.
func (s *Server) streamLogEvents(w http.ResponseWriter, r *http.Request, filter LogFilter) {
	matcher, err := NewLineMatcher(filter)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad_filter", err.Error())
		return
	}
	st := newNDJSONStream(w)

	offset, err := s.files.LogFileSize()
	if err != nil {
		return
	}
	if err := st.send(map[string]any{"type": "started", "size": offset}); err != nil {
		return
	}

	interval := s.cfg.LogStreamInterval
	if interval <= 0 {
		interval = time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	const maxPerTick = 4 << 20
	const maxCarry = 1 << 20
	var carry []byte
	var lines []string

	for {
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
		}

		size, err := s.files.LogFileSize()
		if err != nil {
			return
		}
		if size < offset {
			offset = size
			carry = carry[:0]
			if err := st.send(map[string]any{"type": "reset"}); err != nil {
				return
			}
			continue
		}
		if size == offset {
			continue
		}

		want := min(size-offset, maxPerTick)
		data, err := s.files.LogReadFrom(offset, want)
		if err != nil {
			return
		}
		offset += int64(len(data))
		buf := append(carry, data...)
		idx := bytes.LastIndexByte(buf, '\n')
		if idx < 0 {
			// A line longer than the carry limit is not worth buffering.
			if len(buf) > maxCarry {
				carry = carry[:0]
			} else {
				carry = append(carry[:0], buf...)
			}
			continue
		}
		clear(lines)
		lines = lines[:0]
		rem := buf[:idx]
		for {
			nl := bytes.IndexByte(rem, '\n')
			var line []byte
			if nl < 0 {
				line = rem
			} else {
				line = rem[:nl]
			}
			if len(line) > 0 && matcher.Match(line) {
				lines = append(lines, string(line))
			}
			if nl < 0 {
				break
			}
			rem = rem[nl+1:]
		}
		// Copy the trailing partial line only AFTER reading buf[:idx]: buf and
		// carry can share the same backing array when carry had spare capacity.
		if tail := buf[idx+1:]; len(tail) > maxCarry {
			carry = carry[:0]
		} else {
			carry = append(carry[:0], tail...)
		}
		if len(lines) > 0 {
			if err := st.send(map[string]any{"type": "append", "lines": lines}); err != nil {
				return
			}
		}
	}
}

// ndjsonStream is the framing both streaming endpoints share: the headers a
// browser needs to consume lines as they are produced, and a flush after every
// message. HTML escaping stays off -- log lines are full of "<->" and escaping
// every one of them costs six bytes each.
type ndjsonStream struct {
	w   io.Writer
	f   http.Flusher
	enc *json.Encoder
}

func newNDJSONStream(w http.ResponseWriter) *ndjsonStream {
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Cache-Control", "no-cache")
	// A reverse proxy (nginx and friends) buffers upstream responses by default,
	// which turns a live stream into bursts: nothing for seconds, then a batch
	// when a buffer fills. This header is the standard way to ask for no
	// buffering on this response, and it works without touching the proxy's
	// config -- which matters when the panel is reached through a host we do not
	// manage.
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	f, _ := w.(http.Flusher)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	return &ndjsonStream{w: w, f: f, enc: enc}
}

// send encodes v as one line.
func (st *ndjsonStream) send(v any) error {
	if err := st.enc.Encode(v); err != nil {
		return err
	}
	st.flush()
	return nil
}

// sendRaw writes an already-encoded line (used where the caller builds the
// bytes itself to stay allocation-free).
func (st *ndjsonStream) sendRaw(line []byte) error {
	if _, err := st.w.Write(line); err != nil {
		return err
	}
	st.flush()
	return nil
}

func (st *ndjsonStream) flush() {
	if st.f != nil {
		st.f.Flush()
	}
}

// streamLogRaw follows the log file: the first message reports the byte offset
// the stream starts at (the client loads the history itself), then every tick
// sends the complete lines appended since. A shrink in file size means rotation,
// so the client gets a reset marker and reloads instead of being fed the new
// file's bytes at an offset that no longer means anything.
func (s *Server) streamLogRaw(w http.ResponseWriter, r *http.Request) {
	st := newNDJSONStream(w)

	offset, err := s.files.LogFileSize()
	if err != nil {
		return
	}
	if err := st.send(map[string]any{"type": "started", "size": offset}); err != nil {
		return
	}

	interval := s.cfg.LogStreamInterval
	if interval <= 0 {
		interval = time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	// A line longer than this is not worth buffering: drop the partial carry and
	// resynchronise at the next newline.
	const maxPerTick = 4 << 20
	const maxCarry = 1 << 20
	var carry []byte
	var lines []string

	for {
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
		}

		size, err := s.files.LogFileSize()
		if err != nil {
			return
		}
		if size < offset {
			// Rotated or truncated: tell the client to reload, then follow the
			// new file from its current end.
			offset = size
			carry = carry[:0]
			if err := st.send(map[string]any{"type": "reset"}); err != nil {
				return
			}
			continue
		}
		if size == offset {
			continue
		}

		// Size the read to what is actually there: passing maxPerTick allocated
		// 4 MiB per tick while the page was open, i.e. ~4 MB/s of garbage to read
		// a few hundred bytes of new log.
		want := min(size-offset, maxPerTick)
		data, err := s.files.LogReadFrom(offset, want)
		if err != nil {
			return
		}
		offset += int64(len(data))
		buf := append(carry, data...)
		idx := bytes.LastIndexByte(buf, '\n')
		if idx < 0 {
			if len(buf) > maxCarry {
				carry = carry[:0]
			} else {
				carry = append(carry[:0], buf...)
			}
			continue
		}
		clear(lines)
		lines = lines[:0]
		rem := buf[:idx]
		for {
			nl := bytes.IndexByte(rem, '\n')
			if nl < 0 {
				lines = append(lines, string(rem))
				break
			}
			lines = append(lines, string(rem[:nl]))
			rem = rem[nl+1:]
		}
		if tail := buf[idx+1:]; len(tail) > maxCarry {
			carry = carry[:0]
		} else {
			carry = append(carry[:0], tail...)
		}
		if err := st.send(map[string]any{"type": "append", "lines": lines}); err != nil {
			return
		}
	}
}

// logEventsBlocked reports whether global.log_level makes /api/log/events
// pointless: the page parses the info-level connection records, and at warn or
// above the daemon no longer writes them.
func (s *Server) logEventsBlocked() (bool, string) {
	level := s.currentLogLevel()
	if level == "" {
		return false, ""
	}
	lvl, err := logrus.ParseLevel(level)
	if err != nil {
		return false, ""
	}
	// logrus counts severity down: Panic=0 ... Trace=6, so "above info" is a
	// smaller number.
	if lvl < logrus.InfoLevel {
		return true, fmt.Sprintf("global.log_level is %q: /api/log/events needs info, debug or trace -- the connection records it shows are written at info", level)
	}
	return false, ""
}

func (s *Server) handleLogEvents(w http.ResponseWriter, r *http.Request) {
	if blocked, msg := s.logEventsBlocked(); blocked {
		writeErr(w, http.StatusConflict, "log_level_too_high", msg)
		return
	}
	q := strings.ToLower(r.URL.Query().Get("q"))
	if len(q) > 256 { // keep the folded needle small; real queries are words
		q = q[:256]
	}
	level := r.URL.Query().Get("level")
	page := clampInt(queryInt(r, "page"), 1, 100000, 1)
	perPage := clampInt(queryInt(r, "per_page"), 10, 500, 50)
	filter := LogFilter{Query: q, Level: level, Page: page, PerPage: perPage}

	// ?stream=1 follows the log and pushes only the lines the same filter
	// accepts. The parsed log panel uses it for its follow mode, so the
	// incremental view and the first page agree on what a row is -- following
	// the raw tail instead let diagnostic lines ([NOT ALIVE --> ALIVE],
	// "Group re-selects dialer") slip in as rows until a refresh removed them.
	if r.URL.Query().Get("stream") != "" {
		s.streamLogEvents(w, r, filter)
		return
	}

	// Default: stream the matching lines as raw text with the pagination
	// metadata in headers (constant memory, no per-line allocations).
	// ?format=json keeps the structured envelope (bounded by the page size).
	if r.URL.Query().Get("format") != "json" {
		if sp, ok := s.files.(interface {
			LogEventsPageSinglePass(filter LogFilter, dst *bytes.Buffer) (int, error)
		}); ok {
			buf := logPageBufPool.Get().(*bytes.Buffer)
			buf.Reset()
			defer func() {
				// Avoid retaining oversized page buffers in the pool.
				if buf.Cap() <= 1<<20 {
					buf.Reset()
					logPageBufPool.Put(buf)
				}
			}()
			total, err := sp.LogEventsPageSinglePass(filter, buf)
			if err != nil {
				writeErr(w, http.StatusInternalServerError, "read_failed", err.Error())
				return
			}
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("X-Total-Matched", strconv.Itoa(total))
			w.Header().Set("X-Page", strconv.Itoa(page))
			w.Header().Set("X-Per-Page", strconv.Itoa(perPage))
			w.WriteHeader(http.StatusOK)
			if buf.Len() > 0 {
				if _, err := w.Write(buf.Bytes()); err != nil {
					logrus.WithError(err).Error("control api: /api/log/events body truncated")
				}
			}
			return
		}
		// Fallback for custom Files implementations (e.g. mocks in tests).
		total, err := s.files.LogEventsCount(filter)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "read_failed", err.Error())
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("X-Total-Matched", strconv.Itoa(total))
		w.Header().Set("X-Page", strconv.Itoa(page))
		w.Header().Set("X-Per-Page", strconv.Itoa(perPage))
		w.WriteHeader(http.StatusOK)
		if err := s.files.LogEventsPage(w, filter, total); err != nil {
			logrus.WithError(err).Error("control api: /api/log/events body truncated")
		}
		return
	}

	events, total, err := s.files.LogEvents(filter)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "read_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"page": page, "per_page": perPage, "total_matched": total, "events": events,
	})
}

// ---- diagnostics ----

// handleExplain answers "why would this take this path": a traffic flow's
// outbound, which upstream would serve a DNS query, or what happens to a DNS
// answer. It is read-only: the request describes the inputs, the plane
// evaluates the live matcher, and nothing about the datapath, the DNS cache or
// a dialer's health changes.
func (s *Server) handleExplain(w http.ResponseWriter, r *http.Request) {
	plane := s.requirePlane(w)
	if plane == nil {
		return
	}
	var req ExplainRequest
	if err := readJSONBody(r, &req, 64<<10); err != nil {
		badJSON(w, err)
		return
	}
	res, err := plane.Explain(req)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "explain_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleLookup(w http.ResponseWriter, r *http.Request) {
	plane := s.requirePlane(w)
	if plane == nil {
		return
	}
	ip := r.PathValue("ip")
	res, err := plane.LookupDomainsByIP(ip)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "lookup_failed", err.Error())
		return
	}
	if len(res) == 0 {
		writeErr(w, http.StatusNotFound, "not_found", fmt.Sprintf("no domain found for IP %s", ip))
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleStaticList(w http.ResponseWriter, r *http.Request) {
	plane := s.requirePlane(w)
	if plane == nil {
		return
	}
	writeJSON(w, http.StatusOK, plane.StaticEntries())
}

func (s *Server) handleStaticGet(w http.ResponseWriter, r *http.Request) {
	plane := s.requirePlane(w)
	if plane == nil {
		return
	}
	entry, ok := plane.StaticEntry(r.PathValue("name"))
	if !ok {
		writeErr(w, http.StatusNotFound, "not_found", "no such static entry")
		return
	}
	writeJSON(w, http.StatusOK, entry)
}

func (s *Server) handleStaticPut(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	var body struct {
		StaticEntry
		// From is the entry the caller believes the config file holds (all-empty
		// for "not declared"). Omit to skip the check.
		From *StaticEntry `json:"from"`
		// Persist writes the entry into dns.static of the config file. It is the
		// only way to create a new entry: the runtime table is built at parse
		// time, so a name the config does not know cannot be registered without
		// re-applying the dns section.
		Persist bool `json:"persist"`
	}
	if err := readJSONBody(r, &body, 64<<10); err != nil {
		badJSON(w, err)
		return
	}
	entry := body.StaticEntry

	plane := s.requirePlane(w)
	if plane == nil {
		return
	}
	exists := true
	current, ok := plane.StaticEntry(name)
	if !ok {
		exists = false
	} else if entry.TTL == 0 {
		// Same rule as the runtime: a zero TTL keeps the entry's current one.
		entry.TTL = current.TTL
	}
	if !exists && !body.Persist {
		writeErr(w, http.StatusBadRequest, "set_failed",
			fmt.Sprintf("static entry %q does not exist; declare it in the config (persist=true writes it and reloads dns)", name))
		return
	}

	// Persist first: a conflict must leave both the file and the runtime alone.
	var persisted *PersistResult
	if body.Persist {
		var err error
		persisted, err = s.persistStaticEntry(name, entry, body.From)
		if err != nil {
			writePersistErr(w, err)
			return
		}
	}

	resp := map[string]any{"status": "ok", "created": !exists}
	if exists {
		if err := plane.PutStaticEntry(name, entry); err != nil {
			writeErr(w, http.StatusBadRequest, "set_failed", err.Error())
			return
		}
	}
	if persisted != nil {
		resp["persisted"] = persisted
		// A new entry only becomes usable after the dns section is re-applied.
		if !exists && s.ops != nil {
			if err := s.ops.UpdateDns(r.Context()); err != nil {
				resp["dns_update_error"] = err.Error()
			} else {
				resp["dns_updated"] = true
			}
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleStaticDelete(w http.ResponseWriter, r *http.Request) {
	plane := s.requirePlane(w)
	if plane == nil {
		return
	}
	// Clearing records keeps the entry: it is an upstream dns.routing may
	// reference, so removing it outright would break the config.
	name := r.PathValue("name")
	// Reject unknown entries before persisting so DELETE /api/static/{missing}?persist=true
	// cannot create an empty block on disk.
	cur, ok := plane.StaticEntry(name)
	if !ok {
		writeErr(w, http.StatusNotFound, "not_found", fmt.Sprintf("no such static entry %q", name))
		return
	}
	// Keep the TTL: clearing records must not silently reset it to zero.
	ttl := cur.TTL
	persist := r.URL.Query().Get("persist") == "true"
	// ?from= carries the records the caller expects (JSON, same shape as the
	// payload); DELETE has no body, so the precondition travels in the query.
	var expect *StaticEntry
	if raw := r.URL.Query().Get("from"); raw != "" {
		var from StaticEntry
		if err := json.Unmarshal([]byte(raw), &from); err != nil {
			writeErr(w, http.StatusBadRequest, "bad_request", "invalid from: "+err.Error())
			return
		}
		expect = &from
	}

	var persisted *PersistResult
	if persist {
		var err error
		persisted, err = s.persistStaticEntry(name, StaticEntry{TTL: ttl}, expect)
		if err != nil {
			writePersistErr(w, err)
			return
		}
	}
	if err := plane.PutStaticEntry(name, StaticEntry{}); err != nil {
		writeErr(w, http.StatusBadRequest, "set_failed", err.Error())
		return
	}
	resp := map[string]any{"status": "cleared"}
	if persisted != nil {
		resp["persisted"] = persisted
	}
	writeJSON(w, http.StatusOK, resp)
}

// handleMetrics serves the Prometheus exposition natively on the API: no
// separate listener, no port config, token-checked like every /api route.
//
// The traffic totals are refreshed here, at scrape time, rather than by the
// daemon's 10s sampler: a dashboard that polls once a second diffs consecutive
// samples to get a rate, and a value frozen for ten seconds makes nine of those
// diffs read zero. Two atomic loads plus two gauge stores per scrape is nothing
// next to formatting the exposition.
// handleDNS serves the top-domains table collected from the DNS pipeline.
//
// Windows are whole hours because the collector aggregates into one-hour slots:
// a 5m window would silently mean "this hour so far", so it is rejected instead
// of answered misleadingly.
func (s *Server) handleDNS(w http.ResponseWriter, r *http.Request) {
	rec := s.cfg.DnsTop
	if rec == nil {
		writeErr(w, http.StatusServiceUnavailable, "dns_top_unavailable",
			"DNS top collection is not configured; set api.dns_top_dir")
		return
	}
	window, err := parseDnsTopWindow(r.URL.Query().Get("window"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad_window", err.Error())
		return
	}
	top := clampInt(queryInt(r, "top"), 1, 200, 20)
	report := rec.Snapshot(window, top)
	// The slice behind the ranking is pooled; hand it back once it is encoded.
	defer report.Release()
	writeJSON(w, http.StatusOK, report)
}

// parseDnsTopWindow accepts whole-hour windows up to the collector's retention
// (24h) and the default of 1h.
func parseDnsTopWindow(s string) (time.Duration, error) {
	if s == "" {
		return time.Hour, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("invalid window %q (use 1h, 6h or 24h)", s)
	}
	if d < time.Hour || d > 24*time.Hour {
		return 0, fmt.Errorf("window %q is out of range (1h .. 24h)", s)
	}
	if d%time.Hour != 0 {
		return 0, fmt.Errorf("window %q must be a whole number of hours (the DNS top table aggregates hourly)", s)
	}
	return d, nil
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	// A scrape is the natural moment for a sample: pull it forward by up to a
	// second so the history and this response describe the same instant. The
	// ticker then finds the sample already taken and does nothing.
	if s.cfg.History != nil {
		s.cfg.History.MaybeSampleNow(time.Second)
	}
	if plane := s.currentPlane(); plane != nil {
		sample := plane.TrafficSnapshot()
		setGauge(common.Metrics.TrafficUpBytes, sample.UpTotal)
		setGauge(common.Metrics.TrafficDownBytes, sample.DownTotal)
	}
	common.MetricsHandler(w, r)
}

// handleMetricsHistory streams the recorded samples in the dae-internal
// column-oriented format. window is a duration (30m, 1h, 6h, 24h, 48h; default 1h)
// and names narrows the columns by metric name. schema is the schema hash the
// caller already has (from an earlier response): when it still matches this
// response's union schema the ident lines are omitted ("#schema-reuse").
func (s *Server) handleMetricsHistory(w http.ResponseWriter, r *http.Request) {
	if s.cfg.History == nil || !s.cfg.History.Enabled() {
		writeErr(w, http.StatusServiceUnavailable, "history_unavailable",
			"metrics history is not configured (api.metrics_history_dir is empty or api.metrics_history_step is not positive)")
		return
	}
	// A recorder that cannot write (missing/read-only/full directory) must say so:
	// serving an empty 200 makes the panel draw "no data yet" forever.
	if err := s.cfg.History.LastError(); err != nil {
		writeErr(w, http.StatusServiceUnavailable, "history_unavailable", err.Error())
		return
	}
	// Parse the query once: URL.Query() re-parses the raw query on every call.
	q := r.URL.Query()
	window, err := parseHistoryWindow(q.Get("window"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad_window", err.Error())
		return
	}
	var names map[string]struct{}
	if raw := q.Get("names"); raw != "" {
		names = map[string]struct{}{}
		for _, n := range strings.Split(raw, ",") {
			if n = strings.TrimSpace(n); n != "" {
				names[n] = struct{}{}
			}
		}
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	if err := s.cfg.History.Stream(w, time.Now().Add(-window), names, q.Get("schema")); err != nil {
		// Headers may already be out; the client sees a truncated body, which
		// its parser handles as "stops at the last complete file".
		return
	}
}

// parseHistoryWindow accepts Go durations but caps them at 48h: the history is a
// dashboard cache, and a longer window would stream the whole budget.
func parseHistoryWindow(s string) (time.Duration, error) {
	if s == "" {
		return time.Hour, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("invalid window %q (use 30m, 1h, 6h, 24h or 48h)", s)
	}
	if d <= 0 {
		return 0, fmt.Errorf("window must be positive")
	}
	if d > 48*time.Hour {
		return 0, fmt.Errorf("window is capped at 48h")
	}
	return d, nil
}

// setGauge tolerates an uninitialized registry (a bare test binary).
func setGauge(g *common.Gauge, v int64) {
	if g != nil {
		g.With0().Set(v)
	}
}

// handleTraffic serves the cumulative byte counters. Without ?stream it returns
// one sample; with ?stream=1 it holds the connection open and writes one JSON
// object per second (NDJSON), each carrying the totals -- a client diffs
// consecutive lines to get a rate, so the server needs no rate sampler.
// handleRealtime writes the control plane's per-second overview payload. The
// payload is written straight to the response (one Write from a pooled buffer).
func (s *Server) handleRealtime(w http.ResponseWriter, r *http.Request) {
	plane := s.requirePlane(w)
	if plane == nil {
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_ = plane.WriteRealtime(w)
}

func (s *Server) handleTraffic(w http.ResponseWriter, r *http.Request) {
	if r.URL.Query().Get("stream") == "" {
		plane := s.requirePlane(w)
		if plane == nil {
			return
		}
		writeJSON(w, http.StatusOK, plane.TrafficSnapshot())
		return
	}

	w.Header().Set("Content-Type", "application/x-ndjson")
	w.WriteHeader(http.StatusOK)
	flusher, _ := w.(http.Flusher)

	// Reused stack buffer: the line is built with strconv.AppendInt, so a
	// sample costs no allocation besides whatever net/http does on Write.
	var line [192]byte
	writeSample := func() error {
		plane := s.currentPlane()
		if plane == nil {
			return nil
		}
		sample := plane.TrafficSnapshot()
		b := line[:0]
		b = append(b, `{"upTotal":`...)
		b = strconv.AppendInt(b, sample.UpTotal, 10)
		b = append(b, `,"downTotal":`...)
		b = strconv.AppendInt(b, sample.DownTotal, 10)
		b = append(b, '}', '\n')
		_, err := w.Write(b)
		return err
	}

	// First sample immediately, then once per second; the client sees data
	// without waiting a full tick (clash waits for its first ticker).
	if err := writeSample(); err != nil {
		return
	}
	if flusher != nil {
		flusher.Flush()
	}
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
			if err := writeSample(); err != nil {
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
	}
}

func (s *Server) handleConnections(w http.ResponseWriter, r *http.Request) {
	if r.URL.Query().Get("stream") == "" {
		plane := s.requirePlane(w)
		if plane == nil {
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"connections": plane.Connections()})
		return
	}
	s.streamConnections(w, r)
}

// streamConnections writes the connection table as NDJSON: one snapshot line
// for the initial render, then one delta line per second carrying only the rows
// that changed ("changes" -- counters only), the rows that appeared ("added" --
// full entries, so a client can insert them without refetching) and the ids
// that vanished ("removed" -- ids only; the client keeps its own last counters
// for a closed row). clash's /connections over WebSocket re-sends the whole
// table every interval (724 bytes per connection, measured); a dashboard only
// needs the rows that changed, so the steady state here is a few dozen bytes.
func (s *Server) streamConnections(w http.ResponseWriter, r *http.Request) {
	plane := s.requirePlane(w)
	if plane == nil {
		return
	}
	st := newNDJSONStream(w)

	differ := plane.NewConnectionDiffer()
	// The snapshot is one allocation of the whole table (same cost as the
	// non-stream endpoint), encoded by the standard encoder for correctness.
	if err := st.send(map[string]any{
		"type":        "snapshot",
		"connections": differ.Snapshot(),
	}); err != nil {
		return
	}

	// Reused slices and buffer: a steady tick builds its line with
	// strconv.AppendInt and allocates nothing.
	var (
		changes []ConnectionUpdate
		added   []ConnectionEntry
		removed []uint64
		line    = make([]byte, 0, 256)
	)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
		}
		clear(changes)
		clear(added)
		changes, added, removed = changes[:0], added[:0], removed[:0]
		changes, added, removed = differ.Next(changes, added, removed)
		line = append(line[:0], `{"type":"delta"`...)
		if len(added) > 0 {
			// 新连接给完整的一行 (别的分支仍是手写, 稳态零分配)
			enc, err := json.Marshal(added)
			if err != nil {
				return
			}
			line = append(line, `,"added":`...)
			line = append(line, enc...)
		}
		if len(changes) > 0 {
			line = append(line, `,"changes":[`...)
			for i, c := range changes {
				if i > 0 {
					line = append(line, ',')
				}
				line = append(line, `{"id":`...)
				line = strconv.AppendUint(line, c.ID, 10)
				line = append(line, `,"up":`...)
				line = strconv.AppendInt(line, c.Up, 10)
				line = append(line, `,"down":`...)
				line = strconv.AppendInt(line, c.Down, 10)
				if c.DialerRetired != nil {
					if *c.DialerRetired {
						line = append(line, `,"dialer_retired":true`...)
					} else {
						line = append(line, `,"dialer_retired":false`...)
					}
				}
				if c.RTTMs != nil {
					line = append(line, `,"rtt_ms":`...)
					line = strconv.AppendInt(line, *c.RTTMs, 10)
				}
				line = append(line, '}')
			}
			line = append(line, ']')
		}
		if len(removed) > 0 {
			line = append(line, `,"removed":[`...)
			for i, id := range removed {
				if i > 0 {
					line = append(line, ',')
				}
				line = strconv.AppendUint(line, id, 10)
			}
			line = append(line, ']')
		}
		// Sent even when empty: it is the stream's heartbeat, and it tells the
		// client the table is unchanged rather than stalled.
		line = append(line, '}', '\n')
		if err := st.sendRaw(line); err != nil {
			return
		}
	}
}

// handleConnectionsDelete closes a filtered set of connections. A bare
// DELETE is rejected: wiping every live connection must be asked for with
// all=true, so a mistyped URL cannot drop the whole table.
func (s *Server) handleConnectionsDelete(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	filter := ConnectionCloseFilter{
		All:      q.Get("all") == "true",
		Network:  strings.ToLower(strings.TrimSpace(q.Get("network"))),
		Outbound: q.Get("outbound"),
		Src:      strings.TrimSpace(q.Get("src")),
	}
	if raw := strings.TrimSpace(q.Get("ids")); raw != "" {
		// Comma-separated ids, capped so one request cannot enumerate a huge
		// table: the dashboard sends what its filtered view contains.
		const maxIDs = 4096
		parts := strings.Split(raw, ",")
		if len(parts) > maxIDs {
			writeErr(w, http.StatusBadRequest, "bad_request",
				fmt.Sprintf("too many ids (max %d)", maxIDs))
			return
		}
		for _, part := range parts {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			id, err := strconv.ParseUint(part, 10, 64)
			if err != nil {
				writeErr(w, http.StatusBadRequest, "bad_request",
					fmt.Sprintf("ids must be comma-separated numbers, got %q", part))
				return
			}
			filter.IDs = append(filter.IDs, id)
		}
	}
	if filter.Empty() {
		writeErr(w, http.StatusBadRequest, "bad_request",
			"refusing to close every connection: pass all=true, or at least one of ids=, network=, outbound=, src=")
		return
	}
	if filter.Network != "" && filter.Network != "tcp" && filter.Network != "udp" {
		writeErr(w, http.StatusBadRequest, "bad_request", "network must be tcp or udp")
		return
	}
	if filter.Src != "" {
		if _, err := netip.ParseAddr(filter.Src); err != nil {
			writeErr(w, http.StatusBadRequest, "bad_request", "src must be an IP literal (no port)")
			return
		}
	}
	plane := s.requirePlane(w)
	if plane == nil {
		return
	}
	closed, failed := plane.CloseConnections(filter)
	writeJSON(w, http.StatusOK, map[string]int{"closed": closed, "failed": failed})
}

func (s *Server) handleConnectionClose(w http.ResponseWriter, r *http.Request) {
	plane := s.requirePlane(w)
	if plane == nil {
		return
	}
	var id uint64
	if _, err := fmt.Sscanf(r.PathValue("id"), "%d", &id); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "id must be a number")
		return
	}
	status, err := plane.CloseConnection(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "close_failed", err.Error())
		return
	}
	switch status {
	case CloseOK:
		writeJSON(w, http.StatusOK, map[string]string{"status": "closed"})
	case CloseNotEstablished:
		// The connection is real but still sniffing/dialling: telling the
		// caller it does not exist sent them looking for the wrong problem.
		writeErr(w, http.StatusConflict, "not_established",
			"connection is not established yet; nothing to close")
	default:
		writeErr(w, http.StatusNotFound, "not_found", "no such connection")
	}
}

// handleBuffer serves the buffer pool statistics. The stack-tracking
// diagnostics are opt-in leak-hunting aids:
//
//	?track=1        start recording GetBuffer/PutBuffer caller stacks
//	?track=0        stop recording and drop the stacks collected so far
//	?stacks=<size>  dump the recorded get/put stacks for one size class
//
// Capturing a stack per buffer operation costs microseconds, so recording only
// runs while explicitly enabled (or when the daemon started with
// DAE_BUFFER_TRACK_STACK=1); ?stacks without tracking answers 503.
func (s *Server) handleBuffer(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	switch q.Get("track") {
	case "1":
		bufpool.EnableTrackingStack.Store(true)
		writeJSON(w, http.StatusOK, map[string]any{"tracking": true})
		return
	case "0":
		// Stacks already recorded stay in memory (the pool has no reset
		// hook); re-enabling tracking resumes counting from them, and they are
		// only served while tracking is on.
		bufpool.EnableTrackingStack.Store(false)
		writeJSON(w, http.StatusOK, map[string]any{"tracking": false})
		return
	}
	if class := queryInt(r, "stacks"); class > 0 {
		if !bufpool.EnableTrackingStack.Load() {
			writeErr(w, http.StatusServiceUnavailable, "tracking_disabled",
				"buffer stack tracking is off; enable it with ?track=1 (or start dae with DAE_BUFFER_TRACK_STACK=1)")
			return
		}
		gets, puts := bufpool.PoolStackTrace(class)
		writeJSON(w, http.StatusOK, map[string]any{"class": class, "gets": gets, "puts": puts})
		return
	}
	plane := s.requirePlane(w)
	if plane == nil {
		return
	}
	raw := plane.BufferStats()
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

// ---- query helpers ----

func queryInt(r *http.Request, key string) int {
	v := r.URL.Query().Get(key)
	if v == "" {
		return 0
	}
	// Strict parse: "12abc" is garbage, not 12 (Sscanf happily took a prefix).
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0
	}
	return n
}

func clampInt(v, min, max, def int) int {
	if v == 0 {
		v = def
	}
	if v < min {
		return min
	}
	if v > max {
		return max
	}
	return v
}
