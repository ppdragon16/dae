// SPDX-License-Identifier: AGPL-3.0-only

// Package controlapi exposes a small JSON control-plane API for personal
// dashboards: config read/write with validation, reload/update/restart,
// redirects, group priorities, log tails with server-side search, lookup,
// static entries and buffer stats. It runs on its own port alongside the
// legacy text command server (both stay available); everything requires a
// bearer token and the listener defaults to loopback.
package controlapi

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Plane is the subset of *control.ControlPlane the API needs. Keeping it an
// interface makes the server testable without a real control plane.
type Plane interface {
	// Redirects
	RedirectsSnapshot() map[string]string // from-name -> to-name ("" = none)
	SetRedirect(from, to string) error    // to == "" clears
	// Priorities
	PrioritiesSnapshot() []OutboundPriorities
	SetPriority(outbound, dialerName, subtag, priority string) (int, error)
	// Lookup
	LookupDomainsByIP(ipStr string) ([]LookupResult, error)
	// Static entries
	StaticEntries() map[string]StaticEntry
	StaticEntry(name string) (StaticEntry, bool)
	PutStaticEntry(name string, entry StaticEntry) error
	// Buffer
	BufferStats() json.RawMessage
	// Connections
	Connections() []ConnectionEntry
	CloseConnection(id uint64) (status CloseStatus, err error)
	// TrafficSnapshot reports the last second's bytes per direction plus the
	// running totals (clash's /traffic shape).
	TrafficSnapshot() TrafficSample
	// NewConnectionDiffer starts a streaming view of the connection table: one
	// snapshot, then per-second deltas. Every stream gets its own differ so
	// concurrent dashboards never steal each other's changes.
	NewConnectionDiffer() ConnectionDiffer
	// CloseConnections closes every connection matching the filter and reports
	// how many closed and how many could not.
	CloseConnections(filter ConnectionCloseFilter) (closed, failed int)
}

// ConnectionEntry is one live proxied connection as seen by the control API.
type ConnectionEntry struct {
	ID       uint64 `json:"id"`
	Network  string `json:"network"`
	Src      string `json:"src"`
	Dst      string `json:"dst"`
	Outbound string `json:"outbound"`
	Dialer   string `json:"dialer,omitempty"`
	Domain   string `json:"domain,omitempty"`
	Up       int64  `json:"up"`
	Down     int64  `json:"down"`
	Start    int64  `json:"start_unix_ms"`
}

// OutboundPriorities is one outbound group with its dialers' priorities.
type OutboundPriorities struct {
	Outbound string           `json:"outbound"`
	Dialers  []DialerPriority `json:"dialers"`
}

// DialerPriority is one dialer's priority state inside a group.
type DialerPriority struct {
	Subtag       string `json:"subtag,omitempty"`
	Name         string `json:"name"`
	Priority     int    `json:"priority"`
	CondPriority string `json:"cond_priority,omitempty"`
}

// LookupResult mirrors control.IpDomainLookupResult for JSON.
type LookupResult struct {
	QName string `json:"qname"`
	TTL   string `json:"ttl"`
}

// StaticEntry mirrors config.DnsStaticEntry for JSON.
type StaticEntry struct {
	A    []string `json:"a,omitempty"`
	AAAA []string `json:"aaaa,omitempty"`
	TXT  []string `json:"txt,omitempty"`
	TTL  uint32   `json:"ttl"`
}

// Ops triggers lifecycle operations. It is implemented by cmd-side glue that
// reuses the exact same signal + progress-file protocol the dae CLI commands
// use, so reload/update behave identically to `dae reload` / `dae update-sub`.
type Ops interface {
	// Reload triggers a config reload; it returns after the operation finished
	// (success or failure) with the error text ("" on success).
	Reload(ctx context.Context) error
	// UpdateSubs / UpdateDns / UpdateRouting mirror `dae update sub|dns|routing`:
	// each sends the daemon its progress-file discriminator and waits for that
	// operation's own terminal code.
	UpdateSubs(ctx context.Context) error
	UpdateDns(ctx context.Context) error
	UpdateRouting(ctx context.Context) error
	// Restart asks the system to restart the dae service. It must return
	// immediately (the process is about to die); the HTTP layer answers 202.
	Restart(ctx context.Context) error
}

// Files serves the config file and logs.
type Files interface {
	ConfigPath() string
	LogPath() string
	ReadConfig() ([]byte, error)
	WriteConfig(content []byte) error
	// TailLogStream writes the last lines lines as plain text with constant
	// memory (two-pass, no intermediate joins).
	TailLogStream(w io.Writer, lines int) error
	// LogEventsCount counts the matching lines in the window without
	// per-line allocations (used for pagination headers).
	LogEventsCount(filter LogFilter) (int, error)
	// LogEventsPage streams one page of matching lines as raw text with
	// constant memory. total comes from LogEventsCount.
	LogEventsPage(w io.Writer, filter LogFilter, total int) error
	LogEvents(filter LogFilter) ([]LogEvent, int, error)
}

// CloseStatus is the outcome of closing one connection. "Not found" and "not
// established yet" are different answers: a connection that was accepted but
// has not been dialled still exists, it just has nothing to close.
type CloseStatus int

const (
	// CloseNotFound: no such connection (already gone, or a wrong id).
	CloseNotFound CloseStatus = iota
	// CloseNotEstablished: the connection exists but is still being set up.
	CloseNotEstablished
	// CloseOK: the connection was closed.
	CloseOK
)

// ConnectionCloseFilter selects which connections a bulk DELETE closes. At
// least one selector must be set unless All is true: a bare DELETE that wipes
// every connection has to be asked for explicitly.
type ConnectionCloseFilter struct {
	All      bool
	Network  string // "tcp" / "udp" / "" = any
	Outbound string // outbound name / "" = any
	Src      string // source IP without the port / "" = any
}

// Empty reports whether the filter selects nothing in particular.
func (f ConnectionCloseFilter) Empty() bool {
	return !f.All && f.Network == "" && f.Outbound == "" && f.Src == ""
}

// ConnectionUpdate is one row of a connection delta: the current counters of a
// connection whose up/down changed since the previous tick. Values are
// absolute, not increments, so a dropped line cannot make the client drift.
type ConnectionUpdate struct {
	ID   uint64 `json:"id"`
	Up   int64  `json:"up"`
	Down int64  `json:"down"`
}

// ConnectionDiffer produces the connection stream's lines: a full snapshot for
// the client's first render, then only the rows that changed.
type ConnectionDiffer interface {
	// Snapshot returns every live connection (the first stream line).
	Snapshot() []ConnectionEntry
	// Next appends the changed rows and vanished ids to the caller's slices and
	// returns them. Both slices are reused across ticks, so a steady-state tick
	// allocates nothing; the caller must not keep them past the next call.
	Next(changes []ConnectionUpdate, removed []uint64) ([]ConnectionUpdate, []uint64)
}

// TrafficSample is one traffic reading, in the shape clash's /traffic uses:
// up/down are bytes in the last sampling second, the Totals are cumulative
// since process start. The field names are clash's (camelCase) on purpose --
// this endpoint deliberately mirrors that contract so existing dashboards and
// scripts port over unchanged.
type TrafficSample struct {
	Up        int64 `json:"up"`
	Down      int64 `json:"down"`
	UpTotal   int64 `json:"upTotal"`
	DownTotal int64 `json:"downTotal"`
}

// AuthCookieName is the session cookie set by /api/auth/login. HttpOnly and
// SameSite=Strict: page scripts cannot read it, and cross-site requests never
// carry it, so the value is not exfiltratable via XSS and is CSRF-safe.
const (
	AuthCookieName = "dae_token"
	// AuthCookiePath scopes the cookie to the API so /ui/ requests and any
	// other application on the same host never receive it.
	AuthCookiePath = "/api"
)

// Config is the server configuration.
type Config struct {
	Listen string // host:port, default "127.0.0.1:0" (disabled)
	Token  string // bearer token; empty disables the server
	// UIDir serves static dashboard files under /ui/ without authentication,
	// the way mihomo's external-ui does: the page loads first, then its scripts
	// call /api with the token. Empty disables UI hosting.
	UIDir string
}

// Server is the control API HTTP server.
type Server struct {
	cfg   Config
	plane Plane
	ops   Ops
	files Files

	mu     sync.Mutex
	srv    *http.Server
	ln     net.Listener
	closed bool
}

// New creates a server. Nil plane/ops/files disable the corresponding routes
// (the server answers 503 for them), which keeps embedding optional.
func New(cfg Config, plane Plane, ops Ops, files Files) *Server {
	if cfg.Listen == "" {
		cfg.Listen = "127.0.0.1:0"
	}
	return &Server{cfg: cfg, plane: plane, ops: ops, files: files}
}

// Start begins serving. A config with an empty Token still serves, but only
// on loopback — refusing that combination is the caller's (config patch's)
// job, so tests can run without a token.
func (s *Server) Start() (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return "", fmt.Errorf("controlapi: server already stopped")
	}
	ln, err := net.Listen("tcp", s.cfg.Listen)
	if err != nil {
		return "", fmt.Errorf("controlapi: listen %s: %w", s.cfg.Listen, err)
	}
	s.ln = ln
	s.srv = &http.Server{
		Handler:           s.routes(),
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() { _ = s.srv.Serve(ln) }()
	return ln.Addr().String(), nil
}

// Close shuts the server down.
func (s *Server) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	s.closed = true
	if s.srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = s.srv.Shutdown(ctx)
	}
}

// routes builds the mux. Only /api passes through auth; /ui/ serves static
// dashboard files unauthenticated (clash external-ui style: the page must load
// before any token can be attached to its fetches).
func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()
	if s.cfg.UIDir != "" {
		s.registerUI(mux)
	}
	// The auth endpoints must live OUTSIDE the authenticated submux: login is
	// the request that earns the credential, wrapping it in auth() would make
	// it unreachable. They enforce their own rules (login refuses when no
	// token is configured; logout only clears a cookie).
	api := http.NewServeMux()
	s.register(api)
	mux.Handle("/api/", s.auth(api))
	s.registerAuth(mux)
	return mux
}

// auth wraps the handler with bearer-token verification. The token comes
// from the Authorization header (bearer scheme); ?token=<value> is accepted
// as well so a browser address bar can call read-only endpoints without an
// extension. Prefer the header: a query token can end up in access logs.
func (s *Server) auth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.cfg.Token == "" {
			writeErr(w, http.StatusForbidden, "api_token_unconfigured",
				"the control API is enabled without a token; set api.token")
			return
		}
		if s.tokenOk(r) {
			next.ServeHTTP(w, r)
			return
		}
		writeErr(w, http.StatusUnauthorized, "unauthorized", "bad or missing token")
	})
}

// tokenOk accepts three credential channels, most to least preferred:
// the Authorization header (scripts, Prometheus), the session cookie set by
// POST /api/auth/login (browser, HttpOnly so page scripts cannot read it), and
// the ?token= query (address bar; ends up in access logs, so last resort).
func (s *Server) tokenOk(r *http.Request) bool {
	auth := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if strings.HasPrefix(auth, prefix) && auth[len(prefix):] == s.cfg.Token {
		return true
	}
	if cookie, err := r.Cookie(AuthCookieName); err == nil && cookie.Value == s.cfg.Token {
		return true
	}
	return r.URL.Query().Get("token") == s.cfg.Token
}

// ---- shared JSON helpers ----

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func writeErr(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]string{"error": code, "message": msg})
}

// errAdapter converts (status, error) returns into JSON error responses.
func errAdapter(status int) func(http.ResponseWriter, error) {
	return func(w http.ResponseWriter, err error) {
		writeErr(w, status, "bad_request", err.Error())
	}
}

func readJSONBody[T any](r *http.Request, dst *T, limit int64) error {
	if limit <= 0 {
		limit = 1 << 20
	}
	r.Body = http.MaxBytesReader(nil, r.Body, limit)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("invalid JSON body: %w", err)
	}
	return nil
}
