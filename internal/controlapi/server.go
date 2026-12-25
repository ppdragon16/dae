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
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/dae/internal/dnstop"
	"github.com/daeuniverse/dae/internal/metricshistory"
)

// Plane is the subset of *control.ControlPlane the API needs. Keeping it an
// interface makes the server testable without a real control plane.
type Plane interface {
	// Redirects lists every outbound in config order with its redirect target
	// ("" = none). An ordered slice, not a map: /api/redirects is a list and map
	// iteration order would reshuffle the dashboard rows on every refresh.
	Redirects() []RedirectEntry
	SetRedirect(from, to string) error // to == "" clears
	// Priorities
	PrioritiesSnapshot() []OutboundPriorities
	RetiredDialers() []RetiredDialer
	SetPriority(outbound, dialerName, subtag, priority string) (int, error)
	// FilterLineText returns the canonical text of a config filter line as the
	// daemon parsed it, so a write-back can verify the line has not moved.
	FilterLineText(outbound string, line int) (string, bool)
	// ResolvePriorityOwner reports which config filter line owns a dialer's
	// priority, how many dialers that line covers, and the spec to write back.
	ResolvePriorityOwner(outbound, dialerName, subtag string) (lineIndex, dialersOnLine int, spec string, err error)
	// Lookup
	LookupDomainsByIP(ipStr string) ([]LookupResult, error)
	// Explain evaluates a live routing matcher -- traffic, DNS request or DNS
	// response, according to the request kind -- without touching the datapath
	// or any cache, and reports the rule that decided it together with the
	// per-condition trace.
	Explain(req ExplainRequest) (ExplainResult, error)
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
	// WriteRealtime writes the per-second dashboard payload as JSON straight to
	// w (the overview polls it every second): the memory gauges, the global
	// per-second traffic rate and one row per outbound (connection count with
	// its outbound|subtag breakdown, the selected dialer's RTT and the
	// selection fields, the outbound's traffic rate).
	WriteRealtime(w io.Writer) error
	// NewConnectionDiffer starts a streaming view of the connection table: one
	// snapshot, then per-second deltas. Every stream gets its own differ so
	// concurrent dashboards never steal each other's changes.
	NewConnectionDiffer() ConnectionDiffer
	// CloseConnections closes every connection matching the filter and reports
	// how many closed and how many could not.
	CloseConnections(filter ConnectionCloseFilter) (closed, failed int)
}

// RedirectEntry is one outbound and where it redirects to.
type RedirectEntry struct {
	Outbound string `json:"outbound"`
	Redirect string `json:"redirect,omitempty"`
}

// ConnectionEntry is one live proxied flow as seen by the control API: a TCP
// relay or a UDP endpoint (Network says which).
type ConnectionEntry struct {
	ID      uint64 `json:"id"`
	Network string `json:"network"` // "tcp" or "udp"
	Src     string `json:"src"`
	// Mac is the client's NIC as the datapath saw it. It is what the panels use
	// to name a device when the address alone says nothing (an IPv6 privacy
	// address has no lease), and it is the same value the log line carries.
	Mac      string `json:"mac,omitempty"`
	Dst      string `json:"dst"`
	Outbound string `json:"outbound"`
	Dialer   string `json:"dialer,omitempty"`
	Domain   string `json:"domain,omitempty"`
	// DialerRetired marks a connection whose dialer wrapper has been retired
	// (its outbound was removed, or the wrapper was replaced) while the
	// connection is still draining. The connections panel marks the Dialer cell.
	DialerRetired bool `json:"dialer_retired,omitempty"`
	// RTTMs is the connection's post-dial round trip (first client write ->
	// first upstream read), 0 when no round trip has been observed yet.
	RTTMs int64 `json:"rtt_ms,omitempty"`
	Up    int64 `json:"up"`
	Down  int64 `json:"down"`
	Start int64 `json:"start_unix_ms"`
}

// OutboundPriorities is one outbound group with its dialers' priorities.
type OutboundPriorities struct {
	Outbound string           `json:"outbound"`
	Dialers  []DialerPriority `json:"dialers"`
	// Selected maps a network type ("tcp4", "tcp6", "udp4", "udp6") to the
	// dialer name the group currently picks for it; absent when nothing alive.
	Selected map[string]string `json:"selected,omitempty"`
}

// DialerPriority is one dialer's priority state inside a group.
type DialerPriority struct {
	// Owner identifies the config `filter:` line that defined this dialer's
	// annotation, as "<outbound>#<lineIndex>". Dialers sharing an owner share
	// one priority definition: the panel renders them as one editable row group
	// and persistence rewrites that single line.
	Owner string `json:"owner,omitempty"`
	// PrioritySpec is the same value in config syntax, e.g. "0,2(,300ms)" --
	// what the panel shows/edits and what gets written back to the file.
	PrioritySpec string `json:"priority_spec"`
	Subtag       string `json:"subtag,omitempty"`
	Name         string `json:"name"`
	// MetricID is the dialer wrapper instance ID present in dialer-scoped
	// metrics. The dashboard uses it to prefer the live wrapper's RTT over a
	// retired wrapper with the same dialer name.
	MetricID string `json:"metric_id,omitempty"`
	// Priority is the annotation's fixed value -- what SetPriority writes back,
	// so an editor must use this one.
	Priority int `json:"priority"`
	// PrioritySet is false when the owning filter line has no `priority:`
	// annotation: Priority/PrioritySpec then carry the default (0), and an
	// editor should leave the line untouched instead of writing it back.
	PrioritySet  bool   `json:"priority_set"`
	CondPriority string `json:"cond_priority,omitempty"`
	// CurrentPriority is the priority sorting applies right now: conditional
	// priorities resolve against the observed latency, so this differs from
	// Priority when a latency-conditioned rule is active.
	CurrentPriority int `json:"current_priority"`
	// AddLatencyMs is the add_latency annotation in milliseconds (may be
	// negative); sorting uses latency + this.
	AddLatencyMs int64 `json:"add_latency_ms"`
	// Latencies live in /api/metrics (dae_check_latency / dae_check_moving_
	// latency), which carries every network type, so this payload does not
	// duplicate them.
	// Networks is the connectivity-check support matrix as compact letters:
	// t4/t6/u4/u6 in that order ("t46u4"). Empty means nothing is supported,
	// i.e. the dialer is not usable.
	Networks string `json:"networks"`
	// Alive is the dialer's overall liveness (same flag eBPF short-circuits on).
	Alive bool `json:"alive"`
}

// RetiredDialer is a wrapper no group selects any more but which still serves
// established connections or UDP endpoints. ActiveConnections counts those.
type RetiredDialer struct {
	Name              string `json:"name"`
	ActiveConnections int    `json:"active_connections"`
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
	// UpdateSubs / UpdateDns / UpdateRouting / UpdateGlobal / UpdateApi mirror
	// `dae update sub|dns|routing|global|api`. The first four send the daemon a
	// progress-file discriminator and wait for that operation's terminal code.
	// UpdateApi returns after the signal is sent because applying it restarts
	// the control API server itself.
	UpdateSubs(ctx context.Context) error
	UpdateDns(ctx context.Context) error
	UpdateRouting(ctx context.Context) error
	UpdateGlobal(ctx context.Context) error
	UpdateApi(ctx context.Context) error
	// UpdateSmart compares the config file with the live config and applies
	// changed hot-updatable sections, falling back to a full reload if needed.
	UpdateSmart(ctx context.Context) error
	// Restart asks the system to restart the dae service. It must return
	// immediately (the process is about to die); the HTTP layer answers 202.
	Restart(ctx context.Context) error
}

// Files serves the config file and logs.
type Files interface {
	ConfigPath() string
	LogPath() string
	WriteConfig(content []byte) error
	// ConfigFiles lists the entry config plus the split-config fragments the
	// panel may edit (entry, included files, other .dae in include dirs).
	ConfigFiles() ([]ConfigFile, error)
	// ReadConfigFile reads one listed file; the name must be listed.
	ReadConfigFile(name string) ([]byte, error)
	// WriteConfigFile validates and saves one listed file, rolling back an
	// include fragment whose combination with the entry no longer loads.
	WriteConfigFile(name string, content []byte) error
	// FindGroupFile returns the one editable file that defines a group.
	FindGroupFile(group string) (name string, content []byte, err error)
	// FindSectionFile returns the one editable file that defines a top-level
	// section such as dns.
	FindSectionFile(section string) (name string, content []byte, err error)
	// PatchConfigFile re-reads a file, applies edit to its text and saves the
	// result through the validated write path.
	PatchConfigFile(name string, edit func(content string) (string, error)) error
	// TailLogStream writes the last lines lines as plain text with constant
	// memory (two-pass, no intermediate joins).
	TailLogStream(w io.Writer, lines int) error
	// LogFileSize reports the log's current size (rotation detection).
	LogFileSize() (int64, error)
	// LogReadFrom returns up to max bytes of the log starting at offset.
	LogReadFrom(offset, max int64) ([]byte, error)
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
	// IDs, when non-empty, restricts the close to exactly these connections.
	// The dashboard uses it to close "what the user is looking at" (a filtered
	// table) instead of either everything or a single row.
	IDs []uint64
}

// Empty reports whether the filter selects nothing in particular.
func (f ConnectionCloseFilter) Empty() bool {
	return !f.All && f.Network == "" && f.Outbound == "" && f.Src == "" && len(f.IDs) == 0
}

// ConnectionUpdate is one row of a connection delta: the current counters of a
// connection whose up/down changed since the previous tick, or whose
// dialer_retired state flipped. Values are absolute, not increments, so a
// dropped line cannot make the client drift.
type ConnectionUpdate struct {
	ID   uint64 `json:"id"`
	Up   int64  `json:"up"`
	Down int64  `json:"down"`
	// DialerRetired is present only when the retired flag changed since the
	// previous tick. That can happen while the counters stay put (a dialer
	// retired while its connection was idle), so it travels in changes rather
	// than waiting for an `added` row.
	DialerRetired *bool `json:"dialer_retired,omitempty"`
	// RTTMs is present only when the connection's round trip was measured since
	// the previous tick (the first upstream exchange arrives after the row was
	// added).
	RTTMs *int64 `json:"rtt_ms,omitempty"`
}

// ConnectionDiffer produces the connection stream's lines: a full snapshot for
// the client's first render, then the rows that changed, the rows that appeared
// and the ids that vanished.
type ConnectionDiffer interface {
	// Snapshot returns every live connection (the first stream line).
	Snapshot() []ConnectionEntry
	// Next appends the changed counters, the newly appeared rows and the vanished
	// ids to the caller's slices and returns them. New rows are full entries so
	// the client can insert them without a refetch; removed only carries ids --
	// the client keeps whatever last values it stored for those rows (the final
	// counters are not needed to show a closed row). All slices are reused across
	// ticks, so a steady-state tick allocates nothing; the caller must not keep
	// them past the next call.
	Next(changes []ConnectionUpdate, added []ConnectionEntry, removed []uint64) ([]ConnectionUpdate, []ConnectionEntry, []uint64)
}

// TrafficSample is one traffic reading: cumulative bytes per direction since
// process start. Rates are NOT included -- a rate is the difference between two
// samples, so a client divides the delta by its own elapsed time. That keeps the
// number correct when a poll is late or dropped, and removes the need for a
// server-side one-second sampler. The field names stay clash's camelCase.
type TrafficSample struct {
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
	// History is the metrics time series behind /api/metrics/history; nil
	// disables both the endpoint and the pre-scrape sampling hook.
	History *metricshistory.Recorder
	// DnsTop is the DNS "top domains" table behind /api/dns; nil disables the
	// endpoint (collection is configured separately, see api.dns_top_dir).
	DnsTop *dnstop.Recorder
	// StartedAt is the daemon's start time, reported by /api/status so a
	// dashboard can label a cumulative number ("since ..."). Zero omits it.
	StartedAt time.Time
	// LogStreamInterval is the tick of the streaming log tail (default 1s).
	// Tests shorten it; the daemon leaves it zero.
	LogStreamInterval time.Duration
	// ClientsFile is an optional "IP-or-MAC name" file for the dashboard's
	// client labels: names the host itself cannot resolve (a WireGuard peer on
	// 10.0.0.3 has no lease and a zero MAC, but the operator knows its name).
	ClientsFile string
	// ClientsLeases overrides the dnsmasq lease file the labels are read from.
	// Empty probes the common locations (/tmp/dhcp.leases on OpenWrt,
	// /var/lib/misc/dnsmasq.leases on the distributions).
	ClientsLeases string
	// ClientsHosts overrides the fixed name/mac/ip file (UCI "config host"
	// blocks or ethers-style lines). Empty uses /etc/config/dhcp.
	ClientsHosts string
	// LogLevel is the daemon's configured global.log_level. The parsed log
	// panel reads the info-level connection records, so above info there is
	// nothing to show: /api/log/events answers 409 instead of a stream of
	// unrelated warnings and errors.
	LogLevel string
	// Clients overrides the address -> name resolver. Tests inject a table; the
	// daemon leaves it nil and the resolver reads the host's lease/neighbour
	// tables.
	Clients func() map[string]ClientName
}

// Server is the control API HTTP server.
type Server struct {
	cfg         Config
	tokenHash   [32]byte // precomputed sha256.Sum256([]byte(cfg.Token))
	authLimiter *loginBuckets
	planeMu     sync.RWMutex
	plane       Plane
	ops         Ops
	files       Files
	clients     *clientsResolver // address -> name for the panels

	// endpoints is the static "METHOD /path" listing served by /api/status.
	// The route table never changes after construction, so it is built once
	// instead of once per poll.
	endpoints []string

	// logLevel overrides cfg.LogLevel after a hot global update. Nil keeps the
	// startup value (which tests may also set directly on cfg).
	logLevel atomic.Pointer[string]

	mu         sync.Mutex
	srv        *http.Server
	ln         net.Listener
	baseCancel context.CancelFunc
	closed     bool
}

// SetPlane swaps the active ControlPlane served by this API instance so live
// HTTP requests (including POST /api/config/reload) stay alive across a reload
// without observing a closed plane.
func (s *Server) SetPlane(p Plane) {
	s.planeMu.Lock()
	s.plane = p
	s.planeMu.Unlock()
}

func (s *Server) currentPlane() Plane {
	s.planeMu.RLock()
	p := s.plane
	s.planeMu.RUnlock()
	return p
}

// SetLogLevel updates the reported log level after a hot global update.
func (s *Server) SetLogLevel(level string) {
	s.logLevel.Store(&level)
}

func (s *Server) currentLogLevel() string {
	if p := s.logLevel.Load(); p != nil {
		return *p
	}
	return s.cfg.LogLevel
}

// New creates a server. Nil plane/ops/files disable the corresponding routes
// (the server answers 503 for them), which keeps embedding optional.
func New(cfg Config, plane Plane, ops Ops, files Files) *Server {
	if cfg.Listen == "" {
		cfg.Listen = "127.0.0.1:0"
	}
	s := &Server{
		cfg:         cfg,
		tokenHash:   sha256.Sum256([]byte(cfg.Token)),
		authLimiter: newLoginBuckets(),
		plane:       plane,
		ops:         ops,
		files:       files,
	}
	if cfg.Clients == nil {
		s.clients = newClientsResolver(cfg.ClientsLeases, cfg.ClientsHosts, cfg.ClientsFile)
	}
	s.endpoints = s.apiEndpoints()
	return s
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
	baseCtx, baseCancel := context.WithCancel(context.Background())
	s.baseCancel = baseCancel
	s.srv = &http.Server{
		Handler:           s.routes(),
		ReadHeaderTimeout: 5 * time.Second,
		BaseContext:       func(net.Listener) context.Context { return baseCtx },
	}
	go func() { _ = s.srv.Serve(ln) }()
	return ln.Addr().String(), nil
}

// Close shuts the server down, cancelling any long-lived streaming request
// contexts so Shutdown completes promptly instead of stalling or leaking them.
func (s *Server) Close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	srv := s.srv
	baseCancel := s.baseCancel
	s.mu.Unlock()

	if baseCancel != nil {
		baseCancel()
	}
	if srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil {
			_ = srv.Close()
		}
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
	mount(api, s.apiRoutes())
	mux.Handle("/api/", withNoStore(withPrettyFlag(s.auth(api))))
	mount(mux, s.authRoutes())
	return mux
}

func (s *Server) limiter() *loginBuckets {
	if s.authLimiter != nil {
		return s.authLimiter
	}
	return loginLimiter
}

// hasTokenCredential reports whether the request presented any token channel
// (Authorization header, session cookie, or ?token= query parameter).
func (s *Server) hasTokenCredential(r *http.Request) bool {
	if r.Header.Get("Authorization") != "" {
		return true
	}
	if _, err := r.Cookie(AuthCookieName); err == nil {
		return true
	}
	return strings.Contains(r.URL.RawQuery, "token=")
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
		presented := s.hasTokenCredential(r)
		if presented {
			ip := clientIP(r)
			now := time.Now()
			lim := s.limiter()
			if !lim.hasToken(ip, now) {
				time.Sleep(250 * time.Millisecond)
				writeErr(w, http.StatusTooManyRequests, "too_many_attempts",
					"too many authentication attempts; retry later")
				return
			}
			ok := s.tokenOk(r)
			if !lim.commitAttempt(ip, now, ok) {
				time.Sleep(250 * time.Millisecond)
				writeErr(w, http.StatusTooManyRequests, "too_many_attempts",
					"too many authentication attempts; retry later")
				return
			}
			if ok {
				next.ServeHTTP(w, r)
				return
			}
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
	if strings.HasPrefix(auth, prefix) && s.matchToken(auth[len(prefix):]) {
		return true
	}
	if cookie, err := r.Cookie(AuthCookieName); err == nil && s.matchToken(cookie.Value) {
		return true
	}
	// Parsing the query allocates a map; dashboards authenticate with the
	// cookie, and plain polls carry no query at all, so only pay when the raw
	// string could actually name a token.
	if raw := r.URL.RawQuery; strings.Contains(raw, "token=") {
		return s.matchToken(r.URL.Query().Get("token"))
	}
	return false
}

// matchToken compares candidate against the server's precomputed SHA-256 token
// digest in constant time without rehashing s.cfg.Token on every request.
func (s *Server) matchToken(candidate string) bool {
	h := sha256.Sum256([]byte(candidate))
	return subtle.ConstantTimeCompare(h[:], s.tokenHash[:]) == 1
}

// constEq compares two secrets in constant time without leaking length,
// allowing trailing NUL bypasses, or allocating padding proportional to the
// attacker's input length. Both inputs are hashed to fixed 32-byte SHA-256
// digests and compared with subtle.ConstantTimeCompare.
func constEq(a, b string) bool {
	ha := sha256.Sum256([]byte(a))
	hb := sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(ha[:], hb[:]) == 1
}

// ---- shared JSON helpers ----

// prettyResponseWriter remembers whether this request asked for indented JSON.
// Indentation costs real bytes and CPU on the large responses (3.5x memory and
// 1.9x time for a 100-connection table, measured), so it is opt-in: `?pretty=1`.
//
// Flush and Unwrap are forwarded so the NDJSON streams and http.ResponseController
// keep working through the wrapper.
type prettyResponseWriter struct {
	http.ResponseWriter
	pretty bool
}

func (w *prettyResponseWriter) PrettyJSON() bool { return w.pretty }

func (w *prettyResponseWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *prettyResponseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// withNoStore marks every API response as uncacheable. The dashboards poll these
// endpoints (often once a second) and a browser that heuristically caches a
// response without any cache headers would keep showing a stale body — e.g. an
// old /api/realtime payload after the daemon was upgraded. Handlers that want a
// weaker policy (the Prometheus text) set their own header afterwards.
func withNoStore(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

// withPrettyFlag wraps the API handlers so writeJSON can see the request's choice.
func withPrettyFlag(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(&prettyResponseWriter{ResponseWriter: w, pretty: wantsPrettyJSON(r)}, r)
	})
}

// wantsPrettyJSON reports whether the caller asked for indented output.
func wantsPrettyJSON(r *http.Request) bool {
	if !strings.Contains(r.URL.RawQuery, "pretty=") {
		return false
	}
	switch r.URL.Query().Get("pretty") {
	case "1", "true", "yes":
		return true
	}
	return false
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	if p, ok := w.(interface{ PrettyJSON() bool }); ok && p.PrettyJSON() {
		enc.SetIndent("", "  ")
	}
	_ = enc.Encode(v)
}

func writeErr(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]string{"error": code, "message": msg})
}

// badJSON answers a request whose body could not be read as JSON.
func badJSON(w http.ResponseWriter, err error) {
	writeErr(w, http.StatusBadRequest, "bad_request", err.Error())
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
