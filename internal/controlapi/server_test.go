// SPDX-License-Identifier: AGPL-3.0-only

package controlapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/internal/metricshistory"
	bufpool "github.com/daeuniverse/outbound/pool"
)

// stubPlane implements Plane for handler tests.
type stubPlane struct {
	redirects   map[string]string
	prios       []OutboundPriorities
	lookup      map[string][]LookupResult
	static      map[string]StaticEntry
	staticPut   map[string]StaticEntry
	bufferJSON  json.RawMessage
	closeFilter ConnectionCloseFilter
	// priority persistence: what the stub reports for the owner line.
	prioOwnerLine    int
	prioOwnerDialers int
	prioOwnerSpec    string
	prioOwnerErr     error
	// filterLine is what FilterLineText reports; "" means "unknown, skip".
	filterLine string
	// explainResult/explainErr/explainSeen drive the /api/explain handler.
	explainResult ExplainResult
	explainErr    error
	explainSeen   ExplainRequest
	// retired is what /api/dialers/retired serves.
	retired []RetiredDialer
}

// FilterLineText reports the canned filter line; "" means "do not check".
func (p *stubPlane) FilterLineText(outbound string, line int) (string, bool) {
	if p.filterLine == "" {
		return "", false
	}
	return p.filterLine, true
}

func (p *stubPlane) Redirects() []RedirectEntry {
	// Deterministic order so the test asserts ordering, mirroring the real
	// plane's config-declaration order.
	out := make([]RedirectEntry, 0, len(p.redirects))
	names := make([]string, 0, len(p.redirects))
	for name := range p.redirects {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		out = append(out, RedirectEntry{Outbound: name, Redirect: p.redirects[name]})
	}
	return out
}
func (p *stubPlane) SetRedirect(from, to string) error {
	if from == "nope" {
		return fmt.Errorf("outbound not found: nope")
	}
	if to == "" {
		delete(p.redirects, from)
	} else {
		p.redirects[from] = to
	}
	return nil
}
func (p *stubPlane) PrioritiesSnapshot() []OutboundPriorities { return p.prios }
func (p *stubPlane) RetiredDialers() []RetiredDialer          { return p.retired }
func (p *stubPlane) ResolvePriorityOwner(outbound, dialer, subtag string) (int, int, string, error) {
	if p.prioOwnerErr != nil {
		return 0, 0, "", p.prioOwnerErr
	}
	return p.prioOwnerLine, p.prioOwnerDialers, p.prioOwnerSpec, nil
}

func (p *stubPlane) SetPriority(outbound, dialer, subtag, pri string) (int, error) {
	if outbound == "nope" {
		return 0, fmt.Errorf("outbound not found: nope")
	}
	return 2, nil
}

// explainResult is what Explain returns; explainErr forces the error path.
func (p *stubPlane) Explain(req ExplainRequest) (ExplainResult, error) {
	if p.explainErr != nil {
		return ExplainResult{}, p.explainErr
	}
	p.explainSeen = req
	if p.explainResult.Schema == 0 {
		return ExplainResult{Schema: ExplainSchemaVersion}, nil
	}
	return p.explainResult, nil
}

func (p *stubPlane) LookupDomainsByIP(ip string) ([]LookupResult, error) {
	res, ok := p.lookup[ip]
	if !ok {
		return nil, nil
	}
	return res, nil
}
func (p *stubPlane) StaticEntries() map[string]StaticEntry { return p.static }
func (p *stubPlane) StaticEntry(name string) (StaticEntry, bool) {
	e, ok := p.static[name]
	return e, ok
}
func (p *stubPlane) PutStaticEntry(name string, entry StaticEntry) error {
	if name == "!bad" {
		return fmt.Errorf("invalid entry")
	}
	if p.staticPut == nil {
		p.staticPut = map[string]StaticEntry{}
	}
	p.staticPut[name] = entry
	return nil
}
func (p *stubPlane) BufferStats() json.RawMessage { return p.bufferJSON }

// stubDiffer emits one changed row and one removal on the first tick, then
// nothing, so the stream test can assert both shapes without a live registry.
type stubDiffer struct {
	tick int
}

func (d *stubDiffer) Snapshot() []ConnectionEntry {
	return []ConnectionEntry{{
		ID: 1, Network: "tcp", Src: "192.168.1.10:1234",
		Dst: "example.com:443", Outbound: "proxy", Domain: "example.com",
		Up: 100, Down: 900, Start: 1700000000000,
	}}
}

func (d *stubDiffer) Next(changes []ConnectionUpdate, added []ConnectionEntry, removed []uint64) ([]ConnectionUpdate, []ConnectionEntry, []uint64) {
	d.tick++
	if d.tick == 1 {
		retired := true
		changes = append(changes, ConnectionUpdate{ID: 1, Up: 200, Down: 1800, DialerRetired: &retired})
		added = append(added, ConnectionEntry{
			ID: 9, Network: "udp", Src: "192.168.1.11:5353",
			Dst: "dns.example:53", Outbound: "mix", DialerRetired: true,
			Up: 0, Down: 60, Start: 1700000000000,
		})
		removed = append(removed, 7)
	}
	return changes, added, removed
}

func (p *stubPlane) NewConnectionDiffer() ConnectionDiffer { return &stubDiffer{} }

func (p *stubPlane) CloseConnections(filter ConnectionCloseFilter) (int, int) {
	p.closeFilter = filter
	return 2, 1
}

func (p *stubPlane) TrafficSnapshot() TrafficSample {
	return TrafficSample{UpTotal: 1 << 20, DownTotal: 2 << 20}
}

func (p *stubPlane) WriteRealtime(w io.Writer) error {
	_, err := io.WriteString(w, `{"outbound":[],"traffic":{"down":0,"up":0}}`)
	return err
}

func (p *stubPlane) Connections() []ConnectionEntry {
	return []ConnectionEntry{{
		ID: 1, Network: "tcp", Src: "192.168.1.10:1234",
		Dst: "example.com:443", Outbound: "proxy", Domain: "example.com",
		Up: 100, Down: 900, Start: 1700000000000,
	}}
}

func (p *stubPlane) CloseConnection(id uint64) (CloseStatus, error) {
	switch id {
	case 42:
		return CloseOK, nil
	case 7:
		return CloseNotEstablished, nil
	}
	return CloseNotFound, nil
}

// stubOps implements Ops.
type stubOps struct {
	reloadErr error
	updateErr error
	restarted bool
	updated   map[string]bool
}

func (o *stubOps) Reload(ctx context.Context) error { return o.reloadErr }
func (o *stubOps) UpdateSubs(ctx context.Context) error {
	return o.record("sub")
}
func (o *stubOps) UpdateDns(ctx context.Context) error     { return o.record("dns") }
func (o *stubOps) UpdateRouting(ctx context.Context) error { return o.record("routing") }
func (o *stubOps) UpdateGlobal(ctx context.Context) error  { return o.record("global") }
func (o *stubOps) UpdateApi(ctx context.Context) error     { return o.record("api") }
func (o *stubOps) UpdateSmart(ctx context.Context) error   { return o.record("smart") }
func (o *stubOps) Restart(ctx context.Context) error       { o.restarted = true; return nil }

func (o *stubOps) record(target string) error {
	if o.updated == nil {
		o.updated = map[string]bool{}
	}
	o.updated[target] = true
	return o.updateErr
}

func newTestServerWithFiles(t *testing.T, token string, files Files) (*Server, *stubPlane, *stubOps) {
	t.Helper()
	plane := &stubPlane{
		redirects:  map[string]string{"proxy": "sg"},
		lookup:     map[string][]LookupResult{"1.2.3.4": {{QName: "example.com", TTL: "10s"}}},
		static:     map[string]StaticEntry{"test.com": {A: []string{"1.2.3.4"}, TTL: 300}},
		bufferJSON: json.RawMessage(`{"classes":[]}`),
	}
	ops := &stubOps{}
	s := New(Config{Listen: "127.0.0.1:0", Token: token}, plane, ops, files)
	return s, plane, ops
}

func newTestServer(t *testing.T, token string) (*Server, *stubPlane, *stubOps) {
	t.Helper()
	plane := &stubPlane{
		redirects: map[string]string{"proxy": "sg"},
		prios: []OutboundPriorities{{
			Outbound: "proxy",
			Dialers: []DialerPriority{{
				Name: "n1", Priority: 5, Subtag: "lxy",
				CurrentPriority: 2, AddLatencyMs: -50,
				Networks: "t46u46", Alive: true,
			}},
			Selected: map[string]string{"tcp4": "n1"},
		}},
		lookup:     map[string][]LookupResult{"1.2.3.4": {{QName: "example.com", TTL: "10s"}}},
		static:     map[string]StaticEntry{"test.com": {A: []string{"1.2.3.4"}, TTL: 300}},
		bufferJSON: json.RawMessage(`{"classes":[]}`),
	}
	ops := &stubOps{}
	s := New(Config{Listen: "127.0.0.1:0", Token: token}, plane, ops, nil)
	return s, plane, ops
}

// do runs a request against the server's router directly.
func do(t *testing.T, s *Server, method, path, token, body string) *httptest.ResponseRecorder {
	t.Helper()
	var rd *bytes.Reader
	if body != "" {
		rd = bytes.NewReader([]byte(body))
	} else {
		rd = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, rd)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	s.routes().ServeHTTP(rec, req)
	return rec
}

func TestAuth(t *testing.T) {
	s, _, _ := newTestServer(t, "sekrit")
	if rec := do(t, s, "GET", "/api/status", "", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("no token = %d, want 401", rec.Code)
	}
	if rec := do(t, s, "GET", "/api/status", "wrong", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token = %d, want 401", rec.Code)
	}
	if rec := do(t, s, "GET", "/api/status", "sekrit", ""); rec.Code != http.StatusOK {
		t.Fatalf("good token = %d, want 200", rec.Code)
	}
}

func TestTokenlessServerRefuses(t *testing.T) {
	s, _, _ := newTestServer(t, "")
	rec := do(t, s, "GET", "/api/status", "", "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("tokenless = %d, want 403", rec.Code)
	}
}

func TestRedirects(t *testing.T) {
	s, plane, _ := newTestServer(t, "k")
	rec := do(t, s, "GET", "/api/redirects", "k", "")
	if rec.Code != 200 {
		t.Fatalf("get: %d", rec.Code)
	}
	var entries []map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &entries)
	if len(entries) != 1 || entries[0]["outbound"] != "proxy" {
		t.Fatalf("entries: %v", entries)
	}
	// Order is the plane's, not map iteration order: refreshing must not
	// reshuffle the dashboard rows.
	if _, ok := entries[0]["redirect"]; !ok {
		t.Fatalf("target outbound must carry its redirect: %v", entries[0])
	}

	rec = do(t, s, "PUT", "/api/redirects/proxy", "k", `{"to":"us"}`)
	if rec.Code != 200 || plane.redirects["proxy"] != "us" {
		t.Fatalf("put: %d %v", rec.Code, plane.redirects)
	}
	rec = do(t, s, "PUT", "/api/redirects/nope", "k", `{"to":"us"}`)
	if rec.Code != 400 {
		t.Fatalf("unknown outbound: %d, want 400", rec.Code)
	}
}

func TestPriorities(t *testing.T) {
	s, _, _ := newTestServer(t, "k")
	rec := do(t, s, "GET", "/api/dialers", "k", "")
	if rec.Code != 200 {
		t.Fatalf("get: %d", rec.Code)
	}
	rec = do(t, s, "PUT", "/api/dialers", "k",
		`{"outbound":"proxy","dialer":"n1","priority":"7;domain(geosite:cn)"}`)
	if rec.Code != 200 {
		t.Fatalf("put: %d %s", rec.Code, rec.Body.String())
	}
	var res map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &res)
	if res["matched"] != float64(2) {
		t.Fatalf("matched: %v", res)
	}

	// dae_dialer.html reads the effective priority, the add_latency offset, the
	// check latency, the supported-network mask and the per-network selection
	// from the same payload.
	rec = do(t, s, "GET", "/api/dialers", "k", "")
	var groups []map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &groups)
	if len(groups) != 1 {
		t.Fatalf("groups: %v", groups)
	}
	d := groups[0]["dialers"].([]any)[0].(map[string]any)
	for key, want := range map[string]any{
		"priority":         float64(5), // the editable annotation value
		"current_priority": float64(2), // what sorting applies right now
		"add_latency_ms":   float64(-50),
		"networks":         "t46u46",
		"alive":            true,
	} {
		if d[key] != want {
			t.Fatalf("dialer[%q] = %v, want %v", key, d[key], want)
		}
	}
	if sel := groups[0]["selected"].(map[string]any); sel["tcp4"] != "n1" {
		t.Fatalf("selected: %v", sel)
	}
	// Latency deliberately lives in /api/metrics only.
	if _, ok := d["latency_ms"]; ok {
		t.Fatalf("latency_ms must not be in the dialers payload: %v", d)
	}
	rec = do(t, s, "PUT", "/api/dialers", "k", `{"outbound":"proxy","dialer":"","subtag":"","priority":"1"}`)
	if rec.Code != 400 {
		t.Fatalf("empty dialer+subtag: %d, want 400", rec.Code)
	}
}

func TestLookupAndStatic(t *testing.T) {
	s, _, _ := newTestServer(t, "k")
	rec := do(t, s, "GET", "/api/lookup/1.2.3.4", "k", "")
	if rec.Code != 200 {
		t.Fatalf("lookup: %d", rec.Code)
	}
	rec = do(t, s, "GET", "/api/lookup/9.9.9.9", "k", "")
	if rec.Code != 404 {
		t.Fatalf("unknown ip: %d, want 404", rec.Code)
	}
	rec = do(t, s, "GET", "/api/static", "k", "")
	if rec.Code != 200 {
		t.Fatalf("static list: %d", rec.Code)
	}
	rec = do(t, s, "GET", "/api/static/test.com", "k", "")
	if rec.Code != 200 {
		t.Fatalf("static get: %d", rec.Code)
	}
	// Updating an existing entry works; creating one needs persist (the runtime
	// table is built at parse time).
	rec = do(t, s, "PUT", "/api/static/test.com", "k", `{"a":["5.6.7.8"],"ttl":60}`)
	if rec.Code != 200 {
		t.Fatalf("static put: %d %s", rec.Code, rec.Body.String())
	}
	rec = do(t, s, "PUT", "/api/static/new.com", "k", `{"a":["5.6.7.8"],"ttl":60}`)
	if rec.Code != 400 || !strings.Contains(rec.Body.String(), "does not exist") {
		t.Fatalf("creating without persist: %d %s", rec.Code, rec.Body.String())
	}
	rec = do(t, s, "DELETE", "/api/static/test.com", "k", "")
	if rec.Code != 200 {
		t.Fatalf("static delete existing: %d %s", rec.Code, rec.Body.String())
	}
	rec = do(t, s, "DELETE", "/api/static/old.com", "k", "")
	if rec.Code != 404 {
		t.Fatalf("static delete missing: %d, want 404", rec.Code)
	}
}

func TestLifecycle(t *testing.T) {
	s, _, ops := newTestServer(t, "k")
	rec := do(t, s, "POST", "/api/config/reload", "k", "")
	if rec.Code != 200 {
		t.Fatalf("reload: %d %s", rec.Code, rec.Body.String())
	}
	rec = do(t, s, "POST", "/api/system/restart", "k", "")
	if rec.Code != 202 || !ops.restarted {
		t.Fatalf("restart: %d restarted=%v", rec.Code, ops.restarted)
	}
}

// TestConfigUpdateTargets covers the `dae update sub|dns|routing|global|api`
// endpoints.
func TestConfigUpdateTargets(t *testing.T) {
	s, _, ops := newTestServer(t, "k")
	for _, target := range []string{"sub", "dns", "routing", "global"} {
		rec := do(t, s, "POST", "/api/config/update/"+target, "k", "")
		if rec.Code != 200 {
			t.Fatalf("%s: %d %s", target, rec.Code, rec.Body.String())
		}
		var res map[string]string
		_ = json.Unmarshal(rec.Body.Bytes(), &res)
		if res["target"] != target || res["status"] != "updated" {
			t.Fatalf("%s body: %v", target, res)
		}
	}
	// api update is asynchronous: the request is accepted before the control
	// API server restarts.
	rec := do(t, s, "POST", "/api/config/update/api", "k", "")
	if rec.Code != 202 {
		t.Fatalf("api: %d %s", rec.Code, rec.Body.String())
	}
	var apiRes map[string]string
	_ = json.Unmarshal(rec.Body.Bytes(), &apiRes)
	if apiRes["target"] != "api" || apiRes["status"] != "updating" {
		t.Fatalf("api body: %v", apiRes)
	}
	if !ops.updated["sub"] || !ops.updated["dns"] || !ops.updated["routing"] || !ops.updated["global"] || !ops.updated["api"] {
		t.Fatalf("ops not called: %v", ops.updated)
	}
	// No target compares the config file with the live config (smart update).
	rec = do(t, s, "POST", "/api/config/update", "k", "")
	if rec.Code != 200 {
		t.Fatalf("smart update: %d %s", rec.Code, rec.Body.String())
	}
	var smartRes map[string]string
	_ = json.Unmarshal(rec.Body.Bytes(), &smartRes)
	if smartRes["status"] != "updated" {
		t.Fatalf("smart body: %v", smartRes)
	}
	if !ops.updated["smart"] {
		t.Fatalf("smart update op not called: %v", ops.updated)
	}
	// An unknown target is a 404 with a code, not a silent no-op.
	rec = do(t, s, "POST", "/api/config/update/nope", "k", "")
	if rec.Code != 404 || !strings.Contains(rec.Body.String(), "unknown_target") {
		t.Fatalf("unknown target: %d %s", rec.Code, rec.Body.String())
	}
	// The clash-style path is gone: update-dns is not a cache-only flush.
	if rec := do(t, s, "POST", "/api/dns/flush", "k", ""); rec.Code != 404 {
		t.Fatalf("/api/dns/flush = %d, want 404", rec.Code)
	}
}

func TestGuardWhenUnwired(t *testing.T) {
	// No files wired: config endpoints 503; status still works.
	s := New(Config{Listen: "127.0.0.1:0", Token: "k"}, nil, nil, nil)
	if rec := do(t, s, "GET", "/api/status", "k", ""); rec.Code != 200 {
		t.Fatalf("status: %d", rec.Code)
	}
	if rec := do(t, s, "GET", "/api/config/files", "k", ""); rec.Code != 503 {
		t.Fatalf("config without files: %d, want 503", rec.Code)
	}
	if rec := do(t, s, "GET", "/api/redirects", "k", ""); rec.Code != 503 {
		t.Fatalf("redirects without plane: %d, want 503", rec.Code)
	}
}

// ---- FilesImpl over a temp dir ----

func newFiles(t *testing.T, validate func([]byte) error) *FilesImpl {
	t.Helper()
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.dae")
	log := filepath.Join(dir, "dae.log")
	_ = os.WriteFile(cfg, []byte("global {\n  log_level: info\n}\n"), 0640)
	_ = os.WriteFile(log, []byte(
		`time="x" level=info msg="a"
time="x" level=warning msg="b"
time="x" level=error msg="c fail"
time="x" level=info msg="d fail"
`), 0640)
	return NewFilesImpl(cfg, log, validate)
}

func TestConfigWriteValidatesAndBacksUp(t *testing.T) {
	var rejected bool
	f := newFiles(t, func(b []byte) error {
		if strings.Contains(string(b), "BAD") {
			rejected = true
			return fmt.Errorf("line 3: unknown field")
		}
		return nil
	})
	rec := do(t, filesServer(t, f), "PUT", "/api/config/file?name=config.dae", "k",
		`{"content":"BAD"}`)
	if rec.Code != 400 || !rejected {
		t.Fatalf("bad config: %d rejected=%v", rec.Code, rejected)
	}
	// File unchanged, no bak of the bad content.
	if strings.Contains(mustRead(t, f), "BAD") {
		t.Fatal("bad content must not be written")
	}
	rec = do(t, filesServer(t, f), "PUT", "/api/config/file?name=config.dae", "k",
		`{"content":"global {}"}`)
	if rec.Code != 200 {
		t.Fatalf("good config: %d %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(mustRead(t, f), "global {}") {
		t.Fatal("new content not written")
	}
	if _, err := os.Stat(f.ConfigPath() + ".bak"); err != nil {
		t.Fatalf("no .bak: %v", err)
	}
}

// TestValidateConfigContentUsesDaeSuffix pins the temp-file naming: dae's
// config merger rejects any entry that does not end in .dae, so validating via
// "config.dae.api-validate" rejected every input and config saves always failed.
func TestValidateConfigContentUsesDaeSuffix(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.dae")
	load := func(path string) error {
		if !strings.HasSuffix(path, ".dae") {
			return fmt.Errorf("invalid config filename %v: must has suffix .dae", path)
		}
		if _, err := os.ReadFile(path); err != nil {
			return err
		}
		return nil
	}
	if err := ValidateConfigContent(cfg, []byte("global {}\n"), load); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	if err := ValidateConfigContent(cfg, nil, load); err != nil {
		t.Fatalf("empty config rejected: %v", err)
	}
	// The temp file must not be left behind in the config directory.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		t.Fatalf("temp file left behind: %v", e.Name())
	}
}

// TestWaitForDoneRejectsAnotherOperation pins the rule that a wait only ends on
// its own terminal code. Sending the wrong signal made the daemon reload, and
// the previous "any Done means success" loop reported that as a subscription
// update.
func TestUpdateSmartAcceptsReloadFallback(t *testing.T) {
	dir := t.TempDir()
	progress := filepath.Join(dir, "dae.progress")
	for _, content := range []string{
		string(consts.ReloadDone) + "\nOK",
		string(consts.UpdateSmartDone) + "\nOK",
	} {
		ops := &OpsImpl{
			ProgressPath: progress,
			SignalUpdateSmart: func(context.Context) error {
				return os.WriteFile(progress, []byte(content), 0644)
			},
		}
		if err := ops.UpdateSmart(context.Background()); err != nil {
			t.Fatalf("smart update with %q: %v", content, err)
		}
	}
	ops := &OpsImpl{
		ProgressPath: progress,
		SignalUpdateSmart: func(context.Context) error {
			return os.WriteFile(progress, []byte(string(consts.ReloadError)+"\nboom"), 0644)
		},
	}
	if err := ops.UpdateSmart(context.Background()); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("smart fallback error = %v, want boom", err)
	}
}

func TestWaitForDoneRejectsAnotherOperation(t *testing.T) {
	dir := t.TempDir()
	progress := filepath.Join(dir, "dae.progress")
	run := func(content string) error {
		ops := &OpsImpl{
			ProgressPath: progress,
			SignalUpdateSubs: func(context.Context) error {
				return os.WriteFile(progress, []byte(content), 0644)
			},
		}
		return ops.UpdateSubs(context.Background())
	}

	if err := run(string(consts.UpdateSubDone) + "\nOK"); err != nil {
		t.Fatalf("update-sub done: %v", err)
	}
	err := run(string(consts.UpdateSubError) + "\nboom")
	if err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("update-sub error = %v, want the daemon's message", err)
	}
	err = run(string(consts.ReloadDone) + "\nOK")
	if err == nil || !strings.Contains(err.Error(), "instead of") {
		t.Fatalf("reload result after update-sub = %v, want an error naming the mismatch", err)
	}
}

// UpdateApi must return after sending the signal: applying it restarts the API
// server, so waiting for a terminal progress code would deadlock the request
// until the server shutdown timeout.
func TestUpdateApiDoesNotWaitForProgress(t *testing.T) {
	called := false
	ops := &OpsImpl{SignalUpdateApi: func(context.Context) error {
		called = true
		return nil
	}}
	if err := ops.UpdateApi(context.Background()); err != nil {
		t.Fatalf("UpdateApi: %v", err)
	}
	if !called {
		t.Fatal("SignalUpdateApi was not called")
	}
}

func TestLogEndpoints(t *testing.T) {
	f := newFiles(t, nil)
	s := filesServer(t, f)
	rec := do(t, s, "GET", "/api/log/raw?lines=2", "k", "")
	if rec.Code != 200 || rec.Header().Get("Content-Type") != "text/plain; charset=utf-8" ||
		!strings.Contains(rec.Body.String(), "d fail") {
		t.Fatalf("raw: %d ct=%q body=%q", rec.Code, rec.Header().Get("Content-Type"), rec.Body.String())
	}
	var res map[string]any
	rec = do(t, s, "GET", "/api/log/events?q=fail&level=error&format=json", "k", "")
	_ = json.Unmarshal(rec.Body.Bytes(), &res)
	if res["total_matched"] != float64(1) {
		t.Fatalf("events: %v", res)
	}
	rec = do(t, s, "GET", "/api/log/events?q=fail&format=json", "k", "")
	_ = json.Unmarshal(rec.Body.Bytes(), &res)
	if res["total_matched"] != float64(2) {
		t.Fatalf("events all: %v", res)
	}
	// Default (no format) streams plain text with pagination headers.
	rec = do(t, s, "GET", "/api/log/events?q=fail", "k", "")
	if got := rec.Header().Get("X-Total-Matched"); got != "2" {
		t.Fatalf("events text total = %q, want 2", got)
	}
}

func filesServer(t *testing.T, f *FilesImpl) *Server {
	t.Helper()
	return New(Config{Listen: "127.0.0.1:0", Token: "k"}, nil, nil, f)
}

func mustRead(t *testing.T, f *FilesImpl) string {
	t.Helper()
	b, err := os.ReadFile(f.ConfigPath())
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestConnectionsBulkDelete(t *testing.T) {
	s, plane, _ := newTestServer(t, "k")

	// A bare DELETE must not wipe the table.
	rec := do(t, s, "DELETE", "/api/connections", "k", "")
	if rec.Code != 400 || !strings.Contains(rec.Body.String(), "all=true") {
		t.Fatalf("bare delete: %d %s", rec.Code, rec.Body.String())
	}

	rec = do(t, s, "DELETE", "/api/connections?all=true", "k", "")
	if rec.Code != 200 || !plane.closeFilter.All {
		t.Fatalf("all=true: %d filter=%+v", rec.Code, plane.closeFilter)
	}
	var res map[string]int
	_ = json.Unmarshal(rec.Body.Bytes(), &res)
	if res["closed"] != 2 || res["failed"] != 1 {
		t.Fatalf("counts: %v", res)
	}

	// Filtered forms reach the plane as given.
	rec = do(t, s, "DELETE", "/api/connections?network=UDP&outbound=mix&src=192.168.16.5", "k", "")
	if rec.Code != 200 {
		t.Fatalf("filtered: %d %s", rec.Code, rec.Body.String())
	}
	if f := plane.closeFilter; f.Network != "udp" || f.Outbound != "mix" || f.Src != "192.168.16.5" || f.All {
		t.Fatalf("filter = %+v", f)
	}

	// ids= closes exactly the rows the dashboard is showing (a filtered view),
	// which the free-text filter cannot express server-side.
	rec = do(t, s, "DELETE", "/api/connections?ids=7,9,11", "k", "")
	if rec.Code != 200 {
		t.Fatalf("ids: %d %s", rec.Code, rec.Body.String())
	}
	if f := plane.closeFilter; len(f.IDs) != 3 || f.IDs[0] != 7 || f.IDs[2] != 11 {
		t.Fatalf("ids filter = %+v", f)
	}
	// ids alone is a selector, so it must not need all=true.
	if plane.closeFilter.All {
		t.Fatalf("ids must not imply all: %+v", plane.closeFilter)
	}

	// Bad selectors are rejected instead of matching nothing silently.
	for _, q := range []string{"?network=sctp", "?src=192.168.16.999", "?src=host:1234", "?ids=1,abc,3"} {
		if rec := do(t, s, "DELETE", "/api/connections"+q, "k", ""); rec.Code != 400 {
			t.Fatalf("%s = %d, want 400", q, rec.Code)
		}
	}
	// The single-connection route still works next to it.
	if rec := do(t, s, "DELETE", "/api/connections/42", "k", ""); rec.Code != 200 {
		t.Fatalf("single delete: %d", rec.Code)
	}
}

// TestTrafficTotalsOnly pins /api/traffic's shape: cumulative totals per
// direction, no server-computed rate (clients diff samples and divide by their
// own elapsed time).
func TestTrafficTotalsOnly(t *testing.T) {
	s, _, _ := newTestServer(t, "k")
	rec := do(t, s, "GET", "/api/traffic", "k", "")
	if rec.Code != 200 {
		t.Fatalf("traffic: %d", rec.Code)
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["upTotal"] != float64(1<<20) || body["downTotal"] != float64(2<<20) {
		t.Fatalf("totals: %v", body)
	}
	for _, gone := range []string{"up", "down"} {
		if _, ok := body[gone]; ok {
			t.Fatalf("rate field %q must not be served: %v", gone, body)
		}
	}
	// /api/memory merged into /api/metrics -> the route is gone.
	if rec := do(t, s, "GET", "/api/memory", "k", ""); rec.Code != 404 {
		t.Fatalf("/api/memory = %d, want 404", rec.Code)
	}
}

func TestRetiredDialersEndpoint(t *testing.T) {
	s, plane, _ := newTestServer(t, "k")
	plane.retired = []RetiredDialer{{Name: "n1", ActiveConnections: 2}}
	rec := do(t, s, "GET", "/api/dialers/retired", "k", "")
	if rec.Code != 200 {
		t.Fatalf("retired dialers: %d %s", rec.Code, rec.Body.String())
	}
	var got []RetiredDialer
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(got) != 1 || got[0].Name != "n1" || got[0].ActiveConnections != 2 {
		t.Fatalf("dialers: %+v", got)
	}
	if rec := do(t, s, "GET", "/api/retired", "k", ""); rec.Code != 404 {
		t.Fatalf("old /api/retired = %d, want 404", rec.Code)
	}
}

func TestConnectionsStream(t *testing.T) {
	s, _, _ := newTestServer(t, "k")
	ctx, cancel := context.WithTimeout(context.Background(), 1200*time.Millisecond)
	defer cancel()
	req := httptest.NewRequest("GET", "/api/connections?stream=1", nil).WithContext(ctx)
	req.Header.Set("Authorization", "Bearer k")
	rec := httptest.NewRecorder()
	s.routes().ServeHTTP(rec, req)

	if ct := rec.Header().Get("Content-Type"); ct != "application/x-ndjson" {
		t.Fatalf("content-type = %q", ct)
	}
	lines := strings.Split(strings.TrimRight(rec.Body.String(), "\n"), "\n")
	if len(lines) < 2 {
		t.Fatalf("want snapshot + at least one delta, got %q", rec.Body.String())
	}

	var snapshot struct {
		Type        string            `json:"type"`
		Connections []ConnectionEntry `json:"connections"`
	}
	if err := json.Unmarshal([]byte(lines[0]), &snapshot); err != nil {
		t.Fatalf("snapshot line: %v (%q)", err, lines[0])
	}
	if snapshot.Type != "snapshot" || len(snapshot.Connections) != 1 ||
		snapshot.Connections[0].Dst != "example.com:443" {
		t.Fatalf("snapshot: %+v", snapshot)
	}

	var delta struct {
		Type    string             `json:"type"`
		Added   []ConnectionEntry  `json:"added"`
		Changes []ConnectionUpdate `json:"changes"`
		Removed []uint64           `json:"removed"`
	}
	if err := json.Unmarshal([]byte(lines[1]), &delta); err != nil {
		t.Fatalf("delta line: %v (%q)", err, lines[1])
	}
	if delta.Type != "delta" || len(delta.Changes) != 1 ||
		delta.Changes[0].ID != 1 || delta.Changes[0].Up != 200 || delta.Changes[0].Down != 1800 {
		t.Fatalf("delta changes: %+v", delta)
	}
	if d := delta.Changes[0].DialerRetired; d == nil || !*d {
		t.Fatalf("delta change dialer_retired = %v, want true", delta.Changes[0].DialerRetired)
	}
	if !strings.Contains(lines[1], `"dialer_retired":true`) {
		t.Fatalf("delta line does not serialize dialer_retired: %q", lines[1])
	}
	// 新连接在 delta 里有完整的一行 (id/up/down 之外还有 dst/outbound 等)
	if len(delta.Added) != 1 || delta.Added[0].ID != 9 || delta.Added[0].Dst != "dns.example:53" ||
		delta.Added[0].Outbound != "mix" || delta.Added[0].Down != 60 {
		t.Fatalf("delta added: %+v", delta.Added)
	}
	if !delta.Added[0].DialerRetired {
		t.Fatalf("delta added row lost dialer_retired: %+v", delta.Added[0])
	}
	if len(delta.Removed) != 1 || delta.Removed[0] != 7 {
		t.Fatalf("delta removed: %+v", delta.Removed)
	}
}

func TestTrafficStream(t *testing.T) {
	s, _, _ := newTestServer(t, "k")

	// ?stream=1 holds the connection open and writes one JSON object per line.
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	req := httptest.NewRequest("GET", "/api/traffic?stream=1", nil).WithContext(ctx)
	req.Header.Set("Authorization", "Bearer k")
	rec := httptest.NewRecorder()
	s.routes().ServeHTTP(rec, req)

	if ct := rec.Header().Get("Content-Type"); ct != "application/x-ndjson" {
		t.Fatalf("stream content-type = %q", ct)
	}
	lines := strings.Split(strings.TrimRight(rec.Body.String(), "\n"), "\n")
	if len(lines) == 0 || lines[0] == "" {
		t.Fatalf("stream wrote no sample: %q", rec.Body.String())
	}
	var sample map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &sample); err != nil {
		t.Fatalf("stream line is not JSON: %q (%v)", lines[0], err)
	}
	if sample["upTotal"] != float64(1<<20) || sample["downTotal"] != float64(2<<20) {
		t.Fatalf("stream sample: %v", sample)
	}
	if _, ok := sample["up"]; ok {
		t.Fatalf("stream must not carry a rate: %v", sample)
	}
}

func TestUpdateDnsAndConnections(t *testing.T) {
	s, _, ops := newTestServer(t, "k")
	rec := do(t, s, "POST", "/api/config/update/dns", "k", "")
	if rec.Code != 200 || !ops.updated["dns"] {
		t.Fatalf("update dns: %d updated=%v", rec.Code, ops.updated)
	}
	rec = do(t, s, "GET", "/api/connections", "k", "")
	var res map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &res)
	conns := res["connections"].([]any)
	if len(conns) != 1 || conns[0].(map[string]any)["outbound"] != "proxy" {
		t.Fatalf("connections: %v", res)
	}
	rec = do(t, s, "DELETE", "/api/connections/42", "k", "")
	if rec.Code != 200 {
		t.Fatalf("close 42: %d", rec.Code)
	}
	rec = do(t, s, "DELETE", "/api/connections/999", "k", "")
	if rec.Code != 404 {
		t.Fatalf("close 999: %d, want 404", rec.Code)
	}
	// Accepted but not dialled yet: the connection exists, so 404 ("no such
	// connection") would send the caller looking for the wrong problem.
	rec = do(t, s, "DELETE", "/api/connections/7", "k", "")
	if rec.Code != 409 || !strings.Contains(rec.Body.String(), "not_established") {
		t.Fatalf("close not-established: %d %s", rec.Code, rec.Body.String())
	}
}

// TestUIServedWithoutAuth pins the auth split: /ui/ files load with no token
// (the page must load before its scripts can attach one to /api), while the
// API keeps requiring one.
// TestMetricsNative pins /api/metrics serving the Prometheus exposition
// natively: content-type is the exposition format and the body carries the
// registered series. This is the only metrics listener dae has now.
func TestMetricsNative(t *testing.T) {
	// InitMetrics may not have run in this test binary; register one series.
	common.InitMetrics()
	common.Metrics.HeapInuse = common.NewGauge("test_heap_inuse_kb")
	common.Metrics.HeapInuse.With0().Set(1234)

	s, _, _ := newTestServer(t, "k")
	rec := do(t, s, "GET", "/api/metrics", "k", "")
	if rec.Code != 200 {
		t.Fatalf("metrics: %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "text/plain") {
		t.Fatalf("content-type = %q", ct)
	}
	if !strings.Contains(rec.Body.String(), "test_heap_inuse_kb") {
		t.Fatalf("body missing registered series: %q", rec.Body.String()[:200])
	}
	// Token still required like every /api route.
	if rec := do(t, s, "GET", "/api/metrics", "", ""); rec.Code != 401 {
		t.Fatalf("no token: %d, want 401", rec.Code)
	}

	// ?format=columns: 列格式 (ident 一次 + 一行值) 和 schema hash; 带 hash 命中时
	// 只回值, 不带 ident 行.
	col := do(t, s, "GET", "/api/metrics?format=columns&names=test_heap_inuse_kb", "k", "")
	body := col.Body.String()
	if !strings.HasPrefix(body, "#dae-metrics v1\n#schema-hash ") ||
		!strings.Contains(body, "#schema 1\ntest_heap_inuse_kb\n#values\n1234\n") {
		t.Fatalf("column format wrong:\n%s", body)
	}
	hash := ""
	for _, line := range strings.Split(body, "\n") {
		if rest, ok := strings.CutPrefix(line, "#schema-hash "); ok {
			hash = rest
			break
		}
	}
	if len(hash) != 16 {
		t.Fatalf("no schema hash in the column format:\n%s", body)
	}
	reuse := do(t, s, "GET", "/api/metrics?format=columns&names=test_heap_inuse_kb&schema="+hash, "k", "")
	rb := reuse.Body.String()
	if !strings.Contains(rb, "#schema-reuse\n#values\n1234\n") || strings.Contains(rb, "test_heap_inuse_kb") {
		t.Fatalf("reuse response wrong:\n%s", rb)
	}
}

// TestAuthCookieSession covers the cookie channel end to end: login sets an
// HttpOnly /api-scoped cookie, the cookie authenticates /api routes, logout
// clears it, and a bad token is refused without setting anything.
func TestLoginRateLimit(t *testing.T) {
	s, _, _ := newTestServer(t, "sekrit")
	try := func() int {
		req := httptest.NewRequest("POST", "/api/auth/login", strings.NewReader(`{"token":"wrong"}`))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = "10.9.9.9:5555"
		rec := httptest.NewRecorder()
		s.routes().ServeHTTP(rec, req)
		return rec.Code
	}

	codes := []int{}
	for i := 0; i < loginBurst+2; i++ {
		codes = append(codes, try())
	}
	// 前 loginBurst 次是 401（wrong token 正常应答），之后 429 限流。
	for i, c := range codes {
		want := 401
		if i >= loginBurst {
			want = 429
		}
		if c != want {
			t.Fatalf("attempt %d = %d, want %d (all: %v)", i, c, want, codes)
		}
	}
	// 另一个 IP 不受影响。
	req := httptest.NewRequest("POST", "/api/auth/login", strings.NewReader(`{"token":"wrong"}`))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "10.9.9.8:5555"
	rec := httptest.NewRecorder()
	s.routes().ServeHTTP(rec, req)
	if rec.Code != 401 {
		t.Fatalf("other ip = %d, want 401", rec.Code)
	}
}

func TestQueryIntStrictParse(t *testing.T) {
	r := httptest.NewRequest("GET", "/x?lines=12abc&page=-5", nil)
	if got := queryInt(r, "lines"); got != 0 {
		t.Fatalf(`"12abc" parsed as %d, want 0`, got)
	}
	if got := queryInt(r, "page"); got != -5 {
		t.Fatalf("-5 parsed as %d, want -5 (clamp handles it)", got)
	}
	if got := queryInt(r, "absent"); got != 0 {
		t.Fatalf("absent = %d", got)
	}
}

func TestAuthCookieSession(t *testing.T) {
	s, _, _ := newTestServer(t, "sekrit")
	doRaw := func(method, path, body string, cookie *http.Cookie) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if cookie != nil {
			req.AddCookie(cookie)
		}
		rec := httptest.NewRecorder()
		s.routes().ServeHTTP(rec, req)
		return rec
	}

	// Bad token: 401 and no cookie.
	rec := doRaw("POST", "/api/auth/login", `{"token":"wrong"}`, nil)
	if rec.Code != 401 || len(rec.Result().Cookies()) != 0 {
		t.Fatalf("bad login: %d cookies=%v", rec.Code, rec.Result().Cookies())
	}

	// Good token: 200 + cookie with the right attributes.
	rec = doRaw("POST", "/api/auth/login", `{"token":"sekrit"}`, nil)
	if rec.Code != 200 {
		t.Fatalf("login: %d %s", rec.Code, rec.Body.String())
	}
	var session *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == AuthCookieName {
			session = c
		}
	}
	if session == nil || session.Value != "sekrit" || session.Path != "/api" ||
		!session.HttpOnly || session.SameSite != http.SameSiteStrictMode {
		t.Fatalf("session cookie: %+v", session)
	}

	// The cookie authenticates a protected route (no header, no query).
	rec = doRaw("GET", "/api/status", "", session)
	if rec.Code != 200 {
		t.Fatalf("cookie-authenticated status: %d", rec.Code)
	}
	// And a wrong cookie value does not.
	rec = doRaw("GET", "/api/status", "", &http.Cookie{Name: AuthCookieName, Value: "nope"})
	if rec.Code != 401 {
		t.Fatalf("wrong cookie: %d, want 401", rec.Code)
	}

	// Logout clears the cookie (Max-Age < 0).
	rec = doRaw("POST", "/api/auth/logout", "", session)
	if rec.Code != 200 {
		t.Fatalf("logout: %d", rec.Code)
	}
	var cleared bool
	for _, c := range rec.Result().Cookies() {
		if c.Name == AuthCookieName && c.MaxAge < 0 {
			cleared = true
		}
	}
	if !cleared {
		t.Fatalf("logout did not clear the cookie: %v", rec.Result().Cookies())
	}
}

func TestUIServedWithoutAuth(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte("<h1>panel</h1>"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "assets"), 0750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "assets", "app.js"), []byte("console.log(1)"), 0644); err != nil {
		t.Fatal(err)
	}
	// A symlink pointing outside the UI root must not be served.
	outside := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(outside, []byte("token=abc"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "leak.html")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}

	s := New(Config{Listen: "127.0.0.1:0", Token: "k", UIDir: dir}, nil, nil, nil)
	get := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", path, nil)
		rec := httptest.NewRecorder()
		s.routes().ServeHTTP(rec, req)
		return rec
	}

	if rec := get("/ui"); rec.Code != http.StatusTemporaryRedirect || rec.Header().Get("Location") != "/ui/" {
		t.Fatalf("/ui = %d -> %q", rec.Code, rec.Header().Get("Location"))
	}
	if rec := get("/ui/"); rec.Code != 200 || rec.Body.String() != "<h1>panel</h1>" {
		t.Fatalf("/ui/: %d %q", rec.Code, rec.Body.String())
	}
	// A subdirectory without index.html gets FileServer's listing (the deskcal
	// layout has no index.html, so hard-coding one would 404 the root).
	if rec := get("/ui/assets/"); rec.Code != 200 || !strings.Contains(rec.Body.String(), "app.js") {
		t.Fatalf("/ui/assets/ listing: %d %q", rec.Code, rec.Body.String())
	}
	// The un-slashed subdirectory redirects (FileServer's 301, relative) so
	// relative links keep working.
	if rec := get("/ui/assets"); rec.Code != http.StatusMovedPermanently || rec.Header().Get("Location") != "assets/" {
		t.Fatalf("/ui/assets = %d -> %q", rec.Code, rec.Header().Get("Location"))
	}
	if rec := get("/ui/assets/app.js"); rec.Code != 200 {
		t.Fatalf("asset: %d", rec.Code)
	}
	if rec := get("/ui/missing.html"); rec.Code != 404 {
		t.Fatalf("missing file: %d", rec.Code)
	}
	if rec := get("/ui/leak.html"); rec.Code != 400 {
		t.Fatalf("symlink outside root: %d %q", rec.Code, rec.Body.String())
	}
	// And the API on the same mux still requires the token.
	if rec := get("/api/status"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("/api/status without token = %d, want 401", rec.Code)
	}
	if rec := do(t, s, "GET", "/api/status", "k", ""); rec.Code != http.StatusOK {
		t.Fatalf("/api/status with token = %d", rec.Code)
	}

	if err := ValidateUIDir(dir); err != nil {
		t.Fatalf("valid dir rejected: %v", err)
	}
	if err := ValidateUIDir(filepath.Join(dir, "index.html")); err == nil {
		t.Fatal("file accepted as UI dir")
	}
	if err := ValidateUIDir(filepath.Join(dir, "nope")); err == nil {
		t.Fatal("missing dir accepted")
	}
	if err := ValidateUIDir(""); err != nil {
		t.Fatalf("empty dir must be a no-op: %v", err)
	}
}

func TestQueryTokenAccepted(t *testing.T) {
	s, _, _ := newTestServer(t, "sekrit")
	req := httptest.NewRequest("GET", "/api/status?token=sekrit", nil)
	rec := httptest.NewRecorder()
	s.routes().ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("query token = %d, want 200", rec.Code)
	}
	req = httptest.NewRequest("GET", "/api/status?token=wrong", nil)
	rec = httptest.NewRecorder()
	s.routes().ServeHTTP(rec, req)
	if rec.Code != 401 {
		t.Fatalf("wrong query token = %d, want 401", rec.Code)
	}
}

func TestLogEventsStreaming(t *testing.T) {
	f := newFiles(t, nil)
	// 25 matching lines so the per_page floor (10) leaves real pages.
	var b strings.Builder
	for i := 1; i <= 25; i++ {
		fmt.Fprintf(&b, "time=\"x\" level=info msg=\"line %02d ok\"\n", i)
	}
	if err := os.WriteFile(f.LogPath(), []byte(b.String()), 0640); err != nil {
		t.Fatal(err)
	}
	s := filesServer(t, f)

	rec := do(t, s, "GET", "/api/log/events?per_page=10", "k", "")
	if rec.Code != 200 || rec.Header().Get("Content-Type") != "text/plain; charset=utf-8" {
		t.Fatalf("stream: %d ct=%q", rec.Code, rec.Header().Get("Content-Type"))
	}
	if got := rec.Header().Get("X-Total-Matched"); got != "25" {
		t.Fatalf("X-Total-Matched = %q, want 25", got)
	}
	lines := strings.Split(strings.TrimRight(rec.Body.String(), "\n"), "\n")
	if len(lines) != 10 || !strings.Contains(lines[0], "line 01") || !strings.Contains(lines[9], "line 10") {
		t.Fatalf("page 1 lines = %q", lines)
	}

	// Page 2 is streamed from the page window, so the body holds only the
	// requested page -- not every match in the scanned window.
	rec = do(t, s, "GET", "/api/log/events?per_page=10&page=2", "k", "")
	if got := rec.Header().Get("X-Total-Matched"); got != "25" {
		t.Fatalf("page 2 total = %q", got)
	}
	lines = strings.Split(strings.TrimRight(rec.Body.String(), "\n"), "\n")
	if len(lines) != 10 || !strings.Contains(lines[0], "line 11") || !strings.Contains(lines[9], "line 20") {
		t.Fatalf("page 2 lines = %q", lines)
	}

	// Past the end: empty body, total still reported.
	rec = do(t, s, "GET", "/api/log/events?per_page=10&page=9", "k", "")
	if rec.Body.Len() != 0 || rec.Header().Get("X-Total-Matched") != "25" {
		t.Fatalf("empty page: body=%q total=%q", rec.Body.String(), rec.Header().Get("X-Total-Matched"))
	}

	// ?format=json keeps the structured envelope for older clients.
	rec = do(t, s, "GET", "/api/log/events?per_page=10&page=3&format=json", "k", "")
	var res map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &res)
	if res["total_matched"] != float64(25) || len(res["events"].([]any)) != 5 {
		t.Fatalf("json page 3: %v", res)
	}
}

// TestMetricsCarriesFreshTrafficTotals pins that /api/metrics refreshes the
// traffic gauges at scrape time. A dashboard diffs consecutive samples once a
// second; if the value only moved every 10s, most diffs would read zero.
func TestMetricsCarriesFreshTrafficTotals(t *testing.T) {
	common.InitMetrics()
	s, _, _ := newTestServer(t, "k")

	rec := do(t, s, "GET", "/api/metrics", "k", "")
	if rec.Code != 200 {
		t.Fatalf("metrics: %d", rec.Code)
	}
	body := rec.Body.String()
	// The stub plane reports upTotal=1<<20, downTotal=2<<20.
	if !strings.Contains(body, "dae_traffic_up_bytes 1048576") {
		t.Fatalf("up total missing from exposition")
	}
	if !strings.Contains(body, "dae_traffic_down_bytes 2097152") {
		t.Fatalf("down total missing from exposition")
	}
}

// TestConfigFilesListsSplitLayout covers the split-config panel: the entry file
// plus every fragment the include globs resolve to, plus loose .dae files
// sitting in the include directory (marked as not included).
func TestConfigFilesListsSplitLayout(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.dae")
	log := filepath.Join(dir, "dae.log")
	_ = os.WriteFile(cfg, []byte("include {\n  config.d/*.dae\n}\nglobal {\n  log_level: info\n}\n"), 0640)
	_ = os.WriteFile(log, nil, 0640)
	if err := os.MkdirAll(filepath.Join(dir, "config.d"), 0755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(dir, "config.d", "dns.dae"), []byte("dns {\n}\n"), 0640)
	_ = os.WriteFile(filepath.Join(dir, "config.d", "spare.dae.txt~"), []byte("x"), 0640)
	_ = os.WriteFile(filepath.Join(dir, "config.d", "notes.md"), []byte("x"), 0640)

	s, _, _ := newTestServerWithFiles(t, "k", NewFilesImpl(cfg, log, nil))

	rec := do(t, s, "GET", "/api/config/files", "k", "")
	if rec.Code != 200 {
		t.Fatalf("files: %d %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Entry string       `json:"entry"`
		Files []ConfigFile `json:"files"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Entry != cfg {
		t.Fatalf("entry = %q, want %q", body.Entry, cfg)
	}
	if len(body.Files) != 2 {
		t.Fatalf("files = %+v, want entry + dns fragment", body.Files)
	}
	if body.Files[0].Name != "config.dae" || body.Files[0].Kind != "entry" {
		t.Fatalf("first entry: %+v", body.Files[0])
	}
	if body.Files[1].Name != "config.d/dns.dae" || body.Files[1].Kind != "include" || !body.Files[1].Included {
		t.Fatalf("fragment: %+v", body.Files[1])
	}

	// Reading a listed fragment works; anything else is refused.
	rec = do(t, s, "GET", "/api/config/file?name=config.d/dns.dae", "k", "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "dns {") {
		t.Fatalf("read fragment: %d %s", rec.Code, rec.Body.String())
	}
	for _, bad := range []string{"../config.dae", "/etc/passwd", "config.d/notes.md", "nope.dae"} {
		rec = do(t, s, "GET", "/api/config/file?name="+url.QueryEscape(bad), "k", "")
		if rec.Code != 404 {
			t.Fatalf("read %q = %d, want 404", bad, rec.Code)
		}
	}
}

// TestConfigFileWriteRollsBackUnloadableFragment pins the include-save path: a
// fragment cannot be validated alone, so the write is installed, the entry is
// re-validated as a whole, and a failure restores the previous bytes.
func TestConfigFileWriteRollsBackUnloadableFragment(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.dae")
	log := filepath.Join(dir, "dae.log")
	_ = os.WriteFile(cfg, []byte("include {\n  config.d/*.dae\n}\nglobal {\n  log_level: info\n}\n"), 0640)
	_ = os.WriteFile(log, nil, 0640)
	_ = os.MkdirAll(filepath.Join(dir, "config.d"), 0755)
	frag := filepath.Join(dir, "config.d", "dns.dae")
	_ = os.WriteFile(frag, []byte("dns {\n  upstream {\n    a: 'udp://1.1.1.1:53'\n  }\n}\n"), 0640)

	// The validator rejects content containing "BAD", seeing the fragment
	// through the entry's include glob.
	validate := func(b []byte) error {
		merged := string(b)
		if fb, err := os.ReadFile(frag); err == nil {
			merged += string(fb)
		}
		if strings.Contains(merged, "BAD") {
			return fmt.Errorf("dns: unknown field")
		}
		return nil
	}
	s, _, _ := newTestServerWithFiles(t, "k", NewFilesImpl(cfg, log, validate))

	rec := do(t, s, "PUT", "/api/config/file?name=config.d/dns.dae", "k", `{"content":"dns {\n  BAD\n}\n"}`)
	if rec.Code != 400 {
		t.Fatalf("bad fragment: %d %s", rec.Code, rec.Body.String())
	}
	got, _ := os.ReadFile(frag)
	if strings.Contains(string(got), "BAD") {
		t.Fatal("invalid fragment was left on disk")
	}

	rec = do(t, s, "PUT", "/api/config/file?name=config.d/dns.dae", "k", `{"content":"dns {\n  upstream {\n    b: 'udp://8.8.8.8:53'\n  }\n}\n"}`)
	if rec.Code != 200 {
		t.Fatalf("good fragment: %d %s", rec.Code, rec.Body.String())
	}
	got, _ = os.ReadFile(frag)
	if !strings.Contains(string(got), "8.8.8.8") {
		t.Fatalf("fragment not saved: %q", got)
	}
	// Mode must stay loader-friendly (no group write, nothing for others).
	if fi, err := os.Stat(frag); err == nil {
		if perm := fi.Mode().Perm(); perm&0037 != 0 {
			t.Fatalf("fragment mode = %04o, dae refuses to load it", perm)
		}
	}
}

func TestConfigFileWriteCAS(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.dae")
	log := filepath.Join(dir, "dae.log")
	entryV1 := "include {\n  config.d/*.dae\n}\nglobal {\n  log_level: info\n}\n"
	entryV2 := "include {\n  config.d/*.dae\n}\nglobal {\n  log_level: debug\n}\n"
	fragV1 := "dns {\n  upstream {\n    a: 'udp://1.1.1.1:53'\n  }\n}\n"
	fragV2 := "dns {\n  upstream {\n    b: 'udp://8.8.8.8:53'\n  }\n}\n"
	_ = os.WriteFile(cfg, []byte(entryV1), 0640)
	_ = os.WriteFile(log, nil, 0640)
	if err := os.MkdirAll(filepath.Join(dir, "config.d"), 0755); err != nil {
		t.Fatal(err)
	}
	frag := filepath.Join(dir, "config.d", "dns.dae")
	_ = os.WriteFile(frag, []byte(fragV1), 0640)

	s, _, _ := newTestServerWithFiles(t, "k", NewFilesImpl(cfg, log, nil))

	for _, tc := range []struct {
		name string
		path string
		v1   string
		v2   string
	}{
		{name: "config.dae", path: cfg, v1: entryV1, v2: entryV2},
		{name: "config.d/dns.dae", path: frag, v1: fragV1, v2: fragV2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := do(t, s, "GET", "/api/config/file?name="+url.QueryEscape(tc.name), "k", "")
			if rec.Code != 200 {
				t.Fatalf("GET: %d %s", rec.Code, rec.Body.String())
			}
			var got struct {
				SHA256 string `json:"sha256"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if got.SHA256 != configContentSHA256([]byte(tc.v1)) {
				t.Fatalf("GET sha256 = %q, want %q", got.SHA256, configContentSHA256([]byte(tc.v1)))
			}

			// Matching expect_sha256 succeeds and returns the new digest.
			payload, _ := json.Marshal(map[string]string{
				"content":       tc.v2,
				"expect_sha256": got.SHA256,
			})
			rec = do(t, s, "PUT", "/api/config/file?name="+url.QueryEscape(tc.name), "k", string(payload))
			if rec.Code != 200 {
				t.Fatalf("PUT matching CAS: %d %s", rec.Code, rec.Body.String())
			}
			var saved struct {
				SHA256 string `json:"sha256"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &saved); err != nil {
				t.Fatal(err)
			}
			if saved.SHA256 != configContentSHA256([]byte(tc.v2)) {
				t.Fatalf("PUT sha256 = %q, want %q", saved.SHA256, configContentSHA256([]byte(tc.v2)))
			}

			// Stale expect_sha256 returns 409 without overwriting disk.
			stalePayload, _ := json.Marshal(map[string]string{
				"content":       tc.v1,
				"expect_sha256": got.SHA256,
			})
			rec = do(t, s, "PUT", "/api/config/file?name="+url.QueryEscape(tc.name), "k", string(stalePayload))
			if rec.Code != 409 {
				t.Fatalf("PUT stale CAS = %d %s, want 409", rec.Code, rec.Body.String())
			}
			disk, _ := os.ReadFile(tc.path)
			if string(disk) != tc.v2 {
				t.Fatalf("stale CAS modified disk: %q", disk)
			}

			// Omitting expect_sha256 remains backward-compatible.
			compatPayload, _ := json.Marshal(map[string]string{"content": tc.v1})
			rec = do(t, s, "PUT", "/api/config/file?name="+url.QueryEscape(tc.name), "k", string(compatPayload))
			if rec.Code != 200 {
				t.Fatalf("PUT without CAS: %d %s", rec.Code, rec.Body.String())
			}
		})
	}
}

// TestPriorityPersistWritesOwningAnnotationLine covers the API contract the panel
// relies on: persist=true rewrites the owning filter line, and the response says
// where it landed and how many dialers share that line.
func TestPriorityPersistWritesOwningAnnotationLine(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.dae")
	log := filepath.Join(dir, "dae.log")
	_ = os.WriteFile(cfg, []byte("include {\n  config.d/*.dae\n}\nglobal {\n  log_level: info\n}\n"), 0640)
	_ = os.WriteFile(log, nil, 0640)
	if err := os.MkdirAll(filepath.Join(dir, "config.d"), 0755); err != nil {
		t.Fatal(err)
	}
	groupPath := filepath.Join(dir, "config.d", "group.dae")
	_ = os.WriteFile(groupPath, []byte("group {\n  hk {\n    filter: subtag(sub1) [priority: '0']\n  }\n}\n"), 0640)

	s, plane, _ := newTestServerWithFiles(t, "k", NewFilesImpl(cfg, log, func([]byte) error { return nil }))
	plane.prioOwnerLine = 0
	plane.prioOwnerDialers = 3
	plane.prioOwnerSpec = "0"
	// What the daemon parsed for line 0; the file must still say the same.
	plane.filterLine = "subtag(sub1)"

	rec := do(t, s, "PUT", "/api/dialers", "k",
		`{"outbound":"hk","dialer":"n1","subtag":"lxy","priority":"5,2(,300ms)","persist":true}`)
	if rec.Code != 200 {
		t.Fatalf("put: %d %s", rec.Code, rec.Body.String())
	}
	var body map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if body["persist_error"] != nil {
		t.Fatalf("persist failed: %v", body["persist_error"])
	}
	persisted, ok := body["persisted"].(map[string]any)
	if !ok {
		t.Fatalf("no persisted block: %v", body)
	}
	if persisted["file"] != "config.d/group.dae" || persisted["dialers_on_line"] != float64(3) {
		t.Fatalf("persisted = %v", persisted)
	}
	got, _ := os.ReadFile(groupPath)
	if !strings.Contains(string(got), "[priority: '5,2(,300ms)']") {
		t.Fatalf("annotation not written: %q", got)
	}
}

// TestRedirectPersistWritesGroupLine is the redirect counterpart.
func TestRedirectPersistWritesGroupLine(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.dae")
	log := filepath.Join(dir, "dae.log")
	_ = os.WriteFile(cfg, []byte("group {\n  fb {\n    redirect: mix\n  }\n}\nglobal {\n  log_level: info\n}\n"), 0640)
	_ = os.WriteFile(log, nil, 0640)

	s, _, _ := newTestServerWithFiles(t, "k", NewFilesImpl(cfg, log, func([]byte) error { return nil }))
	// from pins the value the panel saw, so an edit made elsewhere is refused.
	rec := do(t, s, "PUT", "/api/redirects/fb", "k", `{"from":"mix","to":"us","persist":true}`)
	if rec.Code != 200 {
		t.Fatalf("put: %d %s", rec.Code, rec.Body.String())
	}
	got, _ := os.ReadFile(cfg)
	if !strings.Contains(string(got), "redirect: us") {
		t.Fatalf("redirect not written: %q", got)
	}
	// The group block keeps its layout.
	if !strings.Contains(string(got), "  fb {\n") {
		t.Fatalf("layout changed: %q", got)
	}
}

// TestUINoCaching pins that dashboard files are revalidated. The pages and the
// scripts they load are edited and re-uploaded independently, so a cached page
// paired with a fresh script is a real failure mode (it rendered the theme
// switch twice: once from the stale page, once from the new nav).
func TestUINoCaching(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte("<h1>panel</h1>"), 0644); err != nil {
		t.Fatal(err)
	}
	// A script the page loads: the two must never come from different deploys.
	if err := os.WriteFile(filepath.Join(dir, "nav.js"), []byte("// nav"), 0644); err != nil {
		t.Fatal(err)
	}
	s := New(Config{Listen: "127.0.0.1:0", Token: "k", UIDir: dir}, nil, nil, nil)
	for _, path := range []string{"/ui/", "/ui/nav.js"} {
		rec := do(t, s, "GET", path, "", "")
		if rec.Code != 200 {
			t.Fatalf("%s: %d", path, rec.Code)
		}
		if got := rec.Header().Get("Cache-Control"); got != "no-cache" {
			t.Fatalf("%s: Cache-Control = %q, want no-cache", path, got)
		}
	}
}

// TestAPINoStore pins that API responses carry Cache-Control: no-store, so a
// browser never serves a stale polled payload (e.g. an old /api/realtime after
// a daemon upgrade).
func TestAPINoStore(t *testing.T) {
	s := New(Config{Listen: "127.0.0.1:0", Token: "k"}, &stubPlane{}, nil, nil)
	for _, path := range []string{"/api/status", "/api/realtime", "/api/traffic", "/api/dialers"} {
		rec := do(t, s, "GET", path, "k", "")
		if got := rec.Header().Get("Cache-Control"); got != "no-store" {
			t.Fatalf("%s: Cache-Control = %q, want no-store", path, got)
		}
	}
}

// TestStaticEntryPersist covers both persistence shapes: updating an existing
// entry, and creating one (which is only possible through the config, so it also
// re-applies the dns section).
func TestStaticEntryPersist(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.dae")
	log := filepath.Join(dir, "dae.log")
	_ = os.WriteFile(cfg, []byte("dns {\n  static {\n    nas {\n      a: '192.168.16.42'\n      ttl: 600\n    }\n  }\n  upstream {\n    local: 'udp://127.0.0.1:53'\n  }\n}\nglobal {\n  log_level: info\n}\n"), 0640)
	_ = os.WriteFile(log, nil, 0640)

	s, plane, ops := newTestServerWithFiles(t, "k", NewFilesImpl(cfg, log, func([]byte) error { return nil }))
	plane.static = map[string]StaticEntry{
		"nas": {A: []string{"192.168.16.42"}, TTL: 600},
	}

	// Update an existing entry: runtime + config.
	rec := do(t, s, "PUT", "/api/static/nas", "k", `{"a":["192.168.16.43"],"ttl":300,"persist":true}`)
	if rec.Code != 200 {
		t.Fatalf("put: %d %s", rec.Code, rec.Body.String())
	}
	got, _ := os.ReadFile(cfg)
	if !strings.Contains(string(got), "a: '192.168.16.43'") || !strings.Contains(string(got), "ttl: 300") {
		t.Fatalf("existing entry not persisted: %q", got)
	}
	if !strings.Contains(string(got), "  upstream {\n") {
		t.Fatalf("other sections changed: %q", got)
	}

	// A new name is refused without persist...
	rec = do(t, s, "PUT", "/api/static/lab", "k", `{"a":["10.0.0.1"]}`)
	if rec.Code != 400 || !strings.Contains(rec.Body.String(), "does not exist") {
		t.Fatalf("create without persist: %d %s", rec.Code, rec.Body.String())
	}
	// ...and created with it, which also re-applies the dns section.
	rec = do(t, s, "PUT", "/api/static/lab", "k", `{"a":["10.0.0.1"],"ttl":60,"persist":true}`)
	if rec.Code != 200 {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}
	var body map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if body["created"] != true || body["dns_updated"] != true {
		t.Fatalf("create response: %v", body)
	}
	if !ops.updated["dns"] {
		t.Fatalf("creating an entry must re-apply the dns section, updated=%v", ops.updated)
	}
	got, _ = os.ReadFile(cfg)
	if !strings.Contains(string(got), "    lab {\n      a: '10.0.0.1'\n      ttl: 60\n    }") {
		t.Fatalf("new entry not written: %q", got)
	}
}

// TestStaticClearPersistsEmptyEntry pins that clearing keeps the block: it is an
// upstream dns.routing may reference.
func TestStaticClearPersistsEmptyEntry(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.dae")
	log := filepath.Join(dir, "dae.log")
	_ = os.WriteFile(cfg, []byte("dns {\n  static {\n    nas {\n      a: '192.168.16.42'\n      ttl: 600\n    }\n  }\n}\n"), 0640)
	_ = os.WriteFile(log, nil, 0640)

	s, plane, _ := newTestServerWithFiles(t, "k", NewFilesImpl(cfg, log, func([]byte) error { return nil }))
	plane.static = map[string]StaticEntry{"nas": {A: []string{"192.168.16.42"}, TTL: 600}}

	rec := do(t, s, "DELETE", "/api/static/nas?persist=true", "k", "")
	if rec.Code != 200 {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body.String())
	}
	got, _ := os.ReadFile(cfg)
	if strings.Contains(string(got), "192.168.16.42") {
		t.Fatalf("records still in the config: %q", got)
	}
	if !strings.Contains(string(got), "    nas {\n      ttl: 600\n    }") {
		t.Fatalf("entry block was dropped instead of emptied: %q", got)
	}
}

// TestMetricsHistoryEndpoint covers the internal time-series endpoint: the 503
// when the collector is off, the window filter, and the column filter for names.
func TestMetricsHistoryEndpoint(t *testing.T) {
	// No history configured: the endpoint says so instead of pretending to have
	// an empty series.
	s, _, _ := newTestServer(t, "k")
	if rec := do(t, s, "GET", "/api/metrics/history", "k", ""); rec.Code != 503 {
		t.Fatalf("without history: %d, want 503", rec.Code)
	}

	dir := t.TempDir()
	old := time.Now().Add(-2 * time.Hour).Unix()
	fresh := time.Now().Add(-time.Minute).Unix()
	// A file in the on-disk format, named by its first sample's unix time.
	content := "#dae-metrics-history v1\n" +
		"#schema 2\n" +
		"dae_active_connections{x=\"1\"}\n" +
		"dae_rss_kb\n" +
		"#samples\n" +
		strconv.FormatInt(old, 10) + " 3 40000\n" +
		strconv.FormatInt(fresh, 10) + " 4 41000\n"
	if err := os.WriteFile(filepath.Join(dir, strconv.FormatInt(old, 10)+".mh"), []byte(content), 0640); err != nil {
		t.Fatal(err)
	}
	rec := metricshistory.New(dir, 30*time.Second, 64)
	hs := New(Config{Listen: "127.0.0.1:0", Token: "k", History: rec}, nil, nil, nil)

	// A one-hour window drops the two-hour-old sample.
	resp := do(t, hs, "GET", "/api/metrics/history?window=1h", "k", "")
	if resp.Code != 200 {
		t.Fatalf("history: %d %s", resp.Code, resp.Body.String())
	}
	body := resp.Body.String()
	if strings.Contains(body, strconv.FormatInt(old, 10)) {
		t.Fatalf("old sample leaked into a 1h window:\n%s", body)
	}
	if !strings.Contains(body, strconv.FormatInt(fresh, 10)) {
		t.Fatalf("fresh sample missing:\n%s", body)
	}
	if !strings.Contains(body, "#schema 2\ndae_active_connections{x=\"1\"}\ndae_rss_kb\n") {
		t.Fatalf("unfiltered schema wrong:\n%s", body)
	}

	// names= keeps only the requested metric's columns.
	resp = do(t, hs, "GET", "/api/metrics/history?window=24h&names=dae_rss_kb", "k", "")
	body = resp.Body.String()
	if !strings.Contains(body, "#schema 1\ndae_rss_kb\n") {
		t.Fatalf("filtered schema wrong:\n%s", body)
	}
	if strings.Contains(body, "dae_active_connections") {
		t.Fatalf("unrequested column leaked:\n%s", body)
	}
	// schema=<hash>: 已经知道这个 schema 的客户端不再收 ident 行
	hash := ""
	for _, line := range strings.Split(body, "\n") {
		if rest, ok := strings.CutPrefix(line, "#schema-hash "); ok {
			hash = rest
			break
		}
	}
	if len(hash) != 16 {
		t.Fatalf("no #schema-hash in the history response:\n%s", body)
	}
	resp = do(t, hs, "GET", "/api/metrics/history?window=24h&names=dae_rss_kb&schema="+hash, "k", "")
	body = resp.Body.String()
	if !strings.Contains(body, "#schema-reuse\n#samples\n") {
		t.Fatalf("schema hint did not switch to the reuse header:\n%s", body)
	}
	if strings.Contains(body, "dae_rss_kb") {
		t.Fatalf("reuse response still carries the schema lines:\n%s", body)
	}
	if !strings.Contains(body, strconv.FormatInt(fresh, 10)) {
		t.Fatalf("reuse response lost the samples:\n%s", body)
	}

	// 48h 现在是合法上限, 49h 才超界
	for _, q := range []string{"window=abc", "window=-1h", "window=49h"} {
		if rec := do(t, hs, "GET", "/api/metrics/history?"+q, "k", ""); rec.Code != 400 {
			t.Fatalf("%s: %d, want 400", q, rec.Code)
		}
	}
}

// TestStatusReportsUptime pins the two fields a dashboard needs to label a
// cumulative total ("since ..."): started_at and uptime_s. They are omitted when
// the server was built without a start time (tests, embedders).
func TestStatusReportsUptime(t *testing.T) {
	s, _, _ := newTestServer(t, "k")
	var bare map[string]any
	if err := json.Unmarshal(do(t, s, "GET", "/api/status", "k", "").Body.Bytes(), &bare); err != nil {
		t.Fatal(err)
	}
	if _, ok := bare["started_at"]; ok {
		t.Fatalf("started_at should be omitted when unset: %v", bare)
	}

	started := time.Now().Add(-90 * time.Second)
	withUptime := New(Config{Listen: "127.0.0.1:0", Token: "k", StartedAt: started}, nil, nil, nil)
	var body map[string]any
	if err := json.Unmarshal(do(t, withUptime, "GET", "/api/status", "k", "").Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if got := int64(body["started_at"].(float64)); got != started.Unix() {
		t.Fatalf("started_at = %d, want %d", got, started.Unix())
	}
	if up := int64(body["uptime_s"].(float64)); up < 89 || up > 92 {
		t.Fatalf("uptime_s = %d, want ~90", up)
	}
}

// TestLogRawStreamPushesAppends pins the streaming tail: the first message
// carries the starting offset, appended bytes arrive as complete lines, a
// partial line waits for its newline, and a shrinking file produces a reset.
// TestLogRawStat pins the cheap pre-check the raw view uses before downloading:
// a stat, not a scan, so a phone can decide not to pull a big log.
func TestLogRawStat(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "dae.log")
	body := strings.Repeat("line\n", 100)
	if err := os.WriteFile(logPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	s, _, _ := newTestServerWithFiles(t, "k", NewFilesImpl(filepath.Join(dir, "config.dae"), logPath, nil))
	rec := do(t, s, "GET", "/api/log/raw?stat=1", "k", "")
	if rec.Code != 200 {
		t.Fatalf("stat: %d %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Bytes int64 `json:"bytes"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Bytes != int64(len(body)) {
		t.Fatalf("bytes = %d, want %d", out.Bytes, len(body))
	}
	if strings.Contains(rec.Body.String(), "line\n") {
		t.Fatalf("stat must not include the log body: %q", rec.Body.String())
	}
}

func TestLogRawStreamPushesAppends(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.dae")
	logPath := filepath.Join(dir, "dae.log")
	_ = os.WriteFile(cfg, []byte("global {\n  log_level: info\n}\n"), 0640)
	_ = os.WriteFile(logPath, []byte("old line\n"), 0640)

	s, _, _ := newTestServerWithFiles(t, "k", NewFilesImpl(cfg, logPath, func([]byte) error { return nil }))
	s.cfg.LogStreamInterval = 20 * time.Millisecond
	ts := httptest.NewServer(s.routes()) // full middleware: auth + routes
	defer ts.Close()

	req, _ := http.NewRequest("GET", ts.URL+"/api/log/raw?stream=1", nil)
	req.Header.Set("Authorization", "Bearer k")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "ndjson") {
		t.Fatalf("content type = %q", ct)
	}
	// A proxied deployment must not buffer the stream into bursts.
	if got := resp.Header.Get("X-Accel-Buffering"); got != "no" {
		t.Fatalf("X-Accel-Buffering = %q, want no", got)
	}

	dec := json.NewDecoder(resp.Body)
	var first map[string]any
	if err := dec.Decode(&first); err != nil {
		t.Fatalf("started: %v", err)
	}
	if first["type"] != "started" || first["size"].(float64) != float64(len("old line\n")) {
		t.Fatalf("first message = %v", first)
	}

	// Append a complete line and a partial one.
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0640)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("new line\npartial")
	_ = f.Close()

	msg := readStreamMessage(t, dec, 2*time.Second)
	if msg["type"] != "append" {
		t.Fatalf("want append, got %v", msg)
	}
	lines := msg["lines"].([]any)
	if len(lines) != 1 || lines[0] != "new line" {
		t.Fatalf("lines = %v", lines)
	}

	// Finish the partial line: it must arrive as its own line now.
	f, _ = os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0640)
	_, _ = f.WriteString(" line\n")
	_ = f.Close()
	msg = readStreamMessage(t, dec, 2*time.Second)
	if msg["type"] != "append" {
		t.Fatalf("want append, got %v", msg)
	}
	if lines := msg["lines"].([]any); len(lines) != 1 || lines[0] != "partial line" {
		t.Fatalf("lines = %v", lines)
	}

	// Truncate (rotation): the client must be told to reload.
	if err := os.WriteFile(logPath, []byte("x\n"), 0640); err != nil {
		t.Fatal(err)
	}
	msg = readStreamMessage(t, dec, 2*time.Second)
	if msg["type"] != "reset" {
		t.Fatalf("want reset, got %v", msg)
	}
}

// readStreamMessage waits for the next NDJSON message with a deadline.
func readStreamMessage(t *testing.T, dec *json.Decoder, timeout time.Duration) map[string]any {
	t.Helper()
	type result struct {
		msg map[string]any
		err error
	}
	ch := make(chan result, 1)
	go func() {
		var m map[string]any
		err := dec.Decode(&m)
		ch <- result{m, err}
	}()
	select {
	case r := <-ch:
		if r.err != nil {
			t.Fatalf("decode: %v", r.err)
		}
		return r.msg
	case <-time.After(timeout):
		t.Fatalf("timeout waiting for a stream message")
		return nil
	}
}

// TestPersistConflictRejectsWithoutWriting pins the behaviour the panels rely on:
// a stale `from` produces 409, and neither the file nor the runtime is touched.
func TestPersistConflictRejectsWithoutWriting(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.dae")
	log := filepath.Join(dir, "dae.log")
	orig := "group {\n  fb {\n    redirect: mix\n  }\n}\nglobal {\n  log_level: info\n}\n"
	_ = os.WriteFile(cfg, []byte(orig), 0640)
	_ = os.WriteFile(log, nil, 0640)

	s, plane, _ := newTestServerWithFiles(t, "k", NewFilesImpl(cfg, log, func([]byte) error { return nil }))
	rec := do(t, s, "PUT", "/api/redirects/fb", "k", `{"from":"v4","to":"us","persist":true}`)
	if rec.Code != http.StatusConflict {
		t.Fatalf("status = %d, want 409 (body %s)", rec.Code, rec.Body.String())
	}
	var body map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if body["error"] != "config_conflict" || body["current"] != "mix" || body["expected"] != "v4" {
		t.Fatalf("conflict body = %v", body)
	}
	if got, _ := os.ReadFile(cfg); string(got) != orig {
		t.Fatalf("file changed on conflict: %q", got)
	}
	if plane.redirects["fb"] != "" {
		t.Fatalf("runtime changed on conflict: %v", plane.redirects)
	}

	// The matching precondition goes through and updates both sides.
	rec = do(t, s, "PUT", "/api/redirects/fb", "k", `{"from":"mix","to":"us","persist":true}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("matching from: %d %s", rec.Code, rec.Body.String())
	}
	if got, _ := os.ReadFile(cfg); !strings.Contains(string(got), "redirect: us") {
		t.Fatalf("file not written: %q", got)
	}
	if plane.redirects["fb"] != "us" {
		t.Fatalf("runtime not updated: %v", plane.redirects)
	}
}

// TestPriorityPersistRefusesMovedLine pins the guard that the line index alone
// cannot give: if the filter line now holds a different expression, the annotation
// would land on another dialer's line, so the write-back is refused.
func TestPriorityPersistRefusesMovedLine(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.dae")
	log := filepath.Join(dir, "dae.log")
	_ = os.WriteFile(cfg, []byte("include {\n  config.d/*.dae\n}\nglobal {\n  log_level: info\n}\n"), 0640)
	_ = os.WriteFile(log, nil, 0640)
	if err := os.MkdirAll(filepath.Join(dir, "config.d"), 0755); err != nil {
		t.Fatal(err)
	}
	groupPath := filepath.Join(dir, "config.d", "group.dae")
	orig := "group {\n  us {\n    filter: subtag(other)\n  }\n}\n"
	_ = os.WriteFile(groupPath, []byte(orig), 0640)

	s, plane, _ := newTestServerWithFiles(t, "k", NewFilesImpl(cfg, log, func([]byte) error { return nil }))
	plane.prioOwnerLine = 0
	plane.prioOwnerDialers = 1
	plane.prioOwnerSpec = ""
	// The daemon still believes line 0 is "subtag(btf)".
	plane.filterLine = "subtag(btf)"

	rec := do(t, s, "PUT", "/api/dialers", "k",
		`{"outbound":"us","dialer":"btf","subtag":"","priority":"1","persist":true,"from":""}`)
	if rec.Code != http.StatusConflict {
		t.Fatalf("status = %d, want 409 (%s)", rec.Code, rec.Body.String())
	}
	var body map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if body["area"] != "filter line" {
		t.Fatalf("conflict area = %v", body["area"])
	}
	if got, _ := os.ReadFile(groupPath); string(got) != orig {
		t.Fatalf("file changed despite the conflict: %q", got)
	}

	// With the line intact the same request goes through.
	_ = os.WriteFile(groupPath, []byte("group {\n  us {\n    filter: subtag(btf)\n  }\n}\n"), 0640)
	rec = do(t, s, "PUT", "/api/dialers", "k",
		`{"outbound":"us","dialer":"btf","subtag":"","priority":"1","persist":true,"from":""}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("matching line: %d %s", rec.Code, rec.Body.String())
	}
}

// TestStatusAdvertisesExactlyTheMountedRoutes keeps the two consumers of the route
// table in step: every endpoint /api/status lists must be mounted (not 404/405), and
// every mounted API route must be listed. The two lists used to be maintained by hand
// and drifted (writes for redirects, priorities and static entries were missing).
func TestStatusAdvertisesExactlyTheMountedRoutes(t *testing.T) {
	s, _, _ := newTestServer(t, "k")
	rec := do(t, s, "GET", "/api/status", "k", "")
	var body struct {
		Endpoints []string `json:"endpoints"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Endpoints) == 0 {
		t.Fatal("no endpoints advertised")
	}

	placeholder := strings.NewReplacer(
		"{ip}", "1.1.1.1", "{outbound}", "g", "{name}", "n", "{target}", "sub", "{id}", "1",
	)
	// The auth endpoints sit on the outer mux (login earns the credential), so a
	// bogus-method probe there falls through to the /api/ subtree instead; they are
	// covered by their own tests. Probe the authenticated ones.
	inner := map[string]bool{}
	for _, rt := range s.apiRoutes() {
		inner[rt.method+" "+rt.pattern] = true
	}
	advertised := map[string]bool{}
	for _, ep := range body.Endpoints {
		method, path, ok := strings.Cut(ep, " ")
		if !ok || method == "" || !strings.HasPrefix(path, "/api/") {
			t.Fatalf("malformed endpoint %q", ep)
		}
		advertised[ep] = true
		// Route membership is checked with a method no endpoint uses: a mounted
		// path answers 405, an unknown one 404. (Querying the real method would
		// also match handler-level 404s, e.g. an IP the lookup has not seen.)
		if !inner[ep] {
			continue
		}
		got := do(t, s, "PATCH", placeholder.Replace(path), "k", "").Code
		if got == http.StatusNotFound {
			t.Fatalf("%s is advertised but not mounted (status %d)", ep, got)
		}
	}
	for _, rt := range append(s.apiRoutes(), s.authRoutes()...) {
		if !advertised[rt.method+" "+rt.pattern] {
			t.Fatalf("mounted route %s %s is missing from /api/status", rt.method, rt.pattern)
		}
	}
}

// TestJSONIsCompactByDefault pins the output shape: indentation is opt-in
// (?pretty=1), because it costs 3.5x the memory and 1.9x the time on the large
// responses while a dashboard never needs it.
func TestJSONIsCompactByDefault(t *testing.T) {
	s, _, _ := newTestServer(t, "k")

	plain := do(t, s, "GET", "/api/status", "k", "").Body.String()
	if strings.Contains(plain, "\n  ") {
		t.Fatalf("default output should be compact: %q", plain)
	}
	if !strings.HasPrefix(plain, `{"`) {
		t.Fatalf("compact JSON should start with { : %q", plain[:min(20, len(plain))])
	}

	for _, q := range []string{"pretty=1", "pretty=true"} {
		body := do(t, s, "GET", "/api/status?"+q, "k", "").Body.String()
		if !strings.Contains(body, "\n  \"") {
			t.Fatalf("%s: expected indented JSON, got %q", q, body[:min(40, len(body))])
		}
	}
	// Anything else keeps it compact.
	if body := do(t, s, "GET", "/api/status?pretty=0", "k", "").Body.String(); strings.Contains(body, "\n  ") {
		t.Fatalf("pretty=0 should stay compact: %q", body)
	}
}

// TestPrettyWrapperForwardsFlush pins that the wrapper forwards Flush: the NDJSON
// endpoints stream through it, and a wrapper that swallowed http.Flusher would
// silently start buffering them.
func TestPrettyWrapperForwardsFlush(t *testing.T) {
	flushes := 0
	rec := &flushingRecorder{ResponseRecorder: httptest.NewRecorder(), onFlush: func() { flushes++ }}
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f, ok := w.(http.Flusher)
		if !ok {
			t.Fatal("no http.Flusher through the pretty wrapper")
		}
		_, _ = w.Write([]byte("{\"type\":\"started\"}\n"))
		f.Flush()
	})
	withPrettyFlag(inner).ServeHTTP(rec, httptest.NewRequest("GET", "/api/log/raw?stream=1", nil))
	if flushes != 1 {
		t.Fatalf("flushes = %d, want 1", flushes)
	}
	if !strings.Contains(rec.Body.String(), "started") {
		t.Fatalf("body = %q", rec.Body.String())
	}
}

type flushingRecorder struct {
	*httptest.ResponseRecorder
	onFlush func()
}

func (r *flushingRecorder) Flush() {
	r.ResponseRecorder.Flush()
	if r.onFlush != nil {
		r.onFlush()
	}
}

// TestMetricsHistoryReportsUnusableRecorder pins the two cases where the history
// endpoint must answer 503 instead of an empty 200: a recorder that never samples
// (non-positive step) and one whose directory cannot be written. An empty body made the
// panel draw "no data yet" forever with no hint.
func TestMetricsHistoryReportsUnusableRecorder(t *testing.T) {
	// 非正步长 -> Enabled() false
	disabled := metricshistory.New(t.TempDir(), 0, 64)
	s := New(Config{Listen: "127.0.0.1:0", Token: "k", History: disabled}, nil, nil, nil)
	rec := do(t, s, "GET", "/api/metrics/history?window=1h", "k", "")
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("disabled recorder: status = %d, want 503", rec.Code)
	}

	// 目录写不进去 (父路径是个文件) -> 采样失败, LastError 有值
	blocked := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(blocked, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	// 记录器会先把头几个样本缓存在内存里 (避免开机时一堆只有一个样本的小文件),
	// 所以多采几次让它真的去建文件; 至少得有一个序列, 否则 sampleLocked 直接返回。
	common.InitMetrics()
	common.Metrics.RssKb.With0().Set(1024)
	rec2 := metricshistory.New(filepath.Join(blocked, "mh"), time.Nanosecond, 64)
	for i := 0; i < 20 && rec2.LastError() == nil; i++ {
		rec2.MaybeSampleNow(0)
	}
	if rec2.LastError() == nil {
		t.Fatal("expected a sampling error for an unwritable directory")
	}
	s2 := New(Config{Listen: "127.0.0.1:0", Token: "k", History: rec2}, nil, nil, nil)
	got := do(t, s2, "GET", "/api/metrics/history?window=1h", "k", "")
	if got.Code != http.StatusServiceUnavailable {
		t.Fatalf("unwritable dir: status = %d, want 503", got.Code)
	}
	if !strings.Contains(got.Body.String(), "history_unavailable") {
		t.Fatalf("body = %q", got.Body.String())
	}
}

// TestLogEventsStreamFilters pins the filtered follow: only lines the same
// LogFilter accepts are pushed. The parsed log panel follows this endpoint, and
// following the raw tail instead used to let diagnostic lines ("Group
// re-selects dialer", "[NOT ALIVE --> ALIVE]") appear as connection rows until
// a refresh removed them.
func TestLogEventsStreamFilters(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.dae")
	logPath := filepath.Join(dir, "dae.log")
	_ = os.WriteFile(cfg, []byte("global {\n  log_level: info\n}\n"), 0640)
	_ = os.WriteFile(logPath, []byte("old line\n"), 0640)

	s, _, _ := newTestServerWithFiles(t, "k", NewFilesImpl(cfg, logPath, func([]byte) error { return nil }))
	s.cfg.LogStreamInterval = 20 * time.Millisecond
	ts := httptest.NewServer(s.routes())
	defer ts.Close()

	req, _ := http.NewRequest("GET", ts.URL+"/api/log/events?q=%3C-%3E&stream=1", nil)
	req.Header.Set("Authorization", "Bearer k")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if got := resp.Header.Get("X-Accel-Buffering"); got != "no" {
		t.Fatalf("X-Accel-Buffering = %q, want no", got)
	}

	dec := json.NewDecoder(resp.Body)
	var first map[string]any
	if err := dec.Decode(&first); err != nil {
		t.Fatal(err)
	}
	if first["type"] != "started" {
		t.Fatalf("first message = %v", first)
	}

	// Two new lines: a connection record and a diagnostic line with a dialer
	// field but no " <-> " arrow.
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	conn := `time="Dec 02 10:00:00" level=info msg="[TCP] 1.2.3.4:1 <-> example.com:443" dialer=d1`
	diag := `time="Dec 02 10:00:01" level=info msg="Group re-selects dialer" _old_dialer="x" group=g`
	if _, err := f.WriteString(conn + "\n" + diag + "\n"); err != nil {
		t.Fatal(err)
	}
	f.Close()

	var got []string
	for len(got) == 0 {
		var msg struct {
			Type  string   `json:"type"`
			Lines []string `json:"lines"`
		}
		if err := dec.Decode(&msg); err != nil {
			t.Fatal(err)
		}
		if msg.Type == "append" {
			got = append(got, msg.Lines...)
		}
	}
	if len(got) != 1 || !strings.Contains(got[0], " <-> ") {
		t.Fatalf("streamed %v, want only the connection record", got)
	}
	if strings.Contains(got[0], "re-selects") {
		t.Fatalf("diagnostic line leaked: %q", got[0])
	}
}

// TestLogEventsBlockedAboveInfo pins the precondition: the parsed log panel shows
// the info-level connection records, so above info the endpoint answers with an
// explanation instead of a stream of warnings and errors nobody can parse.
func TestLogEventsBlockedAboveInfo(t *testing.T) {
	s, _, _ := newTestServerWithFiles(t, "k", NewFilesImpl("/tmp/c", "/tmp/l", nil))
	s.cfg.LogLevel = "warn"
	rec := do(t, s, "GET", "/api/log/events?q=%3C-%3E", "k", "")
	if rec.Code != http.StatusConflict {
		t.Fatalf("warn: %d %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "log_level_too_high") {
		t.Fatalf("body = %s", rec.Body.String())
	}
	// The stream variant goes through the same gate.
	rec = do(t, s, "GET", "/api/log/events?q=%3C-%3E&stream=1", "k", "")
	if rec.Code != http.StatusConflict {
		t.Fatalf("stream at warn: %d", rec.Code)
	}

	for _, level := range []string{"info", "debug", "trace", ""} {
		s.cfg.LogLevel = level
		blocked, msg := s.logEventsBlocked()
		if blocked {
			t.Fatalf("level %q blocked: %s", level, msg)
		}
	}
	for _, level := range []string{"error", "fatal", "panic", "not-a-level"} {
		s.cfg.LogLevel = level
		blocked, _ := s.logEventsBlocked()
		want := level != "not-a-level" // an unparsable level is left alone
		if blocked != want {
			t.Fatalf("level %q blocked = %v, want %v", level, blocked, want)
		}
	}
}

// TestStatusReportsLogLevel pins what the dashboard needs to mark its log entry:
// the level itself and whether /api/log/events has anything to show.
func TestStatusReportsLogLevel(t *testing.T) {
	s, _, _ := newTestServerWithFiles(t, "k", NewFilesImpl("/tmp/c", "/tmp/l", nil))
	read := func() (string, bool) {
		rec := do(t, s, "GET", "/api/status", "k", "")
		var out struct {
			LogLevel         string `json:"log_level"`
			LogEventsBlocked bool   `json:"log_events_blocked"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out.LogLevel, out.LogEventsBlocked
	}
	s.cfg.LogLevel = "info"
	if lvl, blocked := read(); lvl != "info" || blocked {
		t.Fatalf("info: level=%q blocked=%v", lvl, blocked)
	}
	s.cfg.LogLevel = "warn"
	if lvl, blocked := read(); lvl != "warn" || !blocked {
		t.Fatalf("warn: level=%q blocked=%v", lvl, blocked)
	}
}

// TestBufferStackTracking pins the buffer leak-hunting endpoints: stacks are
// served only while recording is on, ?track=1 starts it, ?track=0 stops it.
func TestBufferStackTracking(t *testing.T) {
	s, _, _ := newTestServer(t, "sekrit")
	if rec := do(t, s, "GET", "/api/buffer?stacks=128", "sekrit", ""); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("stacks with tracking off = %d, want 503", rec.Code)
	}
	if rec := do(t, s, "GET", "/api/buffer?track=1", "sekrit", ""); rec.Code != http.StatusOK {
		t.Fatalf("track=1 = %d, want 200", rec.Code)
	}
	defer bufpool.EnableTrackingStack.Store(false)
	buf := bufpool.GetBuffer(128)
	bufpool.PutBuffer(buf)

	rec := do(t, s, "GET", "/api/buffer?stacks=128", "sekrit", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("stacks while tracking = %d, want 200", rec.Code)
	}
	var got struct {
		Class int `json:"class"`
		Gets  []struct {
			Stack string `json:"Stack"`
			Count int    `json:"Count"`
		} `json:"gets"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal stacks: %v", err)
	}
	if got.Class != 128 || len(got.Gets) == 0 {
		t.Fatalf("stacks = %+v, want class 128 with recorded gets", got)
	}

	if rec := do(t, s, "GET", "/api/buffer?track=0", "sekrit", ""); rec.Code != http.StatusOK {
		t.Fatalf("track=0 = %d, want 200", rec.Code)
	}
	if rec := do(t, s, "GET", "/api/buffer?stacks=128", "sekrit", ""); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("stacks after track=0 = %d, want 503", rec.Code)
	}
}

// TestHistoryWindowCap pins the boundary the dashboard's range control mirrors:
// 48h is accepted, anything longer is refused.
func TestHistoryWindowCap(t *testing.T) {
	if _, err := parseHistoryWindow("48h"); err != nil {
		t.Fatalf("48h: %v", err)
	}
	if _, err := parseHistoryWindow("24h"); err != nil {
		t.Fatalf("24h: %v", err)
	}
	if _, err := parseHistoryWindow("49h"); err == nil {
		t.Fatal("49h was accepted")
	}
}

// TestLogEventsSkipsAPartialTail pins the tail rule: a request that lands while the
// last line is still being written must not hand that half line out. The panel
// parses every line it receives, so a cut record shows up as a truncated row.
func TestLogEventsSkipsAPartialTail(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.dae")
	logPath := filepath.Join(dir, "dae.log")
	_ = os.WriteFile(cfg, []byte("global {\n  log_level: info\n}\n"), 0o640)
	complete := `time="Dec 06 10:00:00" level=info msg="[TCP4] 1.2.3.4:1 <-> example.com:443" dialer=d1` + "\n"
	partial := `time="Dec 06 10:00:01" level=info msg="[TCP4] 1.2.3.4:2 <-> exa`
	_ = os.WriteFile(logPath, []byte(complete+partial), 0o640)

	s, _, _ := newTestServerWithFiles(t, "k", NewFilesImpl(cfg, logPath, nil))
	rec := do(t, s, "GET", "/api/log/events?q=%3C-%3E&per_page=50&page=1", "k", "")
	if rec.Code != 200 {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if strings.Contains(body, "10:00:01") || strings.Contains(body, "exa\n") {
		t.Fatalf("partial line was served: %q", body)
	}
	if !strings.Contains(body, "10:00:00") {
		t.Fatalf("complete line missing: %q", body)
	}
	if got := strings.Count(body, "\n"); got != 1 {
		t.Fatalf("served %d lines, want 1", got)
	}
	// Once the newline lands, the line is whole and shows up.
	_ = os.WriteFile(logPath, []byte(complete+partial+"mple.com:443\" dialer=d1\n"), 0o640)
	rec = do(t, s, "GET", "/api/log/events?q=%3C-%3E&per_page=50&page=1", "k", "")
	if !strings.Contains(rec.Body.String(), "10:00:01") {
		t.Fatalf("completed line still hidden: %q", rec.Body.String())
	}
}

// TestExplainHandler pins the /api/explain wiring: POST only, the body is
// forwarded to the plane unchanged, and a plane error becomes a 400 with the
// reason instead of an empty explanation.
func TestExplainHandler(t *testing.T) {
	srv, plane, _ := newTestServer(t, "t0ken")
	plane.explainResult = ExplainResult{
		Schema:     ExplainSchemaVersion,
		Generation: 7,
		Decision:   &ExplainDecision{Verdict: "userspace", Outbound: "proxy"},
		Steps:      []ExplainStep{{Rule: 0, Matched: true, Expression: "domain(suffix: example.com) -> proxy"}},
	}

	body := `{"context":{"source_ip":"192.168.1.5","mac":"aa:bb:cc:dd:ee:ff"},` +
		`"flow":{"protocol":"tcp","destination":{"ip":"93.184.216.34","port":443},"domain":"api.example.com"}}`
	rec := do(t, srv, http.MethodPost, "/api/explain", "t0ken", body)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var got ExplainResult
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.Schema != ExplainSchemaVersion || got.Generation != 7 || got.Decision.Outbound != "proxy" {
		t.Fatalf("result = %+v", got)
	}
	if plane.explainSeen.Flow.Destination.IP != "93.184.216.34" || plane.explainSeen.Flow.Destination.Port != 443 {
		t.Fatalf("plane saw %+v", plane.explainSeen)
	}
	if plane.explainSeen.Context.MAC != "aa:bb:cc:dd:ee:ff" || plane.explainSeen.Flow.Domain != "api.example.com" {
		t.Fatalf("plane saw %+v", plane.explainSeen)
	}

	// A rejected flow must surface the reason.
	plane.explainErr = fmt.Errorf("flow.destination.ip is required")
	rec = do(t, srv, http.MethodPost, "/api/explain", "t0ken", `{"flow":{"destination":{"port":443}}}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "destination.ip") {
		t.Fatalf("body = %s, want the plane's reason", rec.Body.String())
	}

	// Malformed JSON is a 400 too.
	rec = do(t, srv, http.MethodPost, "/api/explain", "t0ken", `{`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("malformed JSON status = %d, want 400", rec.Code)
	}
}
