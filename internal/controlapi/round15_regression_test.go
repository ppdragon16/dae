package controlapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

type round15SwapPlane struct {
	Plane
	tag string
}

func (p *round15SwapPlane) Redirects() []RedirectEntry {
	return []RedirectEntry{{Outbound: p.tag, Redirect: "direct"}}
}

func (p *round15SwapPlane) PrioritiesSnapshot() []OutboundPriorities {
	return []OutboundPriorities{{Outbound: p.tag}}
}

func (p *round15SwapPlane) Connections() []ConnectionEntry {
	return []ConnectionEntry{{ID: 1, Outbound: p.tag}}
}

func (p *round15SwapPlane) TrafficSnapshot() TrafficSample {
	return TrafficSample{UpTotal: 1, DownTotal: 2}
}

func (p *round15SwapPlane) BufferStats() json.RawMessage {
	return json.RawMessage(`{"tag":"` + p.tag + `"}`)
}

func TestServerSetPlaneConcurrentSwap(t *testing.T) {
	p1 := &round15SwapPlane{tag: "plane-1"}
	p2 := &round15SwapPlane{tag: "plane-2"}
	srv := New(Config{Token: "tok"}, p1, nil, nil)
	h := srv.routes()

	var wg sync.WaitGroup
	// Concurrent readers across plane-backed endpoints.
	paths := []string{"/api/redirects", "/api/dialers", "/api/connections", "/api/traffic", "/api/buffer"}
	for _, path := range paths {
		wg.Add(1)
		go func(u string) {
			defer wg.Done()
			for range 100 {
				req := httptest.NewRequest(http.MethodGet, u, nil)
				req.Header.Set("Authorization", "Bearer tok")
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, req)
				if rec.Code != http.StatusOK && rec.Code != http.StatusServiceUnavailable {
					t.Errorf("GET %s unexpected status %d: %s", u, rec.Code, rec.Body.String())
					return
				}
			}
		}(path)
	}

	// Concurrent SetPlane swaps including temporary nil.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := range 100 {
			switch i % 3 {
			case 0:
				srv.SetPlane(p2)
			case 1:
				srv.SetPlane(nil)
			default:
				srv.SetPlane(p1)
			}
		}
		srv.SetPlane(p2)
	}()
	wg.Wait()

	// Final state must serve p2.
	req := httptest.NewRequest(http.MethodGet, "/api/redirects", nil)
	req.Header.Set("Authorization", "Bearer tok")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("final GET /api/redirects status = %d, want 200", rec.Code)
	}
	var got []RedirectEntry
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode redirects: %v", err)
	}
	if len(got) != 1 || got[0].Outbound != "plane-2" {
		t.Fatalf("final redirects = %+v, want outbound=plane-2", got)
	}

	// SetPlane(nil) must cleanly answer 503.
	srv.SetPlane(nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("nil plane status = %d, want 503", rec.Code)
	}
}

type round15StaticPlane struct {
	Plane
	entries map[string]StaticEntry
}

func (p *round15StaticPlane) StaticEntry(name string) (StaticEntry, bool) {
	e, ok := p.entries[name]
	return e, ok
}

func (p *round15StaticPlane) PutStaticEntry(name string, entry StaticEntry) error {
	p.entries[name] = entry
	return nil
}

type round15TrackingFiles struct {
	Files
	patched int
}

func (f *round15TrackingFiles) FindDnsFile() (string, []byte, error) {
	f.patched++
	return "config.dae", []byte("dns { static { } }\n"), nil
}

func (f *round15TrackingFiles) PatchConfigFile(name string, patch func(string) (string, error)) error {
	f.patched++
	return nil
}

func TestHandleStaticDeleteNonExistentReturns404WithoutPersist(t *testing.T) {
	plane := &round15StaticPlane{entries: map[string]StaticEntry{
		"existing": {A: []string{"1.2.3.4"}, TTL: 600},
	}}
	files := &round15TrackingFiles{}
	srv := New(Config{Token: "tok"}, plane, nil, files)
	h := srv.routes()

	req := httptest.NewRequest(http.MethodDelete, "/api/static/missing?persist=true", nil)
	req.Header.Set("Authorization", "Bearer tok")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("DELETE missing static status = %d, want 404 (body=%s)", rec.Code, rec.Body.String())
	}
	if files.patched != 0 {
		t.Fatalf("persist was invoked %d times for missing static entry, want 0", files.patched)
	}
}

func TestFindChildBlockSkipsQuotedBraces(t *testing.T) {
	body := `
	note: 'target { fake: 1 }'
	desc: "other \" { target { nested } }"
	target {
		a: 1.2.3.4
	}
`
	start, end, found, err := findNamedBlockRange(body, 0, "target")
	if err != nil || !found {
		t.Fatalf("findNamedBlockRange returned found=%v err=%v", found, err)
	}
	got := body[start:end]
	if got != "\n\t\ta: 1.2.3.4\n\t" {
		t.Fatalf("findChildBlock body = %q, want real target block", got)
	}
}
