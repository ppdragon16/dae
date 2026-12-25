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
