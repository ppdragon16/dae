// SPDX-License-Identifier: AGPL-3.0-only

package controlapi

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAPIAuthRateLimitsFailedCredentialsNotValidOrEmpty(t *testing.T) {
	s, _, _ := newTestServer(t, "sekrit")
	h := s.routes()

	// 1. Valid credentials are never throttled (even > loginBurst requests).
	for i := range loginBurst + 5 {
		req := httptest.NewRequest("GET", "/api/status", nil)
		req.Header.Set("Authorization", "Bearer sekrit")
		req.RemoteAddr = "10.20.0.1:4444"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("valid req %d = %d, want 200", i, rec.Code)
		}
	}

	// 2. Missing credentials return 401 without exhausting the brute-force bucket.
	for i := range loginBurst + 3 {
		req := httptest.NewRequest("GET", "/api/status", nil)
		req.RemoteAddr = "10.20.0.2:4444"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("empty-cred req %d = %d, want 401", i, rec.Code)
		}
	}

	// 3. Repeated wrong tokens on /api/* exhaust the bucket and trigger 429
	//    (blocking even a subsequent correct guess from the same IP).
	attackerIP := "10.20.0.3:4444"
	for i := range loginBurst {
		req := httptest.NewRequest("GET", "/api/status?token=wrong", nil)
		req.RemoteAddr = attackerIP
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("wrong-token attempt %d = %d, want 401", i, rec.Code)
		}
	}
	req := httptest.NewRequest("GET", "/api/status", nil)
	req.Header.Set("Authorization", "Bearer sekrit")
	req.RemoteAddr = attackerIP
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("post-exhaustion attempt = %d, want 429", rec.Code)
	}

	// 4. Another IP stays unaffected.
	reqOther := httptest.NewRequest("GET", "/api/status", nil)
	reqOther.Header.Set("Authorization", "Bearer sekrit")
	reqOther.RemoteAddr = "10.20.0.4:4444"
	recOther := httptest.NewRecorder()
	h.ServeHTTP(recOther, reqOther)
	if recOther.Code != http.StatusOK {
		t.Fatalf("other IP = %d, want 200", recOther.Code)
	}
}

func TestConfigPatchCommentsInsideBrackets(t *testing.T) {
	cfg := `group {
  proxy {
    filter: name(keyword: 'hk') [
      # note: ignore ] inside comment
      priority: 1
    ]
    policy: min_moving_avg
  }
}
`
	patched, err := PatchPriority(cfg, "proxy", 0, "2", nil)
	if err != nil {
		t.Fatalf("PatchPriority failed with comment containing ']' inside [...]: %v", err)
	}
	if !strings.Contains(patched, "priority: 2") {
		t.Fatalf("expected patched priority: 2, got:\n%s", patched)
	}
	if !strings.Contains(patched, "policy: min_moving_avg") {
		t.Fatalf("subsequent param was corrupted:\n%s", patched)
	}
}

type racingFilesStub struct {
	Files
	staleContent string
	freshContent string
}

func (f *racingFilesStub) FindGroupFile(group string) (string, []byte, error) {
	return "config.dae", []byte(f.staleContent), nil
}

func (f *racingFilesStub) PatchConfigFile(name string, fn func(string) (string, error)) error {
	_, err := fn(f.freshContent)
	return err
}

func TestPersistPriorityDetectsConcurrentDiskModificationUnderWriteLock(t *testing.T) {
	stale := "group {\n  proxy {\n    filter: name(keyword: 'hk')\n  }\n}\n"
	fresh := "group {\n  proxy {\n    filter: name(keyword: 'jp')\n  }\n}\n"

	s, plane, _ := newTestServer(t, "sekrit")
	plane.filterLine = "name(keyword: 'hk')"
	s.files = &racingFilesStub{staleContent: stale, freshContent: fresh}

	_, err := s.persistPriority(plane, "proxy", "hk1", "", "1", nil)
	var conflict *ConflictError
	if !errors.As(err, &conflict) {
		t.Fatalf("persistPriority with concurrent edit = %v, want *ConflictError", err)
	}
}
