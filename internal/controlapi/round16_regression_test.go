// SPDX-License-Identifier: AGPL-3.0-only

package controlapi

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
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

func TestAPIAuthConcurrentBurstCannotBypassRateLimit(t *testing.T) {
	s, _, _ := newTestServer(t, "sekrit")
	h := s.routes()

	// 1. Concurrent brute-force burst from one IP must get at most loginBurst 401s
	//    and reject all remaining attempts with 429 (closing the TOCTOU window).
	const burstAttempts = 20
	var got401, got429 atomic.Int32
	start := make(chan struct{})
	var wg sync.WaitGroup
	for range burstAttempts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			req := httptest.NewRequest("GET", "/api/status?token=wrong", nil)
			req.RemoteAddr = "10.30.0.1:4444"
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			switch rec.Code {
			case http.StatusUnauthorized:
				got401.Add(1)
			case http.StatusTooManyRequests:
				got429.Add(1)
			default:
				t.Errorf("unexpected status %d", rec.Code)
			}
		}()
	}
	close(start)
	wg.Wait()
	if got401.Load() != loginBurst || got429.Load() != burstAttempts-loginBurst {
		t.Fatalf("concurrent brute-force burst: 401=%d 429=%d, want 401=%d 429=%d",
			got401.Load(), got429.Load(), loginBurst, burstAttempts-loginBurst)
	}

	// 2. Concurrent valid requests exceeding loginBurst from one IP must all get 200.
	const validConcur = loginBurst * 3
	var got200 atomic.Int32
	startValid := make(chan struct{})
	for range validConcur {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-startValid
			req := httptest.NewRequest("GET", "/api/status", nil)
			req.Header.Set("Authorization", "Bearer sekrit")
			req.RemoteAddr = "10.30.0.2:4444"
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code == http.StatusOK {
				got200.Add(1)
			} else {
				t.Errorf("concurrent valid request got %d, want 200", rec.Code)
			}
		}()
	}
	close(startValid)
	wg.Wait()
	if got200.Load() != validConcur {
		t.Fatalf("concurrent valid requests: 200=%d, want %d", got200.Load(), validConcur)
	}
}

func TestPatchPrioritySkipsCommentedAndQuotedPriorityInsideBrackets(t *testing.T) {
	cfg := "group {\n" +
		"  proxy {\n" +
		"    filter: name(keyword: 'hk') [\n" +
		"      # priority: 99\n" +
		"      note: 'priority: 88',\n" +
		"      priority: 1#inline\r\n" +
		"    ]\n" +
		"  }\n" +
		"}\n"
	expect := "1"
	patched, err := PatchPriority(cfg, "proxy", 0, "2", &expect)
	if err != nil {
		t.Fatalf("PatchPriority failed: %v", err)
	}
	if !strings.Contains(patched, "# priority: 99") {
		t.Fatalf("commented priority was modified:\n%s", patched)
	}
	if !strings.Contains(patched, "note: 'priority: 88'") {
		t.Fatalf("quoted priority was modified:\n%s", patched)
	}
	if !strings.Contains(patched, "priority: 2#inline\r\n") {
		t.Fatalf("active priority or inline comment/CRLF was corrupted:\n%s", patched)
	}
}
