/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package subscription

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestResolveAllSubscriptionsConcurrentAndDeterministic(t *testing.T) {
	const delay = 80 * time.Millisecond
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(delay)
		if r.URL.Path == "/fail" {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		node := fmt.Sprintf("ss://YWVzLTEyOC1nY206cGFzcw@1.1.1.1:8388#%s", r.URL.Path[1:])
		_, _ = w.Write([]byte(base64.StdEncoding.EncodeToString([]byte(node))))
	}))
	defer srv.Close()

	subs := []string{
		fmt.Sprintf("shared:%s/a", srv.URL),
		fmt.Sprintf("shared:%s/b", srv.URL),
		fmt.Sprintf("fail:%s/fail", srv.URL),
		fmt.Sprintf("shared:%s/c", srv.URL),
		fmt.Sprintf("other:%s/d", srv.URL),
		fmt.Sprintf("shared:%s/e", srv.URL),
	}

	start := time.Now()
	got := ResolveAllSubscriptionsContext(context.Background(), srv.Client(), t.TempDir(), nil, subs)
	elapsed := time.Since(start)

	// 6 subscriptions * 80ms = 480ms serial; concurrent must finish well under 350ms.
	if elapsed > 350*time.Millisecond {
		t.Fatalf("concurrent subscription fetch took %v, expected < 350ms", elapsed)
	}

	wantShared := []string{
		"ss://YWVzLTEyOC1nY206cGFzcw@1.1.1.1:8388#a",
		"ss://YWVzLTEyOC1nY206cGFzcw@1.1.1.1:8388#b",
		"ss://YWVzLTEyOC1nY206cGFzcw@1.1.1.1:8388#c",
		"ss://YWVzLTEyOC1nY206cGFzcw@1.1.1.1:8388#e",
	}
	if len(got["shared"]) != len(wantShared) {
		t.Fatalf("shared nodes = %v, want %v", got["shared"], wantShared)
	}
	for i := range wantShared {
		if got["shared"][i] != wantShared[i] {
			t.Fatalf("shared[%d] = %q, want %q (order not preserved)", i, got["shared"][i], wantShared[i])
		}
	}
	if len(got["other"]) != 1 || got["other"][0] != "ss://YWVzLTEyOC1nY206cGFzcw@1.1.1.1:8388#d" {
		t.Fatalf("other nodes = %v", got["other"])
	}
	if _, ok := got["fail"]; ok {
		t.Fatalf("failed subscription unexpectedly present: %v", got["fail"])
	}
}
