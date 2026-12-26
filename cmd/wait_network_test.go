/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package cmd

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestWaitForNetworkRacesAndCancelsSlowProbe(t *testing.T) {
	var slowCanceled atomic.Bool
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
			slowCanceled.Store(true)
		case <-time.After(3 * time.Second):
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer slow.Close()

	fast := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer fast.Close()

	start := time.Now()
	err := waitForNetwork(context.Background(), &http.Client{}, []string{slow.URL, fast.URL}, 2*time.Second, 50*time.Millisecond, 200*time.Millisecond)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("waitForNetwork: %v", err)
	}
	if elapsed > 500*time.Millisecond {
		t.Fatalf("waitForNetwork waited %v behind slow probe (expected fast race win)", elapsed)
	}
	// Give the server handler a brief moment to observe context cancellation.
	deadline := time.Now().Add(500 * time.Millisecond)
	for !slowCanceled.Load() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !slowCanceled.Load() {
		t.Fatal("slow sibling probe was not canceled after fast probe succeeded")
	}
}

func TestWaitForNetworkBackoffAndCancel(t *testing.T) {
	var hits atomic.Int32
	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer failing.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Millisecond)
	defer cancel()
	err := waitForNetwork(ctx, failing.Client(), []string{failing.URL}, 500*time.Millisecond, 30*time.Millisecond, 100*time.Millisecond)
	if err == nil {
		t.Fatal("expected context error when all probes return 503")
	}
	if hits.Load() < 2 {
		t.Fatalf("expected exponential backoff retries before cancel, got %d hits", hits.Load())
	}
}
