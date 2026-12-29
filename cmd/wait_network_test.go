/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package cmd

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	log "github.com/daeuniverse/dae/pkg/logger"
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

type syncLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func (b *syncLogBuffer) Reset() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf.Reset()
}

func TestWaitForNetworkLogsTimeoutAtDebugAndSuppressesWinnerCancel(t *testing.T) {
	prevOut := log.GetOutput()
	prevLevel := log.GetLevel()
	var buf syncLogBuffer
	log.SetOutput(&buf)
	log.SetLevel(log.DebugLevel)
	t.Cleanup(func() {
		log.SetOutput(prevOut)
		log.SetLevel(prevLevel)
	})

	// Case 1: probe times out (probeTimeout exceeded) -> must log at debug level.
	blackhole := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(2 * time.Second):
		}
	}))
	defer blackhole.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 220*time.Millisecond)
	defer cancel()
	_ = waitForNetwork(ctx, blackhole.Client(), []string{blackhole.URL}, 60*time.Millisecond, 50*time.Millisecond, 100*time.Millisecond)
	if !strings.Contains(buf.String(), "CheckNetwork") {
		t.Fatalf("expected timeout debug log containing CheckNetwork, got %q", buf.String())
	}

	// Case 2: fast probe wins and cancels slow sibling -> sibling cancellation must stay silent.
	buf.Reset()
	fast := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer fast.Close()

	if err := waitForNetwork(context.Background(), &http.Client{}, []string{blackhole.URL, fast.URL}, 2*time.Second, 50*time.Millisecond, 200*time.Millisecond); err != nil {
		t.Fatalf("waitForNetwork: %v", err)
	}
	if strings.Contains(buf.String(), "CheckNetwork") {
		t.Fatalf("expected sibling cancel after fast win to be suppressed, got %q", buf.String())
	}
}
