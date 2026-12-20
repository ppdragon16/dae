/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package netutils

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"

	"github.com/daeuniverse/dae/common/consts"
)

// TestResolveHttpConcurrentNoRaceOrCrossTalk verifies that concurrent callers
// sharing one *http.Client and one *url.URL never race on client.CheckRedirect
// or url.RawQuery, never cross-contaminate each other's DNS answers, and never
// mutate the caller's query bytes or base URL.
func TestResolveHttpConcurrentNoRaceOrCrossTalk(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))
		if err != nil {
			http.Error(w, "bad base64", http.StatusBadRequest)
			return
		}
		if len(raw) < 2 || raw[0] != 0 || raw[1] != 0 {
			http.Error(w, "txid not zeroed", http.StatusBadRequest)
			return
		}
		if r.URL.Query().Get("extra") != "keep" {
			http.Error(w, "existing query param lost", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(raw)
	}))
	defer srv.Close()

	baseURL, err := url.Parse(srv.URL + "/dns-query?extra=keep")
	if err != nil {
		t.Fatalf("parse url: %v", err)
	}
	origRawQuery := baseURL.RawQuery

	// Leave CheckRedirect nil to also verify ResolveHttp does not mutate client.
	client := srv.Client()

	const workers = 32
	const iters = 8
	var wg sync.WaitGroup
	for id := range workers {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			for j := range iters {
				query := make([]byte, 16)
				origTxID := uint16(0x1000 + workerID*100 + j)
				binary.BigEndian.PutUint16(query[0:2], origTxID)
				query[2] = byte(workerID)
				query[3] = byte(j)
				copy(query[4:], "example.test")

				resp, err := ResolveHttp(client, baseURL, query)
				if err != nil {
					t.Errorf("worker %d iter %d: ResolveHttp failed: %v", workerID, j, err)
					return
				}
				if gotTxID := binary.BigEndian.Uint16(query[0:2]); gotTxID != origTxID {
					t.Errorf("worker %d iter %d: caller query txid mutated: got %#x, want %#x", workerID, j, gotTxID, origTxID)
					return
				}
				want := append([]byte(nil), query...)
				want[0], want[1] = 0, 0
				if !bytes.Equal(resp, want) {
					t.Errorf("worker %d iter %d: cross-talk! got %x, want %x", workerID, j, resp, want)
					return
				}
			}
		}(id)
	}
	wg.Wait()

	if baseURL.RawQuery != origRawQuery {
		t.Fatalf("shared serverURL.RawQuery mutated: got %q, want %q", baseURL.RawQuery, origRawQuery)
	}
	if client.CheckRedirect != nil {
		t.Fatal("shared client.CheckRedirect was mutated")
	}
}

func TestResolveHttpRejectsRedirect(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/other", http.StatusFound)
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL + "/dns-query")
	query := []byte{0x12, 0x34, 0x01, 0x00}

	client := srv.Client()
	if _, err := ResolveHttp(client, u, query); err == nil {
		t.Fatal("expected redirect error with nil CheckRedirect, got nil")
	}
	if client.CheckRedirect != nil {
		t.Fatal("ResolveHttp mutated caller client.CheckRedirect")
	}

	client2 := srv.Client()
	client2.CheckRedirect = RejectRedirect
	if _, err := ResolveHttp(client2, u, query); err == nil {
		t.Fatal("expected redirect error with RejectRedirect, got nil")
	}
}

func TestResolveHttpRejectsNon200(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "upstream failure", http.StatusBadGateway)
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL + "/dns-query")
	if _, err := ResolveHttp(srv.Client(), u, []byte{0x12, 0x34, 0x01, 0x00}); err == nil {
		t.Fatal("expected error for HTTP 502 response, got nil")
	}
}

func TestResolveHttpRejectsOversizedBody(t *testing.T) {
	oversized := bytes.Repeat([]byte{'A'}, consts.DnsMaxMessageSize+16)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(oversized)
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL + "/dns-query")
	if _, err := ResolveHttp(srv.Client(), u, []byte{0x12, 0x34, 0x01, 0x00}); err == nil {
		t.Fatal("expected error for oversized DoH response, got nil")
	}
}

func TestResolveHttpShortQuery(t *testing.T) {
	u, _ := url.Parse("https://127.0.0.1/dns-query")
	if _, err := ResolveHttp(&http.Client{}, u, []byte{0x01}); err == nil {
		t.Fatal("expected error for 1-byte DNS query, got nil")
	}
}
