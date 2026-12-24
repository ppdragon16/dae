// SPDX-License-Identifier: AGPL-3.0-only

package metricshistory

import (
	"bytes"
	"os"
	"testing"
	"time"

	"github.com/daeuniverse/dae/common"
)

func TestRecorderCloseFlushesPendingSamples(t *testing.T) {
	common.InitMetrics()
	dir := t.TempDir()
	rec := New(dir, time.Second, 1)

	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	rec.mu.Lock()
	if err := rec.sampleLocked(t0); err != nil {
		rec.mu.Unlock()
		t.Fatalf("sampleLocked: %v", err)
	}
	// Verify the single sample is still buffered in memory before Close().
	if len(rec.pending) == 0 {
		rec.mu.Unlock()
		t.Fatal("expected sample to be buffered in pending before Close()")
	}
	rec.mu.Unlock()

	if err := rec.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) == 0 {
		t.Fatal("expected Close() to flush pending samples to disk, but history dir is empty")
	}

	// A new reader on the same directory must stream the flushed sample.
	rec2 := New(dir, time.Second, 1)
	defer rec2.Close()
	var buf bytes.Buffer
	if err := rec2.Stream(&buf, t0.Add(-time.Minute), nil, ""); err != nil {
		t.Fatalf("Stream: %v", err)
	}
	if buf.Len() == 0 {
		t.Fatal("expected flushed sample to be readable via Stream")
	}
}
