// SPDX-License-Identifier: AGPL-3.0-only

package common

import (
	"io"
	"strconv"
	"testing"
)

func benchRegistry(b *testing.B, n int) {
	InitMetrics()
	for i := 0; i < n; i++ {
		Metrics.CheckLatency.With5([5]string{"outbound", "sub", "dialer", "tcp4", strconv.Itoa(i)}).Set(int64(i))
	}
}

// BenchmarkGatherAll pins the Prometheus exposition's steady state: the whole
// document, no per-series allocation.
func BenchmarkGatherAll(b *testing.B) {
	benchRegistry(b, 250)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := GatherAll(io.Discard, nil); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkSnapshot pins the metrics-history sampler's cost per tick: one call
// per sample (every 30s by default).
func BenchmarkSnapshot(b *testing.B) {
	benchRegistry(b, 250)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		idents, values := Snapshot()
		if len(idents) == 0 || len(idents) != len(values) {
			b.Fatal("empty snapshot")
		}
	}
}
