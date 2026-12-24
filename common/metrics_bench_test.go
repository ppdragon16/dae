// SPDX-License-Identifier: AGPL-3.0-only

package common

import (
	"bytes"
	"io"
	"strconv"
	"strings"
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

// BenchmarkGatherColumns pins the compact /api/metrics?format=columns writer:
// the full form sorts the (ident, value) list from a pool and the reuse form
// only writes the values — both allocate nothing in steady state.
func BenchmarkGatherColumns(b *testing.B) {
	benchRegistry(b, 250)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := GatherColumns(io.Discard, nil, ""); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkGatherColumnsReuse(b *testing.B) {
	benchRegistry(b, 250)
	var buf bytes.Buffer
	if err := GatherColumns(&buf, nil, ""); err != nil {
		b.Fatal(err)
	}
	hash := ""
	for _, line := range strings.Split(buf.String(), "\n") {
		if rest, ok := strings.CutPrefix(line, "#schema-hash "); ok {
			hash = rest
			break
		}
	}
	if hash == "" {
		b.Fatal("no schema hash")
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := GatherColumns(io.Discard, nil, hash); err != nil {
			b.Fatal(err)
		}
	}
}
