// SPDX-License-Identifier: AGPL-3.0-only

package dnstop

import (
	"strconv"
	"testing"
	"time"
)

// BenchmarkObserve measures the DNS path's cost: enqueueing one answered name
// while the aggregator drains the queue, i.e. what production looks like. It has
// to stay in the tens of nanoseconds: this runs for every DNS query.
func BenchmarkObserve(b *testing.B) {
	r, err := Start(b.TempDir())
	if err != nil {
		b.Fatalf("Start: %v", err)
	}
	b.Cleanup(r.Close)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ObserveDone("a1b2c3d4.douyin.com.")
	}
}

// BenchmarkObserveParallel is the same under concurrent DNS handlers, which is
// the case the queue exists for.
func BenchmarkObserveParallel(b *testing.B) {
	r, err := Start(b.TempDir())
	if err != nil {
		b.Fatalf("Start: %v", err)
	}
	b.Cleanup(r.Close)

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			ObserveDone("a1b2c3d4.douyin.com.")
		}
	})
}

// BenchmarkObserveReject measures the reject queue, which carries the rarer
// policy-blocked names.
func BenchmarkObserveReject(b *testing.B) {
	r, err := Start(b.TempDir())
	if err != nil {
		b.Fatalf("Start: %v", err)
	}
	b.Cleanup(r.Close)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ObserveReject("ads.example.com.")
	}
}

// BenchmarkEncode measures one flush's serialization after warmup: the writer
// reuses its buffer and scratch slices, so a flush should not allocate.
func BenchmarkEncode(b *testing.B) {
	r, err := newRecorder(b.TempDir())
	if err != nil {
		b.Fatalf("newRecorder: %v", err)
	}
	b.Cleanup(r.Close)
	base := time.Now()
	for i := 0; i < MaxDomains; i++ {
		r.apply([]string{"d" + strconv.Itoa(i) + ".com."}, false, base)
		r.apply([]string{"d" + strconv.Itoa(i) + ".com."}, true, base.Add(-time.Hour))
	}

	r.mu.RLock()
	defer r.mu.RUnlock()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r.enc = r.encodeLocked(r.enc[:0])
	}
}

// BenchmarkApply measures folding a batch of names that are already in the
// table: no entry, no map growth.
func BenchmarkApply(b *testing.B) {
	r, err := newRecorder(b.TempDir())
	if err != nil {
		b.Fatalf("newRecorder: %v", err)
	}
	b.Cleanup(r.Close)
	names := make([]string, batchSize)
	for i := range names {
		names[i] = "d" + strconv.Itoa(i) + ".com."
	}
	base := time.Now()
	r.apply(names, false, base)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r.apply(names, false, base)
	}
}
