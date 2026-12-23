// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"encoding/json"
	"testing"

	"github.com/daeuniverse/outbound/pool"
)

func TestControlPlaneBufferStatsExactClassesAndBudget(t *testing.T) {
	// Populate a half-step class (6144B), trigger an L1 hit, and verify it
	// appears under its exact class name with L1_hit/L2_hit, L1/L2 occupancy,
	// budget summary, and no dead quic_addr row.
	const halfStep = 6144
	buf := pool.GetBuffer(halfStep)
	pool.PutBuffer(buf)
	buf = pool.GetBuffer(halfStep)
	pool.PutBuffer(buf)

	var cp ControlPlane
	raw := cp.BufferStats()
	var doc struct {
		Pools []struct {
			Class       string `json:"class"`
			L1Hit       uint64 `json:"L1_hit"`
			L2Hit       uint64 `json:"L2_hit"`
			Occupancy   int    `json:"occupancy"`
			L1Occupancy int    `json:"l1_occupancy"`
			L2Occupancy int    `json:"l2_occupancy"`
			L1Cap       int    `json:"l1_cap"`
			Max         int    `json:"max"`
			Bytes       int    `json:"bytes"`
		} `json:"pools"`
		Total struct {
			L1Hit uint64 `json:"L1_hit"`
			L2Hit uint64 `json:"L2_hit"`
		} `json:"total"`
		Budget struct {
			TotalBytes    int64 `json:"total_bytes"`
			ReservedBytes int64 `json:"reserved_bytes"`
			ActualBytes   int64 `json:"actual_bytes"`
		} `json:"budget"`
		Quic []struct {
			Name string `json:"name"`
		} `json:"quic"`
		Retained struct {
			UserspaceBytes int64 `json:"userspace_bytes"`
		} `json:"retained"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal BufferStats: %v", err)
	}

	found6K := false
	for _, p := range doc.Pools {
		if p.Occupancy != p.L1Occupancy+p.L2Occupancy {
			t.Fatalf("class %s: occupancy=%d != l1(%d)+l2(%d)", p.Class, p.Occupancy, p.L1Occupancy, p.L2Occupancy)
		}
		if p.Class == "6144B" {
			found6K = true
			if p.Occupancy < 1 || p.Bytes != p.Occupancy*halfStep || p.L1Cap <= 0 || p.Max <= 0 {
				t.Fatalf("class 6144B: occ=%d bytes=%d l1_cap=%d max=%d", p.Occupancy, p.Bytes, p.L1Cap, p.Max)
			}
			if p.L1Hit < 1 {
				t.Fatalf("class 6144B: L1_hit=%d, want >= 1", p.L1Hit)
			}
		}
	}
	if doc.Total.L1Hit < 1 {
		t.Fatalf("total.L1_hit=%d, want >= 1", doc.Total.L1Hit)
	}
	if !found6K {
		t.Fatalf("expected exact half-step class 6144B in BufferStats, got %+v", doc.Pools)
	}
	if doc.Budget.TotalBytes <= 0 || doc.Budget.ActualBytes < halfStep || doc.Budget.ReservedBytes < doc.Budget.ActualBytes {
		t.Fatalf("unexpected budget: %+v", doc.Budget)
	}
	if doc.Retained.UserspaceBytes != doc.Budget.ActualBytes {
		t.Fatalf("retained.userspace_bytes=%d != budget.actual_bytes=%d",
			doc.Retained.UserspaceBytes, doc.Budget.ActualBytes)
	}
	// The DATAGRAM receive buffers now come from the injected class pool and
	// must not appear as a quic pool; the packet-buffer pools stay in the quic
	// section (quic_addr is retired and filtered out).
	for _, q := range doc.Quic {
		if q.Name == "quic_datagram" {
			t.Fatalf("quic_datagram is pooled by the class pool and must not be exposed, got %+v", doc.Quic)
		}
		if q.Name == "quic_addr" {
			t.Fatalf("retired quic_addr pool should be filtered out, got %+v", doc.Quic)
		}
	}
}
