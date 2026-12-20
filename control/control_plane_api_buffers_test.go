// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"encoding/json"
	"testing"

	"github.com/daeuniverse/outbound/pool"
)

func TestControlPlaneBufferStatsExactClassesAndBudget(t *testing.T) {
	// Populate a half-step class (6144B) and verify it appears under its exact
	// class name, with L1/L2 occupancy, budget summary, and no dead quic_addr row.
	const halfStep = 6144
	buf := pool.GetBuffer(halfStep)
	pool.PutBuffer(buf)

	var cp ControlPlane
	raw := cp.BufferStats()
	var doc struct {
		Pools []struct {
			Class       string `json:"class"`
			Occupancy   int    `json:"occupancy"`
			L1Occupancy int    `json:"l1_occupancy"`
			L2Occupancy int    `json:"l2_occupancy"`
			Bytes       int    `json:"bytes"`
		} `json:"pools"`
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
			if p.Occupancy < 1 || p.Bytes != p.Occupancy*halfStep {
				t.Fatalf("class 6144B: occ=%d bytes=%d", p.Occupancy, p.Bytes)
			}
		}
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
	for _, q := range doc.Quic {
		if q.Name == "quic_addr" {
			t.Fatalf("retired quic_addr pool should be filtered out, got %+v", doc.Quic)
		}
	}
}
