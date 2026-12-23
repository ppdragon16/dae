// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"encoding/json"
	"fmt"

	"github.com/daeuniverse/outbound/pool"
	quic "github.com/daeuniverse/quic-go"
)

// BufferStats returns the buffer-pool statistics as a JSON document: exact
// userspace pool classes (including half-step classes above 4 KiB and L1/L2
// occupancy), the global userspace byte budget, plus active QUIC pools.
func (c *ControlPlane) BufferStats() json.RawMessage {
	classStats, budget := pool.AllClassStats()
	// "Retained" is the buffers alive in L1 + L2 right now, valued at their
	// exact class size. That is the closest thing to a "how much memory do
	// the pools hold" number on a memory-capped router.
	rows := make([]map[string]any, 0, len(classStats))
	var (
		totalGets, totalPuts, totalL1Hit, totalL2Hit, totalPool, totalAlloc, totalDemoted uint64
		totalOcc, totalL1Occ, totalL2Occ, totalBytes                                      int
	)
	for _, s := range classStats {
		if s.Gets == 0 && s.Occupancy == 0 {
			continue
		}
		class := s.Size
		bytes := s.Occupancy * class
		totalGets += s.Gets
		totalPuts += s.Puts
		totalL1Hit += s.L1Hit
		totalL2Hit += s.L2Hit
		totalPool += s.PoolHit
		totalAlloc += s.Alloc
		totalDemoted += s.Demoted
		totalOcc += s.Occupancy
		totalL1Occ += s.L1Occupancy
		totalL2Occ += s.L2Occupancy
		totalBytes += bytes
		rows = append(rows, map[string]any{
			"class":        fmt.Sprintf("%dB", class),
			"gets":         s.Gets,
			"puts":         s.Puts,
			"L1_hit":       s.L1Hit,
			"L2_hit":       s.L2Hit,
			"pool_hit":     s.PoolHit,
			"alloc":        s.Alloc,
			"demoted":      s.Demoted,
			"abandoned":    s.Abandoned,
			"occupancy":    s.Occupancy,
			"l1_occupancy": s.L1Occupancy,
			"l2_occupancy": s.L2Occupancy,
			"max":          s.Max,
			"l1_cap":       s.L1Cap,
			"bytes":        bytes, // exact retained bytes of this class (L1 + L2)
		})
	}
	// The DATAGRAM receive buffers come from the injected class pool (see
	// outbound/pool) and are reported in the class rows above; only the packet
	// buffer pools are still QUIC-owned.
	buffer, large, addr := quic.PacketBufferPoolStats()
	quicPools := make([]map[string]any, 0, 3)
	for _, qp := range []struct {
		name  string
		stats quic.PoolStats
	}{
		{"quic_buffer", buffer},
		{"quic_large", large},
		{"quic_addr", addr},
	} {
		// Skip retired/inactive pools (e.g. quic_addr after netip.AddrPort migration).
		if qp.stats.ByteSize == 0 && qp.stats.Gets == 0 && qp.stats.Occupancy == 0 {
			continue
		}
		quicPools = append(quicPools, map[string]any{
			"name":  qp.name,
			"stats": qp.stats,
		})
	}
	quicBytes := buffer.ByteSize*buffer.Occupancy + large.ByteSize*large.Occupancy +
		addr.ByteSize*addr.Occupancy
	out := map[string]any{
		"pools": rows,
		"total": map[string]any{
			"gets": totalGets, "puts": totalPuts, "L1_hit": totalL1Hit, "L2_hit": totalL2Hit,
			"pool_hit": totalPool, "alloc": totalAlloc, "demoted": totalDemoted,
			"occupancy": totalOcc, "l1_occupancy": totalL1Occ, "l2_occupancy": totalL2Occ,
		},
		"budget": map[string]any{
			"total_bytes":    budget.TotalBytes,
			"reserved_bytes": budget.ReservedBytes,
			"actual_bytes":   budget.ActualBytes,
		},
		"quic": quicPools,
		// retained: L1 + L2 occupancy valued at exact buffer size, userspace + quic.
		"retained": map[string]any{
			"buffers":         totalOcc + buffer.Occupancy + large.Occupancy + addr.Occupancy,
			"bytes":           totalBytes + quicBytes,
			"userspace_bytes": totalBytes,
			"quic_bytes":      quicBytes,
		},
	}
	b, _ := json.Marshal(out)
	return json.RawMessage(b)
}
