// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"encoding/json"
	"fmt"

	"github.com/daeuniverse/outbound/pool"
	quic "github.com/daeuniverse/quic-go"
)

// BufferStatsJSON returns the buffer-pool statistics as a JSON document: the
// pool classes the text server tabulates, plus the QUIC pools.
func (c *ControlPlane) BufferStats() json.RawMessage {
	var stats pool.StatsSnapshot
	pool.PoolStats(&stats)
	// "Retained" is what the text command calls it: buffers alive in the ring
	// right now, valued at their class size. That is the closest thing to a
	// "how much memory do the pools hold" number, which is the interesting one
	// on the memory-capped router.
	rows := make([]map[string]any, 0, len(stats))
	var (
		totalGets, totalPuts, totalRing, totalPool, totalAlloc, totalDemoted uint64
		totalOcc, totalBytes                                                 int
	)
	for i, s := range stats {
		if s.Gets == 0 && s.Occupancy == 0 {
			continue
		}
		class := 1 << i
		totalGets += s.Gets
		totalPuts += s.Puts
		totalRing += s.RingHit
		totalPool += s.PoolHit
		totalAlloc += s.Alloc
		totalDemoted += s.Demoted
		totalOcc += s.Occupancy
		totalBytes += s.Occupancy * class
		rows = append(rows, map[string]any{
			"class":     fmt.Sprintf("%dB", class),
			"gets":      s.Gets,
			"puts":      s.Puts,
			"ring_hit":  s.RingHit,
			"pool_hit":  s.PoolHit,
			"alloc":     s.Alloc,
			"demoted":   s.Demoted,
			"abandoned": s.Abandoned,
			"occupancy": s.Occupancy,
			"max":       s.Max,
			"bytes":     s.Occupancy * class, // retained bytes of this class
		})
	}
	buffer, large, addr := quic.PacketBufferPoolStats()
	quicPools := []map[string]any{
		{"name": "quic_buffer", "stats": buffer},
		{"name": "quic_large", "stats": large},
		{"name": "quic_addr", "stats": addr},
	}
	quicBytes := buffer.ByteSize*buffer.Occupancy + large.ByteSize*large.Occupancy + addr.ByteSize*addr.Occupancy
	out := map[string]any{
		"pools": rows,
		"total": map[string]any{
			"gets": totalGets, "puts": totalPuts, "ring_hit": totalRing,
			"pool_hit": totalPool, "alloc": totalAlloc, "demoted": totalDemoted,
			"occupancy": totalOcc,
		},
		"quic": quicPools,
		// retained: ring occupancy valued at buffer size, userspace + quic.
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
