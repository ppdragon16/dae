// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"encoding/json"
	"sort"
	"sync"
	"time"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/component/outbound/dialer"
)

// RealtimeStats returns the per-second overview payload, aggregated per
// outbound:
//
//	connections: [{outbound, n}]        live connection count per outbound
//	rtt:         [{outbound, ms}]       RTT of the outbound's currently selected
//	                                    dialer (same slot order as the overview)
//	traffic:     {up, down, by_outbound: [{outbound, bytes_per_s}]}
//	                                    per-second rates; the per-outbound value
//	                                    is the combined up+down byte rate
//	memory:      {rss_kb, heap_inuse_kb, mem_limit_bytes}
//
// The cumulative traffic totals and the periodical check latency stay on
// /api/metrics, which the overview polls every 30s.
func (c *ControlPlane) RealtimeStats() json.RawMessage {
	type connRow struct {
		Outbound string `json:"outbound"`
		N        int64  `json:"n"`
	}
	type rttRow struct {
		Outbound string `json:"outbound"`
		MS       int64  `json:"ms"`
	}
	type trafficRow struct {
		Outbound  string `json:"outbound"`
		BytesPerS int64  `json:"bytes_per_s"`
	}

	connBy := map[string]int64{}
	common.Metrics.ActiveConnections.Walk(func(labels []string, v int64) {
		connBy[labels[0]] += v
	})
	conns := make([]connRow, 0, len(connBy))
	for out, n := range connBy {
		conns = append(conns, connRow{Outbound: out, N: n})
	}
	sort.Slice(conns, func(i, j int) bool { return conns[i].Outbound < conns[j].Outbound })

	// RTT of each outbound's selected dialer. The slot order (tcp6, tcp4, udp6,
	// udp4) matches the overview's "outbound" row, so the value shown there is
	// exactly this one.
	type rttKey struct{ outbound, dialer, id string }
	rttBy := map[rttKey]int64{}
	common.Metrics.ConnRTTMs.Walk(func(labels []string, v int64) {
		rttBy[rttKey{labels[0], labels[2], labels[3]}] = v
	})
	rtts := make([]rttRow, 0, 4)
	if t := c.outboundTable(); t != nil {
		for _, idx := range t.order {
			dg := t.groups[idx]
			if dg == nil {
				continue
			}
			var sel *dialer.Dialer
			for _, ni := range []int{1, 0, 3, 2} { // tcp6, tcp4, udp6, udp4
				if d := dg.Selected(common.IndexToNetworkType(ni)); d != nil {
					sel = d
					break
				}
			}
			if sel == nil {
				continue
			}
			if v, ok := rttBy[rttKey{dg.Name, sel.Name, sel.MetricID()}]; ok {
				rtts = append(rtts, rttRow{Outbound: dg.Name, MS: v})
			}
		}
	}

	upRate, downRate, byOut := trafficRates()
	traffic := make([]trafficRow, 0, len(byOut))
	for out, bps := range byOut {
		traffic = append(traffic, trafficRow{Outbound: out, BytesPerS: bps})
	}
	sort.Slice(traffic, func(i, j int) bool { return traffic[i].Outbound < traffic[j].Outbound })

	out := map[string]any{
		"time":        time.Now().UnixMilli(),
		"connections": conns,
		"traffic":     map[string]any{"up": upRate, "down": downRate, "by_outbound": traffic},
		"memory": map[string]any{
			"rss_kb":          common.Metrics.RssKb.Value(),
			"heap_inuse_kb":   common.Metrics.HeapInuse.Value(),
			"mem_limit_bytes": common.Metrics.MemLimit.Value(),
		},
		"rtt": rtts,
	}
	b, _ := json.Marshal(out)
	return json.RawMessage(b)
}

var (
	trafficRateMu   sync.Mutex
	trafficRatePrev struct {
		up, down int64
		byOut    map[string]int64
		at       time.Time
	}
)

// trafficRates returns the bytes relayed per second since the previous call:
// the global up/down totals and the combined per-outbound breakdown (from the
// per-outbound cumulative dae_traffic_bytes gauge). Rates are deltas over the
// actual elapsed time, so a late or missed poll still reports the true
// average; the first call reports zeros.
func trafficRates() (up, down int64, byOut map[string]int64) {
	now := time.Now()
	totUp, totDown := TrafficTotals()
	cur := map[string]int64{}
	common.Metrics.TrafficBytes.Walk(func(labels []string, v int64) {
		cur[labels[0]] += v
	})
	trafficRateMu.Lock()
	defer trafficRateMu.Unlock()
	prev := trafficRatePrev
	trafficRatePrev.up, trafficRatePrev.down, trafficRatePrev.byOut, trafficRatePrev.at = totUp, totDown, cur, now
	byOut = make(map[string]int64, len(cur))
	dt := now.Sub(prev.at).Seconds()
	if prev.at.IsZero() || dt <= 0 {
		for out := range cur {
			byOut[out] = 0
		}
		return 0, 0, byOut
	}
	rate := func(delta int64) int64 {
		if delta < 0 {
			return 0
		}
		return int64(float64(delta) / dt)
	}
	up, down = rate(totUp-prev.up), rate(totDown-prev.down)
	for out, v := range cur {
		byOut[out] = rate(v - prev.byOut[out])
	}
	return up, down, byOut
}
