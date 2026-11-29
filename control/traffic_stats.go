// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"sync/atomic"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/internal/controlapi"
)

// Traffic accounting for the control API's /api/traffic endpoint.
//
// The Prometheus metric (common.Metrics.TrafficBytes) counts bytes per
// outbound/subtag/dialer/network but adds both directions into one series, so it
// cannot answer "how many bytes went up vs down". These two totals are the
// entire hot-path cost: one atomic add per relayed chunk, next to the metric
// update that already happens there. Rates are deliberately not computed here;
// see TrafficTotals.
var (
	trafficUpTotal   atomic.Int64 // bytes since process start
	trafficDownTotal atomic.Int64
)

// recordTraffic accounts one relayed chunk. It runs on the copy hot path, so it
// does nothing but atomic adds -- no locks, no allocations, no time calls.
func recordTraffic(up bool, n int64) {
	if n <= 0 {
		return
	}
	if up {
		trafficUpTotal.Add(n)
		return
	}
	trafficDownTotal.Add(n)
}

// TrafficTotals returns the bytes relayed since process start, per direction.
// There is no rate here on purpose: a rate is a difference between two samples,
// so clients divide the delta by their own elapsed time -- that stays correct
// when a poll is late or missed, which a server-side one-second window does not.
func TrafficTotals() (up, down int64) {
	return trafficUpTotal.Load(), trafficDownTotal.Load()
}

// TrafficSnapshot returns the running totals for /api/traffic.
func TrafficSnapshot() controlapi.TrafficSample {
	up, down := TrafficTotals()
	return controlapi.TrafficSample{UpTotal: up, DownTotal: down}
}

// RefreshTrafficGauges publishes the cumulative byte totals into the metrics
// registry. A scrape and the history sampler both call it, so a sample carries
// the same traffic numbers no matter who triggered it (otherwise the history
// would record a flat line whenever nobody scrapes).
func RefreshTrafficGauges() {
	if common.Metrics.TrafficUpBytes == nil {
		return
	}
	sample := TrafficSnapshot()
	common.Metrics.TrafficUpBytes.With0().Set(sample.UpTotal)
	common.Metrics.TrafficDownBytes.With0().Set(sample.DownTotal)
}
