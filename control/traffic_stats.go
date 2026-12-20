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
// Separate cache lines prevent false sharing between concurrent upload and
// download byte updates across cores.
type paddedTrafficCounter struct {
	v atomic.Int64
	_ [56]byte
}

const trafficStripeCount = 16

var (
	trafficUpStripes   [trafficStripeCount]paddedTrafficCounter
	trafficDownStripes [trafficStripeCount]paddedTrafficCounter
)

// recordTraffic accounts one relayed chunk. It runs on the copy hot path, so it
// does nothing but a single atomic add onto a cache-line-isolated stripe.
func recordTraffic(up bool, n int64) {
	if n <= 0 {
		return
	}
	// Fibonacci multiplicative hash spreads power-of-two chunk sizes (1K..32K)
	// across all 16 stripes instead of collapsing them onto stripe 0.
	idx := (uint64(n) * 0x9e3779b97f4a7c15) >> 60
	if up {
		trafficUpStripes[idx].v.Add(n)
		return
	}
	trafficDownStripes[idx].v.Add(n)
}

// recordTrafficStripe accounts one relayed chunk on the caller's pre-selected
// stripe (typically connectionEntry.ID), spreading concurrent connections
// uniformly across cache lines even when all flows transfer identical chunks.
func recordTrafficStripe(up bool, n int64, stripe uint64) {
	if n <= 0 {
		return
	}
	idx := stripe & (trafficStripeCount - 1)
	if up {
		trafficUpStripes[idx].v.Add(n)
		return
	}
	trafficDownStripes[idx].v.Add(n)
}

// TrafficTotals returns the bytes relayed since process start, per direction.
// There is no rate here on purpose: a rate is a difference between two samples,
// so clients divide the delta by their own elapsed time -- that stays correct
// when a poll is late or missed, which a server-side one-second window does not.
func TrafficTotals() (up, down int64) {
	for i := range trafficStripeCount {
		up += trafficUpStripes[i].v.Load()
		down += trafficDownStripes[i].v.Load()
	}
	return up, down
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
