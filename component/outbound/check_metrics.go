// SPDX-License-Identifier: AGPL-3.0-only

package outbound

import (
	"time"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/component/outbound/dialer"
)

// logCheckMetrics publishes the per-dialer connectivity-check gauges the
// dashboards read. Every selector calls it from its status-change loop, so a
// group whose policy is random or fixed still shows its current / moving
// latency (and the realtime RTT) even though its selection does not use it:
//
//   - dae_check_latency:           the last successful check latency;
//   - dae_conn_rtt_ms:             the check's DNS exchange round trip, which
//     also feeds the overview's realtime card;
//   - dae_check_moving_latency:    the moving average;
//   - dae_check_select_latency:    the latency the selector sorts by; 0 when the
//     policy does not sort by latency (the series
//     is deleted instead of keeping a stale value);
//   - dae_dialer_select_index:     the rank of every dialer in aliveDialers, in
//     the selector's order (999 when d is not among
//     them). nil means the policy picks without an
//     order (random): d's rank series is deleted so
//     the outbound-latency chart draws no line.
func logCheckMetrics(g *DialerGroup, d *dialer.Dialer, networkType *common.NetworkType, selectLatency time.Duration, aliveDialers []*dialer.Dialer) {
	if d.Retired() || d.Closed() {
		// The check loop may already be mid-probe when Retire() clears the
		// series. Do not resurrect a retired wrapper's check/selection gauges.
		return
	}
	labels := [...]string{
		g.Name,
		d.Property.SubscriptionTag,
		d.Name,
		networkType.String(),
		d.MetricID(),
	}
	if !d.Supported(common.NetworkTypeToIndex(networkType)) {
		// The type lost support (a discovery round probed it down). Delete the
		// gauges instead of keeping them: the last value written before it died
		// is usually a timeout-penalty sample that would otherwise sit there
		// forever as a stale reading — observed as a udp4 gauge stuck at 5s
		// while the healthy types kept updating.
		common.Metrics.CheckLatency.Delete5(labels)
		common.Metrics.CheckMovingLatency.Delete5(labels)
		common.Metrics.CheckSelectLatency.Delete5(labels)
		common.Metrics.DialerSelectIndex.Delete5(labels)
		return
	}

	lastLatency, ok := d.LastLatency(g)
	if !ok {
		return
	}
	common.Metrics.CheckLatency.With5(labels).Set(int64(lastLatency.Milliseconds()))
	// Keep the dashboard's realtime outbound latency fresh even when the
	// outbound's selected dialer sees no new TCP connections for a while: the
	// connectivity check's DNS exchange round trip (the dial excluded, measured
	// in netutils.DnsCheck) goes into the same per-dialer series as the
	// connection round trip (no network label).
	if rtt := d.CheckRTT(); rtt > 0 {
		ms := rtt.Milliseconds()
		if ms < 1 {
			ms = 1
		}
		common.Metrics.ConnRTTMs.With4([4]string{labels[0], labels[1], labels[2], d.MetricID()}).Set(ms)
	}

	if movingLatency := d.MovingAverageLatency(g); movingLatency > 0 {
		common.Metrics.CheckMovingLatency.With5(labels).Set(int64(movingLatency.Milliseconds()))
	}

	if selectLatency > 0 {
		common.Metrics.CheckSelectLatency.With5(labels).Set(int64(selectLatency.Milliseconds()))
	} else {
		// The policy does not sort by latency: drop any value left from a
		// policy that did (a config reload can switch a group to random/fixed).
		common.Metrics.CheckSelectLatency.Delete5(labels)
	}

	if aliveDialers == nil {
		// No ordering (random): no rank, so the outbound-latency chart does not
		// attribute a latency to this outbound at this network.
		common.Metrics.DialerSelectIndex.Delete5(labels)
		return
	}
	found := false
	for i, x := range aliveDialers {
		if x == d {
			found = true
		}
		lab := [...]string{g.Name, x.Property.SubscriptionTag, x.Name, networkType.String(), x.MetricID()}
		common.Metrics.DialerSelectIndex.With5(lab).Set(int64(i))
	}
	if !found {
		common.Metrics.DialerSelectIndex.With5(labels).Set(999)
	}
}
