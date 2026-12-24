// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"context"
	"time"

	"github.com/daeuniverse/dae/common"
)

// metricsJanitorInterval is how often the metrics janitor reconciles
// configuration-owned label sets with the live Gauge series. The sweep also
// acts as a safety net for a late write from an old DNS controller after a
// configuration reload.
const metricsJanitorInterval = 30 * time.Second

func (c *ControlPlane) startMetricsJanitor() {
	c.loopMu.Lock()
	if c.loopsClosed {
		c.loopMu.Unlock()
		return
	}
	c.metricsJanitorWg.Add(1)
	c.loopMu.Unlock()
	go func() {
		defer c.metricsJanitorWg.Done()
		c.runMetricsJanitor(c.ctx)
	}()
}

func (c *ControlPlane) runMetricsJanitor(ctx context.Context) {
	ticker := time.NewTicker(metricsJanitorInterval)
	defer ticker.Stop()
	// Reconcile once immediately: a control-plane hot reload reuses the same
	// process-wide metric registry, so the previous plane's series may still be
	// present when the successor starts serving.
	c.reconcileDNSUpstreamMetrics()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.reconcileDNSUpstreamMetrics()
		}
	}
}

// reconcileDNSUpstreamMetrics removes DNS upstream metric series for labels
// that are no longer present in the active DNS configuration. AsIs is dynamic:
// it is kept only while request routing can still select it. The "unknown"
// fallback is never kept; if an abnormal path creates it, the next sweep drops
// it again.
func (c *ControlPlane) reconcileDNSUpstreamMetrics() {
	c.metricsReconcileMu.Lock()
	defer c.metricsReconcileMu.Unlock()
	c.reconcileDNSUpstreamMetricsLocked()
}

func (c *ControlPlane) reconcileDNSUpstreamMetricsLocked() {
	dc := c.dnsController.Load()
	if dc == nil {
		return
	}
	keep := c.dnsMetricsKeepScratch
	if keep == nil {
		keep = make(map[string]struct{}, 8)
		c.dnsMetricsKeepScratch = keep
	}
	populateDNSUpstreamMetricKeepLabels(dc, keep)
	if common.Metrics.DnsUpstreamUs != nil {
		common.Metrics.DnsUpstreamUs.DeleteLabelNotIn(0, keep)
	}
	if common.Metrics.DnsUpstreamReqs != nil {
		common.Metrics.DnsUpstreamReqs.DeleteLabelNotIn(0, keep)
	}
}

func populateDNSUpstreamMetricKeepLabels(dc *DnsController, keep map[string]struct{}) {
	clear(keep)
	if dc == nil {
		return
	}
	dc.ForEachUpstreamLabel(func(label string) {
		keep[label] = struct{}{}
	})
	if dc.CanSelectAsIs() {
		keep[dnsAsIsMetricLabel] = struct{}{}
	}
}
