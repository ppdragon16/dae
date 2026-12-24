// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"context"
	"time"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/component/outbound/dialer"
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
	c.reconcileRetiredDialerAndOutboundMetrics()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.reconcileDNSUpstreamMetrics()
			c.reconcileRetiredDialerAndOutboundMetrics()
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

// reconcileRetiredDialerAndOutboundMetrics removes series for dialer wrappers
// and outbounds that no longer exist. It keeps:
//   - live wrappers and live outbounds;
//   - retired wrappers and outbounds still referenced by their series;
//   - wrappers/outbounds with active connections (including late teardown
//     writes after Dialer.Close()).
//
// The four connectivity-check metrics are stricter: a retired wrapper keeps
// draining connection/traffic metrics, but its check/selection series are
// removed immediately. The two dimensions share one scan of ActiveConnections
// and final prune passes.
func (c *ControlPlane) reconcileRetiredDialerAndOutboundMetrics() {
	c.outboundMetricsMu.Lock()
	defer c.outboundMetricsMu.Unlock()

	table := c.outboundTable()
	if len(table.groups) == 0 {
		return
	}

	dialerKeep := c.dialerMetricsKeepScratch
	if dialerKeep == nil {
		dialerKeep = make(map[string]struct{}, 16)
		c.dialerMetricsKeepScratch = dialerKeep
	}
	clear(dialerKeep)

	outboundKeep := c.outboundMetricsKeepScratch
	if outboundKeep == nil {
		outboundKeep = make(map[string]struct{}, 16)
		c.outboundMetricsKeepScratch = outboundKeep
	}
	clear(outboundKeep)

	for _, g := range table.groups {
		if g != nil {
			outboundKeep[g.Name] = struct{}{}
		}
	}
	retiredIDs := make(map[string]struct{})
	for _, d := range table.liveDialers() {
		if d != nil {
			if id := d.MetricID(); id != "" {
				dialerKeep[id] = struct{}{}
				if d.Retired() || d.Closed() {
					retiredIDs[id] = struct{}{}
				}
			}
		}
	}

	c.retiredDialers.Range(func(key, _ any) bool {
		d, ok := key.(*dialer.Dialer)
		if !ok || d == nil {
			return true
		}
		if id := d.MetricID(); id != "" {
			dialerKeep[id] = struct{}{}
			retiredIDs[id] = struct{}{}
		}
		return true
	})

	dialerGauges := []*common.Gauge{
		common.Metrics.ActiveConnections,
		common.Metrics.TrafficBytes,
		common.Metrics.ErrorCount,
		common.Metrics.ConnRTTMs,
		common.Metrics.DialerHandshakeMs,
	}
	checkGauges := []*common.Gauge{
		common.Metrics.CheckLatency,
		common.Metrics.CheckMovingLatency,
		common.Metrics.CheckSelectLatency,
		common.Metrics.DialerSelectIndex,
	}

	// A wrapper can be reused across groups, so an old outbound can still have
	// live connections even when its group object no longer exists. The same
	// scan catches wrappers whose relay is still winding down after Close.
	if g := common.Metrics.ActiveConnections; g != nil {
		idIdx := g.LabelIndex(common.LabelDialerID)
		outIdx := g.LabelIndex("outbound")
		if idIdx >= 0 && outIdx >= 0 {
			g.Visit(func(labels [5]string, value int64) {
				if value > 0 {
					dialerKeep[labels[idIdx]] = struct{}{}
					outboundKeep[labels[outIdx]] = struct{}{}
				}
			})
		}
	}

	if len(retiredIDs) > 0 {
		// A draining wrapper's connection/traffic series keep its outbound name
		// alive; check series are pruned below for the same retired wrapper.
		for _, g := range dialerGauges {
			if g == nil {
				continue
			}
			idIdx := g.LabelIndex(common.LabelDialerID)
			outIdx := g.LabelIndex("outbound")
			if idIdx < 0 || outIdx < 0 {
				continue
			}
			g.Visit(func(labels [5]string, _ int64) {
				if _, ok := retiredIDs[labels[idIdx]]; ok {
					outboundKeep[labels[outIdx]] = struct{}{}
				}
			})
		}
	}

	prune := func(g *common.Gauge, idKeep map[string]struct{}) {
		if g == nil {
			return
		}
		if idIdx := g.LabelIndex(common.LabelDialerID); idIdx >= 0 {
			g.DeleteLabelNotIn(idIdx, idKeep)
		}
		if outIdx := g.LabelIndex("outbound"); outIdx >= 0 {
			g.DeleteLabelNotIn(outIdx, outboundKeep)
		}
	}
	for _, g := range dialerGauges {
		prune(g, dialerKeep)
	}
	// Check/selection metrics are only meaningful for non-retired wrappers.
	// Connection/traffic metrics above keep retired wrappers until they drain;
	// the check pass removes them now.
	for id := range retiredIDs {
		delete(dialerKeep, id)
	}
	for _, g := range checkGauges {
		prune(g, dialerKeep)
	}
}
