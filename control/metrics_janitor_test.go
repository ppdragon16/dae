// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"testing"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	D "github.com/daeuniverse/outbound/dialer"
)

func TestReconcileRetiredOutboundMetrics(t *testing.T) {
	common.InitMetrics()
	cp := &ControlPlane{}
	cp.outbounds.Store(testOutboundTable([]*outbound.DialerGroup{{Name: "janitor-live"}}))

	retired := dialer.NewDialer(
		&raceStubProxy{},
		&dialer.GlobalOption{},
		&dialer.Property{Property: D.Property{Name: "retired"}},
		false,
	)
	live := dialer.NewDialer(
		&raceStubProxy{},
		&dialer.GlobalOption{},
		&dialer.Property{Property: D.Property{Name: "live"}},
		false,
	)
	cp.retiredDialers.Store(retired, struct{}{})

	const (
		liveOut       = "janitor-live"
		retiredOut    = "janitor-retired"
		retiredChkOut = "janitor-retired-check"
		activeOldOut  = "janitor-active-old"
		staleOut      = "janitor-stale"
		subtag        = "sub"
		dialerName    = "d"
		network       = "tcp4"
	)
	retiredID := retired.MetricID()
	liveID := live.MetricID()

	set5 := func(g *common.Gauge, outboundName, dialerID string, value int64) {
		g.With5([5]string{outboundName, subtag, dialerName, network, dialerID}).Set(value)
	}
	set5(common.Metrics.ActiveConnections, liveOut, liveID, 1)
	set5(common.Metrics.TrafficBytes, retiredOut, retiredID, 100)
	set5(common.Metrics.CheckLatency, retiredChkOut, retiredID, 5)
	set5(common.Metrics.ActiveConnections, activeOldOut, liveID, 1)
	set5(common.Metrics.TrafficBytes, staleOut, liveID, 77)
	common.Metrics.CheckLatency.With5([5]string{staleOut, subtag, dialerName, network, liveID}).Set(9)

	cp.reconcileRetiredDialerAndOutboundMetrics()

	hasOutbound := func(g *common.Gauge, outboundName string) bool {
		found := false
		g.Visit(func(labels [5]string, _ int64) {
			if labels[0] == outboundName {
				found = true
			}
		})
		return found
	}
	if !hasOutbound(common.Metrics.ActiveConnections, liveOut) {
		t.Fatal("current outbound metrics were pruned")
	}
	if !hasOutbound(common.Metrics.TrafficBytes, retiredOut) {
		t.Fatal("retired dialer's outbound metrics were pruned")
	}
	if hasOutbound(common.Metrics.CheckLatency, retiredChkOut) {
		t.Fatal("retired dialer's check metrics were not pruned")
	}
	if !hasOutbound(common.Metrics.ActiveConnections, activeOldOut) {
		t.Fatal("active connection's outbound metrics were pruned")
	}
	if hasOutbound(common.Metrics.TrafficBytes, staleOut) || hasOutbound(common.Metrics.CheckLatency, staleOut) {
		t.Fatal("idle retired outbound metrics were not pruned")
	}

	// Once the reused live wrapper has no active connection, the old outbound
	// name is no longer in use and the next sweep can prune it.
	set5(common.Metrics.ActiveConnections, activeOldOut, liveID, 0)
	cp.reconcileRetiredDialerAndOutboundMetrics()
	if hasOutbound(common.Metrics.ActiveConnections, activeOldOut) {
		t.Fatal("idle reused outbound metrics were not pruned")
	}
}

func TestReconcileRetiredDialerMetrics(t *testing.T) {
	common.InitMetrics()
	newDialer := func(name string) *dialer.Dialer {
		return dialer.NewDialer(
			&raceStubProxy{},
			&dialer.GlobalOption{},
			&dialer.Property{Property: D.Property{Name: name}},
			false,
		)
	}
	live := newDialer("janitor-live")
	retired := newDialer("janitor-retired")
	active := newDialer("janitor-active")
	stale := newDialer("janitor-stale")

	cp := &ControlPlane{}
	cp.outbounds.Store(testOutboundTable([]*outbound.DialerGroup{{
		Name:    "janitor-live",
		Dialers: []*dialer.Dialer{live},
	}}))
	cp.retiredDialers.Store(retired, struct{}{})

	const (
		subtag  = "sub"
		network = "tcp4"
		dialerN = "d"
	)
	set5 := func(g *common.Gauge, id string, value int64) {
		g.With5([5]string{"janitor-out", subtag, dialerN, network, id}).Set(value)
	}
	set5(common.Metrics.TrafficBytes, live.MetricID(), 1)
	set5(common.Metrics.TrafficBytes, retired.MetricID(), 2)
	set5(common.Metrics.ActiveConnections, retired.MetricID(), 1)
	set5(common.Metrics.CheckLatency, retired.MetricID(), 6)
	set5(common.Metrics.ActiveConnections, active.MetricID(), 1)
	set5(common.Metrics.TrafficBytes, stale.MetricID(), 3)
	set5(common.Metrics.CheckLatency, stale.MetricID(), 4)
	common.Metrics.DialerHandshakeMs.With2([2]string{dialerN, stale.MetricID()}).Set(5)

	cp.reconcileRetiredDialerAndOutboundMetrics()

	hasDialer := func(g *common.Gauge, id string) bool {
		found := false
		g.Visit(func(labels [5]string, _ int64) {
			idx := g.LabelIndex(common.LabelDialerID)
			if idx >= 0 && labels[idx] == id {
				found = true
			}
		})
		return found
	}
	if !hasDialer(common.Metrics.TrafficBytes, live.MetricID()) {
		t.Fatal("live dialer metrics were pruned")
	}
	if !hasDialer(common.Metrics.TrafficBytes, retired.MetricID()) {
		t.Fatal("retired dialer metrics were pruned while draining")
	}
	if !hasDialer(common.Metrics.ActiveConnections, retired.MetricID()) {
		t.Fatal("retired dialer's active connection metric was pruned while draining")
	}
	if hasDialer(common.Metrics.CheckLatency, retired.MetricID()) {
		t.Fatal("retired dialer's check metrics were not pruned")
	}
	if !hasDialer(common.Metrics.ActiveConnections, active.MetricID()) {
		t.Fatal("active dialer metrics were pruned")
	}
	if hasDialer(common.Metrics.TrafficBytes, stale.MetricID()) ||
		hasDialer(common.Metrics.CheckLatency, stale.MetricID()) ||
		hasDialer(common.Metrics.DialerHandshakeMs, stale.MetricID()) {
		t.Fatal("stale dialer metrics were not pruned")
	}

	set5(common.Metrics.ActiveConnections, active.MetricID(), 0)
	cp.reconcileRetiredDialerAndOutboundMetrics()
	if hasDialer(common.Metrics.ActiveConnections, active.MetricID()) {
		t.Fatal("idle stale dialer metrics were not pruned")
	}
}
