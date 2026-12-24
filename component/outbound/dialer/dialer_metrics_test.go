// SPDX-License-Identifier: AGPL-3.0-only

package dialer

import (
	"net"
	"testing"

	"github.com/daeuniverse/dae/common"
	D "github.com/daeuniverse/outbound/dialer"
)

type disconnectMockNetDialer struct {
	mockNetDialer
}

func (m *disconnectMockNetDialer) Disconnect() error { return nil }

func TestDialerCloseDeletesIDMetrics(t *testing.T) {
	common.InitMetrics()
	d := NewDialer(
		&disconnectMockNetDialer{},
		&GlobalOption{},
		&Property{Property: D.Property{Name: "retired"}},
		false,
	)
	id := d.MetricID()
	if id == "" {
		t.Fatal("dialer ID is empty")
	}

	common.Metrics.TrafficBytes.With5([5]string{
		"out", "sub", d.Name, "tcp4", id,
	}).Set(123)

	if err := d.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if removed := common.Metrics.TrafficBytes.DeleteLabelValue(common.LabelDialerID, id); removed != 0 {
		t.Fatalf("retired dialer metrics still present after Close (removed=%d)", removed)
	}
}

func TestDialerCloseDeletesIDMetricsWithActiveConn(t *testing.T) {
	common.InitMetrics()
	d := NewDialer(
		&disconnectMockNetDialer{},
		&GlobalOption{},
		&Property{Property: D.Property{Name: "forced"}},
		false,
	)
	lConn, rConn := net.Pipe()
	d.RegisterConn(lConn, rConn)
	if d.ActiveConnCount() != 1 {
		t.Fatalf("ActiveConnCount = %d, want 1", d.ActiveConnCount())
	}

	id := d.MetricID()
	common.Metrics.ActiveConnections.With5([5]string{
		"out", "sub", d.Name, "tcp4", id,
	}).Set(1)
	common.Metrics.CheckLatency.With5([5]string{
		"out", "sub", d.Name, "tcp4", id,
	}).Set(1)

	if err := d.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if removed := common.Metrics.ActiveConnections.DeleteLabelValue(common.LabelDialerID, id); removed != 0 {
		t.Fatalf("forced-close dialer metrics still present after Close (removed=%d)", removed)
	}
	if removed := common.Metrics.CheckLatency.DeleteLabelValue(common.LabelDialerID, id); removed != 0 {
		t.Fatalf("forced-close check metrics still present after Close (removed=%d)", removed)
	}
}

func TestDialerRetireDeletesCheckMetrics(t *testing.T) {
	common.InitMetrics()
	d := NewDialer(
		&disconnectMockNetDialer{},
		&GlobalOption{},
		&Property{Property: D.Property{Name: "retiring"}},
		false,
	)
	lConn, rConn := net.Pipe()
	d.RegisterConn(lConn, rConn)

	id := d.MetricID()
	common.Metrics.CheckLatency.With5([5]string{
		"out", "sub", d.Name, "tcp4", id,
	}).Set(10)
	common.Metrics.ActiveConnections.With5([5]string{
		"out", "sub", d.Name, "tcp4", id,
	}).Set(1)

	d.Retire()
	hasDialer := func(g *common.Gauge, wantID string) bool {
		found := false
		g.Visit(func(labels [5]string, _ int64) {
			if labels[4] == wantID {
				found = true
			}
		})
		return found
	}
	if hasDialer(common.Metrics.CheckLatency, id) {
		t.Fatal("retired dialer's check metrics still present")
	}
	if !hasDialer(common.Metrics.ActiveConnections, id) {
		t.Fatal("active connection metrics removed while draining")
	}
	if err := d.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}
