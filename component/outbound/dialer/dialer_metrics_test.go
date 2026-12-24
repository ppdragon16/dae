// SPDX-License-Identifier: AGPL-3.0-only

package dialer

import (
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
