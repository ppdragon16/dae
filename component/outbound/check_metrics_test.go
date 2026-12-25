// SPDX-License-Identifier: AGPL-3.0-only

package outbound

import (
	"testing"
	"time"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/outbound/dialer"
)

// TestCheckMetricsPublishedForEveryPolicy pins that the check gauges the
// dashboards read are published for every selector, not only the latency-based
// one: a random or fixed group still shows its current / moving latency (they
// used to show "—"). The rank gauge is only written for selectors that order
// the dialers: random has no order, so its rank series stays absent.
func TestCheckMetricsPublishedForEveryPolicy(t *testing.T) {
	common.InitMetrics()
	option := &dialer.GlobalOption{CheckOptionsProvider: dialer.NewStaticCheckOptionsProvider(dialer.CheckOptions{
		UdpCheckDns:   []string{testUdpCheckDns},
		CheckInterval: 15 * time.Second,
	})}
	// Snapshot looks up the current value of one dialer's series of a gauge.
	valueOf := func(gauge string, group string, d *dialer.Dialer) (int64, bool) {
		idents, values := common.Snapshot()
		prefix := gauge + `{outbound="` + group + `",subtag="",dialer="mock",network="tcp4",dialer_id="` + d.MetricID() + `"}`
		for i, id := range idents {
			if id == prefix {
				return values[i], true
			}
		}
		return 0, false
	}

	build := func(group string, policy dialer.DialerSelectionPolicy) (*DialerGroup, *dialer.Dialer) {
		d := newDirectDialer(option, true)
		g := NewDialerGroup(option, group, []*dialer.Dialer{d}, []*dialer.Annotation{{}}, policy,
			func(bool, *common.NetworkType) {})
		d.Update(true, 40*time.Millisecond, TestNetworkType, nil)
		g.NotifyStatusChange(d)
		return g, d
	}

	// random: current/moving are published, there is no select latency and no rank.
	_, dRandom := build("cm-random", dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Random})
	if v, ok := valueOf("dae_check_latency", "cm-random", dRandom); !ok || v != 40 {
		t.Fatalf("random: check latency = %d (%v), want 40", v, ok)
	}
	if v, ok := valueOf("dae_check_moving_latency", "cm-random", dRandom); !ok || v != 40 {
		t.Fatalf("random: moving latency = %d (%v), want 40", v, ok)
	}
	if _, ok := valueOf("dae_check_select_latency", "cm-random", dRandom); ok {
		t.Fatal("random: select latency should not be published")
	}
	if _, ok := valueOf("dae_dialer_select_index", "cm-random", dRandom); ok {
		t.Fatal("random: select index should not be published")
	}

	// fixed: current/moving are published, the fixed (and alive) dialer ranks 0.
	_, dFixed := build("cm-fixed", dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed, FixedIndex: 0})
	if v, ok := valueOf("dae_check_latency", "cm-fixed", dFixed); !ok || v != 40 {
		t.Fatalf("fixed: check latency = %d (%v), want 40", v, ok)
	}
	if v, ok := valueOf("dae_check_moving_latency", "cm-fixed", dFixed); !ok || v != 40 {
		t.Fatalf("fixed: moving latency = %d (%v), want 40", v, ok)
	}
	if v, ok := valueOf("dae_dialer_select_index", "cm-fixed", dFixed); !ok || v != 0 {
		t.Fatalf("fixed: select index = %d (%v), want 0", v, ok)
	}
	if _, ok := valueOf("dae_check_select_latency", "cm-fixed", dFixed); ok {
		t.Fatal("fixed: select latency should not be published")
	}

	// latency-based: unchanged, including the select latency (last latency).
	_, dLat := build("cm-lat", dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_MinLastLatency})
	if v, ok := valueOf("dae_check_latency", "cm-lat", dLat); !ok || v != 40 {
		t.Fatalf("latency: check latency = %d (%v), want 40", v, ok)
	}
	if v, ok := valueOf("dae_check_select_latency", "cm-lat", dLat); !ok || v != 40 {
		t.Fatalf("latency: select latency = %d (%v), want 40", v, ok)
	}
	if v, ok := valueOf("dae_dialer_select_index", "cm-lat", dLat); !ok || v != 0 {
		t.Fatalf("latency: select index = %d (%v), want 0", v, ok)
	}
}
