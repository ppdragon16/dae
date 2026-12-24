// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	D "github.com/daeuniverse/outbound/dialer"
)

// TestControlPlaneRealtimeStats pins the /api/realtime payload, aggregated per
// outbound: [{outbound, n}] connection counts, [{outbound, ms}] RTT of each
// outbound's selected dialer, per-second traffic (global up/down and the
// combined per-outbound rate) and the memory gauges.
func TestControlPlaneRealtimeStats(t *testing.T) {
	common.InitMetrics()
	ac := common.Metrics.ActiveConnections
	rtt := common.Metrics.ConnRTTMs
	tb := common.Metrics.TrafficBytes
	rss, heap, limit := common.Metrics.RssKb, common.Metrics.HeapInuse, common.Metrics.MemLimit
	defer func() {
		ac.Reset()
		rtt.Reset()
		tb.Reset()
		rss.Reset()
		heap.Reset()
		limit.Reset()
	}()

	// Connections collapse subtag/dialer/network into one row per outbound.
	ac.With5([5]string{"us", "lxy", "d1", "tcp4", "1"}).Set(2)
	ac.With5([5]string{"us", "btf", "d3", "tcp6", "5"}).Set(1)
	ac.With5([5]string{"mix", "evo", "d2", "udp4", "2"}).Set(4)

	// A group whose tcp4-selected dialer has an RTT sample; another dialer's
	// sample must not leak into the outbound's row.
	option := &dialer.GlobalOption{CheckOptionsProvider: dialer.NewStaticCheckOptionsProvider(dialer.CheckOptions{UdpCheckDns: []string{"1.1.1.1:53"}, CheckInterval: time.Hour})}
	d := dialer.NewDialer(&raceStubProxy{}, option, &dialer.Property{Property: D.Property{Name: "btf"}}, false)
	// Fixed policy: the group selects d for every network type without waiting
	// for a connectivity check (which would be what sets the supported bits).
	g := outbound.NewDialerGroup(option, "us", []*dialer.Dialer{d}, []*dialer.Annotation{{}},
		dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed, FixedIndex: 0},
		func(bool, *common.NetworkType) {})
	defer g.Close()
	rtt.With4([4]string{"us", "", "btf", d.MetricID()}).Set(83)
	rtt.With4([4]string{"us", "", "other", "99"}).Set(555)

	var cp ControlPlane
	cp.outbounds.Store(testOutboundTable([]*outbound.DialerGroup{g}))
	rss.With0().Set(100)
	heap.With0().Set(50)
	limit.With0().Set(1000)

	var doc struct {
		Time        int64 `json:"time"`
		Connections []struct {
			Outbound string `json:"outbound"`
			N        int64  `json:"n"`
		} `json:"connections"`
		Traffic struct {
			Up         int64 `json:"up"`
			Down       int64 `json:"down"`
			ByOutbound []struct {
				Outbound  string `json:"outbound"`
				BytesPerS int64  `json:"bytes_per_s"`
			} `json:"by_outbound"`
		} `json:"traffic"`
		Memory struct {
			RssKB       int64 `json:"rss_kb"`
			HeapInuseKB int64 `json:"heap_inuse_kb"`
			MemLimit    int64 `json:"mem_limit_bytes"`
		} `json:"memory"`
		RTT []struct {
			Outbound string `json:"outbound"`
			MS       int64  `json:"ms"`
		} `json:"rtt"`
	}
	if err := json.Unmarshal(cp.RealtimeStats(), &doc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if doc.Time == 0 {
		t.Fatal("time not set")
	}
	if len(doc.Connections) != 2 ||
		doc.Connections[0].Outbound != "mix" || doc.Connections[0].N != 4 ||
		doc.Connections[1].Outbound != "us" || doc.Connections[1].N != 3 {
		t.Fatalf("connections = %+v, want mix=4 then us=3", doc.Connections)
	}
	if doc.Memory.RssKB != 100 || doc.Memory.HeapInuseKB != 50 || doc.Memory.MemLimit != 1000 {
		t.Fatalf("memory = %+v", doc.Memory)
	}
	if len(doc.RTT) != 1 || doc.RTT[0].Outbound != "us" || doc.RTT[0].MS != 83 {
		t.Fatalf("rtt = %+v, want us=83 (the selected dialer only)", doc.RTT)
	}

	// Per-second traffic: global up/down and the combined per-outbound rate,
	// 0 on the first sample and after no new bytes.
	cp.RealtimeStats() // baseline
	recordTraffic(true, 4000)
	recordTraffic(false, 8000)
	tb.With5([5]string{"us", "btf", "btf", "tcp4", d.MetricID()}).Set(1000)
	tb.With5([5]string{"mix", "evo", "d2", "udp4", "2"}).Set(2000)
	time.Sleep(20 * time.Millisecond)
	up, down, byOut := trafficRates()
	if up <= 0 || down <= 0 {
		t.Fatalf("trafficRates = %d/%d, want positive global rates", up, down)
	}
	if byOut["us"] <= 0 || byOut["mix"] <= 0 {
		t.Fatalf("trafficRates by outbound = %+v, want positive us and mix", byOut)
	}
	if up2, down2, byOut2 := trafficRates(); up2 != 0 || down2 != 0 || byOut2["us"] != 0 || byOut2["mix"] != 0 {
		t.Fatalf("trafficRates without new bytes = %d/%d/%v, want zeros", up2, down2, byOut2)
	}
}
