// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	D "github.com/daeuniverse/outbound/dialer"
)

// TestControlPlaneRealtimeStats pins the /api/realtime payload: one row per
// outbound carrying the connection count, the selected dialer's RTT (with the
// selection fields the overview needs) and the combined traffic rate, plus the
// global up/down rate and the memory gauges. An outbound with no live dialer
// is reported as broken with its dialer names.
func TestControlPlaneRealtimeStats(t *testing.T) {
	common.InitMetrics()
	ac := common.Metrics.ActiveConnections
	rtt := common.Metrics.ConnRTTMs
	rss, heap, limit := common.Metrics.RssKb, common.Metrics.HeapInuse, common.Metrics.MemLimit
	defer func() {
		ac.Reset()
		rtt.Reset()
		rss.Reset()
		heap.Reset()
		limit.Reset()
	}()

	ac.With5([5]string{"us", "lxy", "d1", "tcp4", "1"}).Set(2)
	ac.With5([5]string{"us", "btf", "d3", "tcp6", "5"}).Set(1)
	ac.With5([5]string{"mix", "evo", "d2", "udp4", "2"}).Set(4)

	option := &dialer.GlobalOption{CheckOptionsProvider: dialer.NewStaticCheckOptionsProvider(dialer.CheckOptions{UdpCheckDns: []string{"1.1.1.1:53"}, CheckInterval: time.Hour})}
	mkGroup := func(name, dialerName string) (*outbound.DialerGroup, *dialer.Dialer) {
		d := dialer.NewDialer(&raceStubProxy{}, option, &dialer.Property{Property: D.Property{Name: dialerName}}, false)
		g := outbound.NewDialerGroup(option, name, []*dialer.Dialer{d}, []*dialer.Annotation{{}},
			dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed, FixedIndex: 0},
			func(bool, *common.NetworkType) {})
		return g, d
	}
	usGroup, usDialer := mkGroup("us", "btf")
	defer usGroup.Close()
	mixGroup, _ := mkGroup("mix", "d2")
	defer mixGroup.Close()
	// A group whose only dialer is dead and that has no selection (a latency
	// policy never picks a dialer that has not passed a check).
	deadDialer := dialer.NewDialer(&raceStubProxy{}, option, &dialer.Property{Property: D.Property{Name: "dead"}}, false)
	deadGroup := outbound.NewDialerGroup(option, "dead", []*dialer.Dialer{deadDialer}, []*dialer.Annotation{{}},
		dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_MinLastLatency},
		func(bool, *common.NetworkType) {})
	defer deadGroup.Close()
	deadDialer.Update(false, 0, common.NETWORK_TCP4, errors.New("down"))

	rtt.With4([4]string{"us", "", "btf", usDialer.MetricID()}).Set(83)
	rtt.With4([4]string{"us", "", "other", "99"}).Set(555)

	// The built-in direct outbound and a redirect source must not appear in the
	// realtime list.
	directGroup, _ := mkGroup("direct", "direct")
	defer directGroup.Close()
	redirGroup, _ := mkGroup("redir", "r")
	defer redirGroup.Close()

	var cp ControlPlane
	cp.outbounds.Store(testOutboundTable([]*outbound.DialerGroup{usGroup, mixGroup, deadGroup, directGroup, redirGroup}))
	cp.muOutboundRedirects.Lock()
	cp.outboundRedirects = map[consts.OutboundIndex]consts.OutboundIndex{4: 0}
	cp.publishOutboundRedirectsLocked()
	cp.muOutboundRedirects.Unlock()
	rss.With0().Set(100)
	heap.With0().Set(50)
	limit.With0().Set(1000)

	var doc struct {
		Time   int64 `json:"time"`
		Memory struct {
			RssKB       int64 `json:"rss_kb"`
			HeapInuseKB int64 `json:"heap_inuse_kb"`
			MemLimit    int64 `json:"mem_limit_bytes"`
		} `json:"memory"`
		Outbound []struct {
			Outbound   string   `json:"outbound"`
			Connection int64    `json:"connection"`
			RTT        int64    `json:"rtt"`
			Dialer     string   `json:"dialer"`
			Network    string   `json:"network"`
			Cover      string   `json:"cover"`
			Alive      bool     `json:"alive"`
			Broken     bool     `json:"broken"`
			Dialers    []string `json:"dialers"`
			Subtags    []struct {
				Subtag     string `json:"subtag"`
				Connection int64  `json:"connection"`
			} `json:"subtags"`
		} `json:"outbound"`
		Traffic struct {
			Down int64 `json:"down"`
			Up   int64 `json:"up"`
		} `json:"traffic"`
	}
	buf := new(bytes.Buffer)
	if err := cp.WriteRealtime(buf); err != nil {
		t.Fatalf("WriteRealtime: %v", err)
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if doc.Time == 0 {
		t.Fatal("time not set")
	}
	if doc.Memory.RssKB != 100 || doc.Memory.HeapInuseKB != 50 || doc.Memory.MemLimit != 1000 {
		t.Fatalf("memory = %+v", doc.Memory)
	}
	if len(doc.Outbound) != 3 {
		t.Fatalf("outbound rows = %d, want 3 (direct and redirect sources skipped): %+v", len(doc.Outbound), doc.Outbound)
	}
	for _, o := range doc.Outbound {
		if o.Outbound == "direct" || o.Outbound == "redir" {
			t.Fatalf("outbound %q must not be listed: %+v", o.Outbound, doc.Outbound)
		}
	}
	us := doc.Outbound[0]
	if us.Outbound != "us" || us.Connection != 3 || us.RTT != 83 ||
		us.Dialer != "btf" || us.Network != "tcp6" || us.Cover != "t64u64" || !us.Alive {
		t.Fatalf("us row = %+v", us)
	}
	// The connection pie groups by outbound|subtag: the row keeps that breakdown.
	if len(us.Subtags) != 2 ||
		us.Subtags[0].Subtag != "btf" || us.Subtags[0].Connection != 1 ||
		us.Subtags[1].Subtag != "lxy" || us.Subtags[1].Connection != 2 {
		t.Fatalf("us subtags = %+v, want btf=1 then lxy=2", us.Subtags)
	}
	mix := doc.Outbound[1]
	if mix.Outbound != "mix" || mix.Connection != 4 || mix.RTT != 0 ||
		mix.Dialer != "d2" || mix.Cover != "t64u64" || !mix.Alive ||
		len(mix.Subtags) != 1 || mix.Subtags[0].Subtag != "evo" || mix.Subtags[0].Connection != 4 {
		t.Fatalf("mix row = %+v", mix)
	}
	dead := doc.Outbound[2]
	if dead.Outbound != "dead" || !dead.Broken || dead.Dialer != "" ||
		len(dead.Dialers) != 1 || dead.Dialers[0] != "dead" {
		t.Fatalf("dead row = %+v, want broken with its dialer names", dead)
	}
	_ = usDialer.MetricID()

	// Global traffic rate: the bytes/s since the previous call, 0 on the first
	// sample and after no new bytes.
	cp.WriteRealtime(io.Discard) // baseline
	recordTraffic(true, 4000)
	recordTraffic(false, 8000)
	time.Sleep(20 * time.Millisecond)
	// The rate is reported in the payload: read it back from a fresh response.
	buf.Reset()
	if err := cp.WriteRealtime(buf); err != nil {
		t.Fatalf("WriteRealtime: %v", err)
	}
	var doc2 struct {
		Traffic struct {
			Down int64 `json:"down"`
			Up   int64 `json:"up"`
		} `json:"traffic"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc2); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if doc2.Traffic.Up <= 0 || doc2.Traffic.Down <= 0 {
		t.Fatalf("traffic = %+v, want positive global rates", doc2.Traffic)
	}
	// No new bytes -> zeros.
	buf.Reset()
	_ = cp.WriteRealtime(buf)
	var zero struct {
		Traffic struct {
			Down int64 `json:"down"`
			Up   int64 `json:"up"`
		} `json:"traffic"`
	}
	_ = json.Unmarshal(buf.Bytes(), &zero)
	if zero.Traffic.Up != 0 || zero.Traffic.Down != 0 {
		t.Fatalf("traffic without new bytes = %+v, want zeros", zero.Traffic)
	}
}

func TestWriteRealtimePrefersOutboundConnRTTAndFallsBackWhenStale(t *testing.T) {
	common.InitMetrics()
	rttMetric := common.Metrics.ConnRTTMs
	defer rttMetric.Reset()

	prevMaxAge := realtimeConnRTTMaxAge
	realtimeConnRTTMaxAge = 20 * time.Millisecond
	defer func() { realtimeConnRTTMaxAge = prevMaxAge }()

	option := &dialer.GlobalOption{CheckOptionsProvider: dialer.NewStaticCheckOptionsProvider(dialer.CheckOptions{UdpCheckDns: []string{"1.1.1.1:53"}, CheckInterval: time.Hour})}
	dPrimary := dialer.NewDialer(&raceStubProxy{}, option, &dialer.Property{Property: D.Property{Name: "sg1"}}, false)
	dBackup := dialer.NewDialer(&raceStubProxy{}, option, &dialer.Property{Property: D.Property{Name: "my1"}}, false)
	g := outbound.NewDialerGroup(option, "sg", []*dialer.Dialer{dPrimary, dBackup}, []*dialer.Annotation{{}, {}},
		dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed, FixedIndex: 0},
		func(bool, *common.NetworkType) {})
	defer g.Close()

	// Seed selected primary's ConnRTTMs (e.g. from periodic check).
	rttMetric.With4([4]string{"sg", "", dPrimary.Name, dPrimary.MetricID()}).Set(240)

	var cp ControlPlane
	cp.outbounds.Store(testOutboundTable([]*outbound.DialerGroup{g}))

	readRow := func() (gotRTT int64, gotDialer string) {
		t.Helper()
		var buf bytes.Buffer
		if err := cp.WriteRealtime(&buf); err != nil {
			t.Fatalf("WriteRealtime: %v", err)
		}
		var doc struct {
			Outbound []struct {
				RTT    int64  `json:"rtt"`
				Dialer string `json:"dialer"`
			} `json:"outbound"`
		}
		if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if len(doc.Outbound) != 1 {
			t.Fatalf("outbound rows = %d, want 1", len(doc.Outbound))
		}
		return doc.Outbound[0].RTT, doc.Outbound[0].Dialer
	}

	// Idle: falls back to selected primary's ConnRTTMs.
	if gotRTT, gotDialer := readRow(); gotRTT != 240 || gotDialer != "sg1" {
		t.Fatalf("idle = (rtt=%d, dialer=%q), want (240, sg1)", gotRTT, gotDialer)
	}

	// Recent real connection RTT (e.g. backup race winner): overrides rtt while keeping dialer=sg1.
	g.RecordConnRTT(95)
	if gotRTT, gotDialer := readRow(); gotRTT != 95 || gotDialer != "sg1" {
		t.Fatalf("raced = (rtt=%d, dialer=%q), want (95, sg1)", gotRTT, gotDialer)
	}

	// After freshness window expires: falls back to selected primary's ConnRTTMs.
	time.Sleep(35 * time.Millisecond)
	if gotRTT, gotDialer := readRow(); gotRTT != 240 || gotDialer != "sg1" {
		t.Fatalf("stale = (rtt=%d, dialer=%q), want (240, sg1)", gotRTT, gotDialer)
	}
}

func BenchmarkControlPlaneWriteRealtime(b *testing.B) {
	common.InitMetrics()
	ac := common.Metrics.ActiveConnections
	rtt := common.Metrics.ConnRTTMs
	option := &dialer.GlobalOption{CheckOptionsProvider: dialer.NewStaticCheckOptionsProvider(dialer.CheckOptions{UdpCheckDns: []string{"1.1.1.1:53"}, CheckInterval: time.Hour})}
	d := dialer.NewDialer(&raceStubProxy{}, option, &dialer.Property{Property: D.Property{Name: "btf"}}, false)
	g := outbound.NewDialerGroup(option, "us", []*dialer.Dialer{d}, []*dialer.Annotation{{}},
		dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed, FixedIndex: 0},
		func(bool, *common.NetworkType) {})
	defer g.Close()
	var cp ControlPlane
	cp.outbounds.Store(testOutboundTable([]*outbound.DialerGroup{g}))
	ac.With5([5]string{"us", "btf", "btf", "tcp4", d.MetricID()}).Set(3)
	rtt.With4([4]string{"us", "", "btf", d.MetricID()}).Set(42)
	defer func() {
		ac.Reset()
		rtt.Reset()
	}()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = cp.WriteRealtime(io.Discard)
	}
}

// TestAppendJSONString pins the hand-written string escaper against
// encoding/json's default output: control/quote/backslash and the HTML
// sensitive characters (<, >, &) are escaped, U+2028/U+2029 are escaped, and
// invalid UTF-8 bytes become U+FFFD so the output is always valid UTF-8 JSON.
func TestAppendJSONString(t *testing.T) {
	exact := []string{
		"", "us", "普通中文", "emoji 😀", "\uFFFD",
		`quote"back\slash`, "\x00\x01\x08\x09\x0a\x0c\x0d\x1f",
		"<script>&", "line\u2028sep\u2029par",
	}
	for _, s := range exact {
		want, err := json.Marshal(s)
		if err != nil {
			t.Fatalf("json.Marshal(%q): %v", s, err)
		}
		if got := appendJSONString(nil, s); string(got) != string(want) {
			t.Errorf("appendJSONString(%q) = %s, want %s", s, got, want)
		}
	}
	// Invalid UTF-8: one U+FFFD per bad byte; the result must be valid UTF-8
	// JSON that decodes to the replacement.
	invalid := []struct{ in, want string }{
		{"bad\xffbyte", "bad\uFFFDbyte"},
		{"trunc\xe4\xb8", "trunc\uFFFD\uFFFD"},
		{"mixed\x80ok", "mixed\uFFFDok"},
	}
	for _, c := range invalid {
		got := appendJSONString(nil, c.in)
		if !utf8.Valid(got) {
			t.Errorf("appendJSONString(%q) produced invalid UTF-8: %q", c.in, got)
			continue
		}
		var v string
		if err := json.Unmarshal(got, &v); err != nil {
			t.Errorf("appendJSONString(%q) is not valid JSON: %v", c.in, err)
			continue
		}
		if v != c.want {
			t.Errorf("appendJSONString(%q) decodes to %q, want %q", c.in, v, c.want)
		}
	}
}

// TestWriteRealtimeEscapesNames checks that names with quotes, HTML-sensitive
// characters and invalid UTF-8 still yield valid JSON that decodes back (with
// the invalid byte replaced by U+FFFD, like encoding/json).
func TestWriteRealtimeEscapesNames(t *testing.T) {
	common.InitMetrics()
	option := &dialer.GlobalOption{CheckOptionsProvider: dialer.NewStaticCheckOptionsProvider(dialer.CheckOptions{UdpCheckDns: []string{"1.1.1.1:53"}, CheckInterval: time.Hour})}
	mk := func(groupName, dialerName string) *outbound.DialerGroup {
		d := dialer.NewDialer(&raceStubProxy{}, option, &dialer.Property{Property: D.Property{Name: dialerName}}, false)
		return outbound.NewDialerGroup(option, groupName, []*dialer.Dialer{d}, []*dialer.Annotation{{}},
			dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed, FixedIndex: 0},
			func(bool, *common.NetworkType) {})
	}
	g1 := mk(`we"ird<&>`, `d"1<&>`)
	defer g1.Close()
	g2 := mk("bad\xffout", "d2")
	defer g2.Close()

	var cp ControlPlane
	cp.outbounds.Store(testOutboundTable([]*outbound.DialerGroup{g1, g2}))
	buf := new(bytes.Buffer)
	if err := cp.WriteRealtime(buf); err != nil {
		t.Fatalf("WriteRealtime: %v", err)
	}
	if !utf8.Valid(buf.Bytes()) {
		t.Fatalf("payload is not valid UTF-8: %q", buf.String())
	}
	var doc struct {
		Outbound []struct {
			Outbound string `json:"outbound"`
			Dialer   string `json:"dialer"`
		} `json:"outbound"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(doc.Outbound) != 2 {
		t.Fatalf("outbound rows = %+v", doc.Outbound)
	}
	if doc.Outbound[0].Outbound != `we"ird<&>` || doc.Outbound[0].Dialer != `d"1<&>` {
		t.Fatalf("special names did not round-trip: %+v", doc.Outbound[0])
	}
	if doc.Outbound[1].Outbound != "bad\uFFFDout" {
		t.Fatalf("invalid UTF-8 name = %q, want the U+FFFD replacement", doc.Outbound[1].Outbound)
	}
}

// TestWriteRealtimeConcurrent runs many concurrent writers: the traffic rate
// sample is taken under the lock, so no caller may see a negative interval and
// every response must be valid JSON.
func TestWriteRealtimeConcurrent(t *testing.T) {
	common.InitMetrics()
	option := &dialer.GlobalOption{CheckOptionsProvider: dialer.NewStaticCheckOptionsProvider(dialer.CheckOptions{UdpCheckDns: []string{"1.1.1.1:53"}, CheckInterval: time.Hour})}
	d := dialer.NewDialer(&raceStubProxy{}, option, &dialer.Property{Property: D.Property{Name: "btf"}}, false)
	g := outbound.NewDialerGroup(option, "us", []*dialer.Dialer{d}, []*dialer.Annotation{{}},
		dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed, FixedIndex: 0},
		func(bool, *common.NetworkType) {})
	defer g.Close()
	var cp ControlPlane
	cp.outbounds.Store(testOutboundTable([]*outbound.DialerGroup{g}))

	recordTraffic(true, 1000)
	recordTraffic(false, 2000)
	var wg sync.WaitGroup
	errCh := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var buf bytes.Buffer
			recordTraffic(true, 100)
			for j := 0; j < 25; j++ {
				buf.Reset()
				if err := cp.WriteRealtime(&buf); err != nil {
					errCh <- err
					return
				}
				var doc struct {
					Traffic struct {
						Down int64 `json:"down"`
						Up   int64 `json:"up"`
					} `json:"traffic"`
				}
				if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
					errCh <- err
					return
				}
				if doc.Traffic.Up < 0 || doc.Traffic.Down < 0 {
					errCh <- errors.New("negative traffic rate")
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
}
