// SPDX-License-Identifier: AGPL-3.0-only

package common

import (
	"bytes"
	"strings"
	"testing"
)

// TestGatherAllFilter pins ?names=: only the requested gauges are written, and no
// filter still means everything (the Prometheus endpoint's normal behaviour).
func TestGatherAllFilter(t *testing.T) {
	a := NewGauge("test_filter_a", "k")
	b := NewGauge("test_filter_b")
	a.With1("x").Set(7)
	b.With0().Set(9)

	var all bytes.Buffer
	if err := GatherAll(&all, nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(all.String(), "test_filter_a") || !strings.Contains(all.String(), "test_filter_b") {
		t.Fatalf("nil filter should write every gauge:\n%s", all.String())
	}

	var one bytes.Buffer
	if err := GatherAll(&one, map[string]struct{}{"test_filter_b": {}}); err != nil {
		t.Fatal(err)
	}
	got := one.String()
	if strings.Contains(got, "test_filter_a") {
		t.Fatalf("filtered output leaked test_filter_a:\n%s", got)
	}
	if !strings.Contains(got, "test_filter_b 9") {
		t.Fatalf("filtered output missing the requested gauge:\n%s", got)
	}

	// 名字都认不出来时不能退回"全量" (那会把整个 exposition 发出去)
	var none bytes.Buffer
	if err := GatherAll(&none, map[string]struct{}{"test_filter_missing": {}}); err != nil {
		t.Fatal(err)
	}
	if none.Len() != 0 {
		t.Fatalf("unknown name should write nothing, got %q", none.String())
	}
}

func TestParseMetricsNames(t *testing.T) {
	if parseMetricsNames("") != nil {
		t.Fatal("empty string should mean no filter")
	}
	if parseMetricsNames(" , ") != nil {
		t.Fatal("only separators should mean no filter")
	}
	got := parseMetricsNames(" a , b,")
	if len(got) != 2 {
		t.Fatalf("names = %v", got)
	}
	for _, want := range []string{"a", "b"} {
		if _, ok := got[want]; !ok {
			t.Fatalf("missing %q in %v", want, got)
		}
	}
}

func TestGaugeDeleteLabel1NotIn(t *testing.T) {
	g := NewGauge("test_delete_label1", "upstream")
	g.With1("keep").Set(7)
	g.With1("stale").Set(9)

	if removed := g.DeleteLabel1NotIn(map[string]struct{}{"keep": {}}); removed != 1 {
		t.Fatalf("removed = %d, want 1", removed)
	}

	var out bytes.Buffer
	if err := g.GatherTo(&out, make([]byte, 1024)); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	if !strings.Contains(got, `test_delete_label1{upstream="keep"} 7`) {
		t.Fatalf("kept series missing:\n%s", got)
	}
	if strings.Contains(got, "stale") {
		t.Fatalf("stale series remained:\n%s", got)
	}
}
