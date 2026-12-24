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

func TestGaugeDeleteLabelNotIn(t *testing.T) {
	g := NewGauge("test_delete_label_notin", "upstream")
	g.With1("keep").Set(7)
	g.With1("stale").Set(9)

	if removed := g.DeleteLabelNotIn(0, map[string]struct{}{"keep": {}}); removed != 1 {
		t.Fatalf("removed = %d, want 1", removed)
	}

	var out bytes.Buffer
	if err := g.GatherTo(&out, make([]byte, 1024)); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	if !strings.Contains(got, `test_delete_label_notin{upstream="keep"} 7`) {
		t.Fatalf("kept series missing:\n%s", got)
	}
	if strings.Contains(got, "stale") {
		t.Fatalf("stale series remained:\n%s", got)
	}
}

func TestGaugeDeleteLabelNotInUsesRequestedIndex(t *testing.T) {
	g := NewGauge("test_delete_label_index", "outbound", "network")
	g.With2([2]string{"keep-out", "keep-net"}).Set(1)
	g.With2([2]string{"keep-out", "stale-net"}).Set(2)

	if removed := g.DeleteLabelNotIn(1, map[string]struct{}{"keep-net": {}}); removed != 1 {
		t.Fatalf("removed = %d, want 1", removed)
	}
	if removed := g.DeleteLabelNotIn(0, map[string]struct{}{"keep-out": {}}); removed != 0 {
		t.Fatalf("removed with valid labels = %d, want 0", removed)
	}
	if removed := g.DeleteLabelNotIn(-1, map[string]struct{}{"keep-out": {}}); removed != 0 {
		t.Fatalf("removed with invalid index = %d, want 0", removed)
	}
}

func TestGaugeDeleteLabelValue(t *testing.T) {
	g := NewGauge("test_delete_label_value", "outbound", "subtag", "dialer", "network", LabelDialerID)
	g.With5([5]string{"o", "s", "d", "tcp4", "1"}).Set(1)
	g.With5([5]string{"o", "s", "d", "tcp4", "2"}).Set(2)

	if removed := g.DeleteLabelValue(LabelDialerID, "1"); removed != 1 {
		t.Fatalf("removed = %d, want 1", removed)
	}
	if removed := g.DeleteLabelValue(LabelDialerID, "1"); removed != 0 {
		t.Fatalf("removed on second pass = %d, want 0", removed)
	}

	var out bytes.Buffer
	if err := g.GatherTo(&out, make([]byte, 1024)); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	if strings.Contains(got, `dialer_id="1"`) || !strings.Contains(got, `dialer_id="2"`) {
		t.Fatalf("unexpected gauges after dialer ID delete:\n%s", got)
	}
}

// TestGatherColumns pins the compact column format: one identifier per line
// (sorted), one line of values in the same order, a schema hash in the full
// form and "#schema-reuse" (no identifiers) when the caller's hint matches.
func TestGatherColumns(t *testing.T) {
	a := NewGauge("test_col_a", "k")
	b := NewGauge("test_col_b")
	a.With1("x").Set(7)
	a.With1("y").Set(8)
	b.With0().Set(9)

	type parsed struct {
		hash   string
		idents []string
		values []int64
		reuse  bool
	}
	parse := func(text string) parsed {
		t.Helper()
		p := parsed{}
		lines := strings.Split(text, "\n")
		need := 0
		for i := 0; i < len(lines); i++ {
			line := lines[i]
			switch {
			case need > 0:
				p.idents = append(p.idents, line)
				need--
			case strings.HasPrefix(line, "#schema-hash "):
				p.hash = strings.TrimPrefix(line, "#schema-hash ")
			case strings.HasPrefix(line, "#schema "):
				need = 0
				for _, c := range strings.TrimPrefix(line, "#schema ") {
					need = need*10 + int(c-'0')
				}
			case line == "#schema-reuse":
				p.reuse = true
			case line == "#values":
				if i+1 < len(lines) && lines[i+1] != "" {
					for _, f := range strings.Split(lines[i+1], " ") {
						var v int64
						for _, c := range f {
							v = v*10 + int64(c-'0')
						}
						p.values = append(p.values, v)
					}
				}
				return p
			}
		}
		return p
	}

	var full bytes.Buffer
	if err := GatherColumns(&full, nil, ""); err != nil {
		t.Fatal(err)
	}
	all := parse(full.String())
	if len(all.hash) != 16 || strings.Trim(all.hash, "0123456789abcdef") != "" {
		t.Fatalf("schema hash = %q, want 16 hex chars:\n%s", all.hash, full.String())
	}
	if all.reuse {
		t.Fatalf("first response must carry the schema:\n%s", full.String())
	}
	// The two test identifiers come in sorted order, before anything else with a
	// later name.
	if len(all.idents) != len(all.values) {
		t.Fatalf("idents %d != values %d", len(all.idents), len(all.values))
	}
	idx := -1
	for i, id := range all.idents {
		if id == `test_col_a{k="x"}` {
			idx = i
		}
	}
	if idx < 0 {
		t.Fatalf("identifier missing:\n%s", full.String())
	}
	if all.values[idx] != 7 {
		t.Fatalf("value of test_col_a{k=\"x\"} = %d, want 7", all.values[idx])
	}
	if !strings.Contains(full.String(), "#schema-hash "+all.hash+"\n#schema ") {
		t.Fatalf("full header wrong:\n%s", full.String())
	}

	// A matching hint omits the identifiers and keeps the same values.
	var reuse bytes.Buffer
	if err := GatherColumns(&reuse, nil, all.hash); err != nil {
		t.Fatal(err)
	}
	rp := parse(reuse.String())
	if !rp.reuse || len(rp.idents) != 0 {
		t.Fatalf("reuse response should carry no identifiers:\n%s", reuse.String())
	}
	if len(rp.values) != len(all.values) {
		t.Fatalf("reuse values = %d, want %d", len(rp.values), len(all.values))
	}
	for i := range all.values {
		if rp.values[i] != all.values[i] {
			t.Fatalf("reuse value %d = %d, want %d", i, rp.values[i], all.values[i])
		}
	}
	if strings.Contains(reuse.String(), "test_col_") {
		t.Fatalf("reuse response leaked identifiers:\n%s", reuse.String())
	}

	// A stale hint falls back to the full form (and the same hash, since the
	// identifiers did not change).
	var stale bytes.Buffer
	if err := GatherColumns(&stale, nil, "0000000000000000"); err != nil {
		t.Fatal(err)
	}
	sp := parse(stale.String())
	if sp.reuse || sp.hash != all.hash || len(sp.idents) != len(all.idents) {
		t.Fatalf("stale hint should get the full schema with the same hash:\n%s", stale.String())
	}

	// names= filters the identifiers, and the hash follows the filtered set.
	var filtered bytes.Buffer
	if err := GatherColumns(&filtered, map[string]struct{}{"test_col_b": {}}, ""); err != nil {
		t.Fatal(err)
	}
	fp := parse(filtered.String())
	if len(fp.idents) != 1 || fp.idents[0] != "test_col_b" {
		t.Fatalf("filtered identifiers = %v", fp.idents)
	}
	if len(fp.values) != 1 || fp.values[0] != 9 {
		t.Fatalf("filtered values = %v", fp.values)
	}
	if fp.hash == all.hash {
		t.Fatalf("filtered schema hash should differ from the unfiltered one")
	}
}
