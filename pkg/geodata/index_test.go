/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package geodata

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

func buildSyntheticGeoSiteFile(t testing.TB, count int) string {
	t.Helper()
	list := &GeoSiteList{Entry: make([]*GeoSite, 0, count)}
	for i := range count {
		code := fmt.Sprintf("SITE-%04d", i)
		domains := make([]*Domain, 20)
		for j := range domains {
			domains[j] = &Domain{
				Type:  Domain_RootDomain,
				Value: fmt.Sprintf("d%d.s%d.example.com", j, i),
			}
		}
		list.Entry = append(list.Entry, &GeoSite{
			CountryCode: code,
			Domain:      domains,
		})
	}
	raw, err := proto.Marshal(list)
	if err != nil {
		t.Fatalf("marshal GeoSiteList: %v", err)
	}
	path := filepath.Join(t.TempDir(), "geosite.dat")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatalf("write geosite.dat: %v", err)
	}
	return path
}

func TestBuildIndexAndDecodeWithIndex(t *testing.T) {
	path := buildSyntheticGeoSiteFile(t, 200)
	idx, err := BuildIndex(path)
	if err != nil {
		t.Fatalf("BuildIndex: %v", err)
	}

	for _, code := range []string{"SITE-0000", "site-0099", "SiTe-0199"} {
		want, err := Decode(path, code)
		if err != nil {
			t.Fatalf("Decode(%q): %v", code, err)
		}
		got, err := DecodeWithIndex(path, idx, code)
		if err != nil {
			t.Fatalf("DecodeWithIndex(%q): %v", code, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("DecodeWithIndex(%q) bytes mismatch", code)
		}
		gs, err := UnmarshalGeoSiteWithIndex(path, idx, code)
		if err != nil || len(gs.Domain) != 20 {
			t.Fatalf("UnmarshalGeoSiteWithIndex(%q) = (%v, %v)", code, gs, err)
		}
	}

	if _, err := DecodeWithIndex(path, idx, "does-not-exist"); err != errCodeNotFound {
		t.Fatalf("DecodeWithIndex(missing) err = %v, want errCodeNotFound", err)
	}
}

func TestBuildIndexEdgeCases(t *testing.T) {
	t.Run("duplicate_code_keeps_first", func(t *testing.T) {
		list := &GeoSiteList{
			Entry: []*GeoSite{
				{
					CountryCode: "DUP",
					Domain:      []*Domain{{Type: Domain_Full, Value: "first.example.com"}},
				},
				{
					CountryCode: "dup",
					Domain:      []*Domain{{Type: Domain_Full, Value: "second.example.com"}},
				},
			},
		}
		raw, err := proto.Marshal(list)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		path := filepath.Join(t.TempDir(), "dup.dat")
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatalf("write: %v", err)
		}
		idx, err := BuildIndex(path)
		if err != nil {
			t.Fatalf("BuildIndex: %v", err)
		}
		want, err := Decode(path, "dup")
		if err != nil {
			t.Fatalf("Decode: %v", err)
		}
		got, err := DecodeWithIndex(path, idx, "DUP")
		if err != nil {
			t.Fatalf("DecodeWithIndex: %v", err)
		}
		if !bytes.Equal(got, want) {
			t.Fatal("DecodeWithIndex mismatch on duplicate code")
		}
		gs, err := UnmarshalGeoSiteWithIndex(path, idx, "dup")
		if err != nil || len(gs.Domain) != 1 || gs.Domain[0].Value != "first.example.com" {
			t.Fatalf("expected first duplicate entry, got (%v, %v)", gs, err)
		}
	})

	t.Run("long_code_exceeding_header_buffer", func(t *testing.T) {
		longCode := "LONG-" + strings.Repeat("A", 96)
		list := &GeoSiteList{
			Entry: []*GeoSite{
				{
					CountryCode: longCode,
					Domain:      []*Domain{{Type: Domain_RootDomain, Value: "longcode.example.com"}},
				},
			},
		}
		raw, err := proto.Marshal(list)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		path := filepath.Join(t.TempDir(), "long.dat")
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatalf("write: %v", err)
		}
		idx, err := BuildIndex(path)
		if err != nil {
			t.Fatalf("BuildIndex: %v", err)
		}
		want, err := Decode(path, strings.ToLower(longCode))
		if err != nil {
			t.Fatalf("Decode: %v", err)
		}
		got, err := DecodeWithIndex(path, idx, strings.ToLower(longCode))
		if err != nil {
			t.Fatalf("DecodeWithIndex: %v", err)
		}
		if !bytes.Equal(got, want) {
			t.Fatal("DecodeWithIndex mismatch on >64-byte code")
		}
	})

	t.Run("non_canonical_field_order_falls_back", func(t *testing.T) {
		domBytes, err := proto.Marshal(&Domain{Type: Domain_Full, Value: "reordered.example.com"})
		if err != nil {
			t.Fatalf("marshal domain: %v", err)
		}
		// Build a GeoSite entry with field 2 (domain) before field 1 (country_code).
		var entry []byte
		entry = protowire.AppendTag(entry, 2, protowire.BytesType)
		entry = protowire.AppendBytes(entry, domBytes)
		entry = protowire.AppendTag(entry, 1, protowire.BytesType)
		entry = protowire.AppendString(entry, "REORDERED")

		var listRaw []byte
		listRaw = protowire.AppendTag(listRaw, 1, protowire.BytesType)
		listRaw = protowire.AppendBytes(listRaw, entry)

		path := filepath.Join(t.TempDir(), "reordered.dat")
		if err := os.WriteFile(path, listRaw, 0600); err != nil {
			t.Fatalf("write: %v", err)
		}
		if _, err := BuildIndex(path); err == nil {
			t.Fatal("expected BuildIndex to reject non-canonical field order and trigger fallback")
		}
		gs, err := UnmarshalGeoSiteWithIndex(path, nil, "reordered")
		if err != nil || len(gs.Domain) != 1 || gs.Domain[0].Value != "reordered.example.com" {
			t.Fatalf("fallback UnmarshalGeoSiteWithIndex = (%v, %v)", gs, err)
		}
	})

	t.Run("truncated_trailing_entry", func(t *testing.T) {
		list := &GeoSiteList{
			Entry: []*GeoSite{
				{
					CountryCode: "VALID",
					Domain:      []*Domain{{Type: Domain_Full, Value: "ok.example.com"}},
				},
				{
					CountryCode: "TRUNCATED",
					Domain: []*Domain{
						{Type: Domain_Full, Value: "one.example.com"},
						{Type: Domain_Full, Value: "two.example.com"},
						{Type: Domain_Full, Value: "three.example.com"},
					},
				},
			},
		}
		raw, err := proto.Marshal(list)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		truncated := raw[:len(raw)-12]
		path := filepath.Join(t.TempDir(), "truncated.dat")
		if err := os.WriteFile(path, truncated, 0600); err != nil {
			t.Fatalf("write: %v", err)
		}
		idx, err := BuildIndex(path)
		if err != nil {
			t.Fatalf("BuildIndex: %v", err)
		}
		gs, err := UnmarshalGeoSiteWithIndex(path, idx, "valid")
		if err != nil || len(gs.Domain) != 1 || gs.Domain[0].Value != "ok.example.com" {
			t.Fatalf("valid entry decode = (%v, %v)", gs, err)
		}
		if _, err := UnmarshalGeoSiteWithIndex(path, idx, "truncated"); err == nil {
			t.Fatal("expected error when decoding truncated trailing entry")
		}
	})
}

func BenchmarkGeodataDecodeVsIndex(b *testing.B) {
	path := buildSyntheticGeoSiteFile(b, 500)
	codes := make([]string, 20)
	for i := range codes {
		codes[i] = fmt.Sprintf("site-%04d", 250+i*12)
	}

	b.Run("linear_decode_20tags", func(b *testing.B) {
		b.ReportAllocs()
		for range b.N {
			for _, code := range codes {
				if _, err := Decode(path, code); err != nil {
					b.Fatal(err)
				}
			}
		}
	})

	b.Run("indexed_decode_20tags", func(b *testing.B) {
		b.ReportAllocs()
		for range b.N {
			idx, err := BuildIndex(path)
			if err != nil {
				b.Fatal(err)
			}
			for _, code := range codes {
				if _, err := DecodeWithIndex(path, idx, code); err != nil {
					b.Fatal(err)
				}
			}
		}
	})
}
