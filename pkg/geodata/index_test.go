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
	"testing"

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
