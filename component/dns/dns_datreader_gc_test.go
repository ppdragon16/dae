/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package dns

import (
	"net/url"
	"runtime"
	"testing"
	"weak"

	"github.com/daeuniverse/dae/component/routing"
	"github.com/daeuniverse/dae/config"
)

func buildDnsWithDatReader(t *testing.T, onReady func(*Upstream)) (*Dns, weak.Pointer[routing.DatReaderOptimizer]) {
	t.Helper()
	dr := &routing.DatReaderOptimizer{}
	wp := weak.Make(dr)
	cfg := raceGroupConfig()
	d, err := New(cfg, &NewOption{
		DatReader:             dr,
		UpstreamReadyCallback: onReady,
	}, map[string]uint8{"ai": 7, "us": 9})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	return d, wp
}

func TestNewDoesNotRetainDatReaderOptimizer(t *testing.T) {
	called := 0
	d, wp := buildDnsWithDatReader(t, func(*Upstream) {
		called++
	})
	defer d.Release()

	for range 10 {
		runtime.GC()
		if wp.Value() == nil {
			break
		}
	}
	runtime.KeepAlive(d)
	if wp.Value() != nil {
		t.Fatal("DatReaderOptimizer is still reachable via Dns after GC")
	}

	// Verify FinishInitCallback still invokes UpstreamReadyCallback for both
	// plain upstreams and race-group members.
	raw, err := url.Parse("udp://1.1.1.1:53")
	if err != nil {
		t.Fatalf("url.Parse: %v", err)
	}
	for _, r := range d.upstream {
		if r.FinishInitCallback != nil {
			r.FinishInitCallback(raw, &Upstream{})
		}
	}
	if called == 0 {
		t.Fatal("expected UpstreamReadyCallback to be called by FinishInitCallback")
	}
}

func TestNewWithNilUpstreamReadyCallback(t *testing.T) {
	cfg := &config.Dns{
		Upstream: []config.KeyableString{
			"cf4_dns:udp://1.1.1.1:53",
		},
		Routing: config.DnsRouting{
			Request:  config.DnsRequestRouting{Fallback: "asis"},
			Response: config.DnsResponseRouting{Fallback: "accept"},
		},
	}
	d, err := New(cfg, &NewOption{}, map[string]uint8{})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	defer d.Release()

	raw, err := url.Parse("udp://1.1.1.1:53")
	if err != nil {
		t.Fatalf("url.Parse: %v", err)
	}
	for _, r := range d.upstream {
		if r.FinishInitCallback != nil {
			r.FinishInitCallback(raw, &Upstream{})
		}
	}
}
