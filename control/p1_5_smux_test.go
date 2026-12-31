/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"testing"

	_ "github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/dae/config"
	D "github.com/daeuniverse/outbound/dialer"
)

func TestSingMuxLinkRegistrationAndTransportMasks(t *testing.T) {
	ds, prop, err := D.NewFromLink("trojan://pw@127.0.0.1:443 -> h2mux://?padding=1&concurrency=8")
	if err != nil {
		t.Fatalf("NewFromLink trojan->h2mux: %v", err)
	}
	if len(ds) != 2 || prop.Protocol != "trojan->h2mux" {
		t.Fatalf("unexpected chain: len=%d prop=%+v", len(ds), prop)
	}
	for _, link := range []string{"smux://", "yamux://?padding=1"} {
		if _, _, err := D.NewFromLink(link); err != nil {
			t.Fatalf("NewFromLink(%q): %v", link, err)
		}
	}

	for _, proto := range []string{"smux", "h2mux", "yamux"} {
		if got := protocolTransportMask(proto); got != 0 {
			t.Fatalf("protocolTransportMask(%q) = %v, want 0", proto, got)
		}
	}
	if got, want := protocolTransportMask("trojan->h2mux"), protocolTransportMask("trojan"); got != want {
		t.Fatalf("protocolTransportMask(trojan->h2mux) = %v, want %v", got, want)
	}
	bwOld := dialer.NewGlobalOption(&config.GlobalTrimmed{BandwidthRTT: 100})
	bwNew := dialer.NewGlobalOption(&config.GlobalTrimmed{BandwidthRTT: 200})
	if transportOptionKey(&dialer.Property{Property: D.Property{Protocol: "trojan->h2mux"}}, bwOld) !=
		transportOptionKey(&dialer.Property{Property: D.Property{Protocol: "trojan->h2mux"}}, bwNew) {
		t.Fatal("bandwidth_rtt unexpectedly affected trojan->h2mux")
	}
}
