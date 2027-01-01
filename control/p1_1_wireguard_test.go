/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"net/url"
	"testing"

	_ "github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/dae/config"
	D "github.com/daeuniverse/outbound/dialer"
	wgproto "github.com/daeuniverse/outbound/protocol/wireguard"
)

func TestWireGuardLinkRegistrationAndTransportMasks(t *testing.T) {
	cPriv, err := wgproto.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	sPriv, err := wgproto.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	sPub := wgproto.PublicKey(sPriv)

	base := url.QueryEscape(cPriv.Base64()) + "@162.159.192.1:2408?address=172.16.0.2/32&publickey=" + url.QueryEscape(sPub.Base64()) + "&reserved=1,2,3"
	for _, scheme := range []string{"wireguard", "wg", "awg", "amneziawg"} {
		ds, prop, err := D.NewFromLink(scheme + "://" + base)
		if err != nil {
			t.Fatalf("NewFromLink(%s): %v", scheme, err)
		}
		if len(ds) != 1 || prop.Protocol != "wireguard" {
			t.Fatalf("unexpected result for %s: len=%d prop=%+v", scheme, len(ds), prop)
		}
	}

	chain := "trojan://pw@127.0.0.1:443 -> wireguard://" + base
	ds, prop, err := D.NewFromLink(chain)
	if err != nil {
		t.Fatalf("NewFromLink chain: %v", err)
	}
	if len(ds) != 2 || prop.Protocol != "trojan->wireguard" {
		t.Fatalf("unexpected chain: len=%d prop=%+v", len(ds), prop)
	}

	for _, proto := range []string{"wireguard", "wg", "awg", "amneziawg"} {
		if got := protocolTransportMask(proto); got != 0 {
			t.Fatalf("protocolTransportMask(%q) = %v, want 0", proto, got)
		}
	}
	if got, want := protocolTransportMask("trojan->wireguard"), protocolTransportMask("trojan"); got != want {
		t.Fatalf("protocolTransportMask(trojan->wireguard) = %v, want %v", got, want)
	}
	oldOpt := dialer.NewGlobalOption(&config.GlobalTrimmed{TlsImplementation: "tls", UtlsImitate: "chrome"})
	newOpt := dialer.NewGlobalOption(&config.GlobalTrimmed{TlsImplementation: "utls", UtlsImitate: "firefox"})
	if transportOptionKey(&dialer.Property{Property: D.Property{Protocol: "wireguard"}}, oldOpt) !=
		transportOptionKey(&dialer.Property{Property: D.Property{Protocol: "wireguard"}}, newOpt) {
		t.Fatal("global TLS options unexpectedly affected wireguard transportOptionKey")
	}
}
