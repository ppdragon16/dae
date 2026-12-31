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

func TestShadowTLSLinkRegistrationAndTransportMasks(t *testing.T) {
	ds, prop, err := D.NewFromLink("shadowtls://secret@127.0.0.1:443?version=3&sni=example.com -> ss://YWVzLTEyOC1nY206cHc@127.0.0.1:443")
	if err != nil {
		t.Fatalf("NewFromLink shadowtls chain: %v", err)
	}
	if len(ds) != 2 || prop.Protocol != "shadowtls->shadowsocks" {
		t.Fatalf("unexpected chain: len=%d prop=%+v", len(ds), prop)
	}

	if _, prop2, err := D.NewFromLink("shadow-tls://secret@127.0.0.1:443?version=2&sni=example.com"); err != nil {
		t.Fatalf("NewFromLink shadow-tls: %v", err)
	} else if prop2.Protocol != "shadowtls" {
		t.Fatalf("shadow-tls protocol = %q, want shadowtls", prop2.Protocol)
	}

	key := func(protocol string, g *config.GlobalTrimmed) string {
		return transportOptionKey(&dialer.Property{Property: D.Property{Protocol: protocol}}, dialer.NewGlobalOption(g))
	}

	fpOld := &config.GlobalTrimmed{UtlsImitate: "chrome"}
	fpNew := &config.GlobalTrimmed{UtlsImitate: "firefox"}
	for _, proto := range []string{"shadowtls", "shadow-tls", "shadowtls->shadowsocks", "anytls"} {
		if key(proto, fpOld) == key(proto, fpNew) {
			t.Fatalf("utls_imitate change did not affect %s", proto)
		}
	}

	fragOld := &config.GlobalTrimmed{TlsFragment: false, TlsFragmentLength: "50-100", TlsFragmentInterval: "10-20"}
	fragNew := &config.GlobalTrimmed{TlsFragment: true, TlsFragmentLength: "50-100", TlsFragmentInterval: "10-20"}
	for _, proto := range []string{"shadowtls", "shadow-tls", "anytls"} {
		if key(proto, fragOld) == key(proto, fragNew) {
			t.Fatalf("tls_fragment change did not affect %s", proto)
		}
	}

	echOld := &config.GlobalTrimmed{EchDns: "https://1.1.1.1/dns-query"}
	echNew := &config.GlobalTrimmed{EchDns: "https://8.8.8.8/dns-query"}
	for _, proto := range []string{"shadowtls", "shadow-tls"} {
		if key(proto, echOld) != key(proto, echNew) {
			t.Fatalf("ech_dns change unexpectedly affected standalone %s", proto)
		}
	}
	if key("shadowtls->shadowsocks", echOld) == key("shadowtls->shadowsocks", echNew) {
		t.Fatal("ech_dns change did not affect shadowtls->shadowsocks")
	}
}
