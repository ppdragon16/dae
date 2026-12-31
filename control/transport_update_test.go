/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"context"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/dae/config"
	D "github.com/daeuniverse/outbound/dialer"
)

func TestTransportOptionKeyUsesProtocolCapabilities(t *testing.T) {
	oldTrimmed := &config.GlobalTrimmed{
		BandwidthRTT:        100 * time.Millisecond,
		TlsFragment:         false,
		TlsFragmentLength:   "50-100",
		TlsFragmentInterval: "10-20",
	}
	newTrimmed := *oldTrimmed
	newTrimmed.BandwidthRTT = 200 * time.Millisecond
	oldOption := dialer.NewGlobalOption(oldTrimmed)
	newOption := dialer.NewGlobalOption(&newTrimmed)

	key := func(protocol string, option *dialer.GlobalOption) string {
		return transportOptionKey(&dialer.Property{Property: D.Property{Protocol: protocol}}, option)
	}
	if key("hysteria2", oldOption) == key("hysteria2", newOption) {
		t.Fatal("bandwidth_rtt change did not affect hysteria2")
	}
	if key("tuic", oldOption) == key("tuic", newOption) {
		t.Fatal("bandwidth_rtt change did not affect tuic")
	}
	if key("juicity", oldOption) == key("juicity", newOption) {
		t.Fatal("bandwidth_rtt change did not affect juicity")
	}
	if key("socks5", oldOption) != key("socks5", newOption) {
		t.Fatal("bandwidth_rtt change affected socks5")
	}
	if key("unknown-proto", oldOption) == key("unknown-proto", newOption) {
		t.Fatal("unknown protocol should be rebuilt conservatively")
	}

	// tls_fragment_length only matters when fragmentation is enabled.
	fragOld := &config.GlobalTrimmed{TlsFragment: false, TlsFragmentLength: "50-100", TlsFragmentInterval: "10-20"}
	fragNew := *fragOld
	fragNew.TlsFragmentLength = "100-200"
	if key("vless", dialer.NewGlobalOption(fragOld)) != key("vless", dialer.NewGlobalOption(&fragNew)) {
		t.Fatal("fragment length affected a disabled fragmentation config")
	}
	fragOld.TlsFragment = true
	fragNew.TlsFragment = true
	if key("vless", dialer.NewGlobalOption(fragOld)) == key("vless", dialer.NewGlobalOption(&fragNew)) {
		t.Fatal("fragment length did not affect enabled fragmentation")
	}

	// ech_dns affects TLS/QUIC protocols but not plain socks5/http.
	echOld := &config.GlobalTrimmed{EchDns: "https://1.1.1.1/dns-query"}
	echNew := &config.GlobalTrimmed{EchDns: "https://8.8.8.8/dns-query"}
	for _, proto := range []string{"vless", "trojan", "https", "anytls", "hysteria2", "tuic", "juicity", "masque"} {
		if key(proto, dialer.NewGlobalOption(echOld)) == key(proto, dialer.NewGlobalOption(echNew)) {
			t.Fatalf("ech_dns change did not affect %s", proto)
		}
	}
	for _, proto := range []string{"socks5", "http"} {
		if key(proto, dialer.NewGlobalOption(echOld)) != key(proto, dialer.NewGlobalOption(echNew)) {
			t.Fatalf("ech_dns change affected %s", proto)
		}
	}
}

func TestValidateTransportGlobalsChecksUtlsImitateUnderTLS(t *testing.T) {
	for _, impl := range []string{"", "tls"} {
		if err := validateTransportGlobals(&config.Global{TlsImplementation: impl, UtlsImitate: ""}); err != nil {
			t.Fatalf("empty utls_imitate with impl=%q failed: %v", impl, err)
		}
		if err := validateTransportGlobals(&config.Global{TlsImplementation: impl, UtlsImitate: "chrome_133"}); err != nil {
			t.Fatalf("valid utls_imitate with impl=%q failed: %v", impl, err)
		}
		if err := validateTransportGlobals(&config.Global{TlsImplementation: impl, UtlsImitate: "no_such_fp"}); err == nil {
			t.Fatalf("expected invalid utls_imitate with impl=%q to fail", impl)
		}
	}
}

func TestTransportUpdateOnlyRebuildsAffectedProtocols(t *testing.T) {
	links := map[string][]string{"sub": {
		"socks5://127.0.0.1:1081#socks",
		"hysteria2://pass@example.com:443?insecure=1&sni=example.com#hy2",
	}}
	text := `group {
  mix {
    filter: subtag(sub)
    policy: min_moving_avg
  }
}`
	f := newTopoFixture(t, text, links)
	f.c.config.Group = f.oldCfg
	oldGroup := f.oldGrps[2]
	var oldSocks, oldHy2 *dialer.Dialer
	for _, d := range oldGroup.Dialers {
		if strings.Contains(d.Property.Protocol, "hysteria2") {
			oldHy2 = d
		} else {
			oldSocks = d
		}
	}
	if oldSocks == nil || oldHy2 == nil {
		t.Fatalf("old group dialers = %v", oldGroup.Dialers)
	}

	path := writeGlobalTestConfig(t, `global {
  bandwidth_rtt: 100ms
}`)
	f.c.cfgFile = path
	initial, err := f.c.reparseGlobalSection()
	if err != nil {
		t.Fatal(err)
	}
	f.c.globalConfig = *initial
	f.c.config.Global = initial.Trim()
	if err := os.WriteFile(path, []byte(`global {
  bandwidth_rtt: 200ms
}`), 0o640); err != nil {
		t.Fatal(err)
	}
	newGlobal, err := f.c.UpdateGlobal()
	if err != nil {
		t.Fatalf("UpdateGlobal: %v", err)
	}
	if newGlobal.BandwidthRTT != 200*time.Millisecond || f.c.config.Global.BandwidthRTT != 200*time.Millisecond {
		t.Fatalf("trimmed global not updated: %v / %v", newGlobal.BandwidthRTT, f.c.config.Global.BandwidthRTT)
	}
	newGroup := f.c.outboundGroups()[2]
	if newGroup == nil || newGroup.Name != "mix" {
		t.Fatalf("group at same id = %v", newGroup)
	}
	var newSocks, newHy2 *dialer.Dialer
	for _, d := range newGroup.Dialers {
		if strings.Contains(d.Property.Protocol, "hysteria2") {
			newHy2 = d
		} else {
			newSocks = d
		}
	}
	if newSocks != oldSocks {
		t.Fatal("unaffected socks5 wrapper was rebuilt")
	}
	if newHy2 == oldHy2 {
		t.Fatal("affected hysteria2 wrapper was not rebuilt")
	}
	if !oldHy2.Closed() {
		t.Fatal("old hysteria2 wrapper should be closed when it has no active connections")
	}
}

func TestTransportUpdateKeepsUnaffectedGroupObject(t *testing.T) {
	links := map[string][]string{
		"socks": {"socks5://127.0.0.1:1081#socks"},
		"hy2":   {"hysteria2://pass@example.com:443?insecure=1&sni=example.com#hy2"},
	}
	text := `group {
  plain {
    filter: subtag(socks)
    policy: min_moving_avg
  }
  fast {
    filter: subtag(hy2)
    policy: min_moving_avg
  }
}`
	f := newTopoFixture(t, text, links)
	f.c.config.Group = f.oldCfg
	oldPlain, oldFast := f.oldGrps[2], f.oldGrps[3]
	path := writeGlobalTestConfig(t, `global {
  bandwidth_rtt: 100ms
}`)
	f.c.cfgFile = path
	initial, err := f.c.reparseGlobalSection()
	if err != nil {
		t.Fatal(err)
	}
	f.c.globalConfig = *initial
	f.c.config.Global = initial.Trim()
	if err := os.WriteFile(path, []byte(`global {
  bandwidth_rtt: 200ms
}`), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := f.c.UpdateGlobal(); err != nil {
		t.Fatalf("UpdateGlobal: %v", err)
	}
	newPlain, newFast := f.c.outboundGroups()[2], f.c.outboundGroups()[3]
	if newPlain != oldPlain {
		t.Fatal("unaffected group object was rebuilt")
	}
	if newFast == oldFast {
		t.Fatal("affected group object was not rebuilt")
	}
}

// ttlTestDialer is a minimal netproxy.Dialer for retirement timer tests.
type ttlTestDialer struct{}

func (ttlTestDialer) Alive() bool       { return true }
func (ttlTestDialer) Connect() error    { return nil }
func (ttlTestDialer) Disconnect() error { return nil }
func (ttlTestDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	return nil, nil
}
func (ttlTestDialer) ListenPacket(context.Context, string) (net.PacketConn, error) {
	return nil, nil
}

func TestRetiredDialerClosesWhenIdle(t *testing.T) {
	d := dialer.NewDialer(ttlTestDialer{}, &dialer.GlobalOption{}, &dialer.Property{}, false)
	l, r := net.Pipe()
	defer r.Close()
	defer l.Close()
	d.RegisterConn(l, r)
	c := &ControlPlane{}
	c.retireDialer(d)
	if d.Closed() {
		t.Fatal("retired dialer with an active connection was closed")
	}
	// Retiring schedules no forced close: only the connection ending may
	// release the wrapper.
	time.Sleep(20 * time.Millisecond)
	if d.Closed() {
		t.Fatal("retired dialer was closed while its connection was active")
	}
	d.UnregisterConn(r)
	deadline := time.Now().Add(2 * time.Second)
	for !d.Closed() {
		if time.Now().After(deadline) {
			t.Fatal("retired dialer was not closed after its last connection ended")
		}
		time.Sleep(5 * time.Millisecond)
	}
	for {
		if _, ok := c.retiredDialers.Load(d); !ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("retired dialer remained in the retired map after close")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestUpdateGlobalRejectsInvalidTransportDefaults(t *testing.T) {
	cases := []struct {
		name string
		body string
		want string
	}{
		{"bandwidth", "bandwidth_max_rx: not-a-rate", "bandwidth_max_rx"},
		{"fragment", "tls_fragment: true\n  tls_fragment_length: bad", "tls_fragment_length"},
		{"utls", "tls_implementation: utls\n  utls_imitate: definitely_not_a_fingerprint", "utls_imitate"},
		{"ech_dns", "ech_dns: not-a-valid-dns", "ech_dns"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, path := newGlobalTestPlane(t, "global {\n  log_level: info\n}")
			before := c.runtimeConfig()
			if err := os.WriteFile(path, []byte("global {\n  "+tc.body+"\n}"), 0o640); err != nil {
				t.Fatal(err)
			}
			if _, err := c.UpdateGlobal(); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want error mentioning %q", err, tc.want)
			}
			if c.runtimeConfig() != before {
				t.Fatal("invalid transport update changed runtime snapshot")
			}
		})
	}
}

func TestResolvedLinksKeepOnlyGroupSelectedNodes(t *testing.T) {
	links := map[string][]string{
		"used": {
			"socks5://127.0.0.1:1081#proxy",
			"socks5://127.0.0.1:1082#hop",
		},
		"unused": {"socks5://127.0.0.1:1083#unused"},
	}
	text := `group {
  g {
    filter: subtag(used) && !name(keyword: 'hop')
    policy: min_moving_avg
    next_hop: hop
  }
}`
	f := newTopoFixture(t, text, links)
	got := f.c.resolvedLinks
	if len(got) != 1 {
		t.Fatalf("resolvedLinks tags = %v, want only used", got)
	}
	if links := got["used"]; len(links) != 2 ||
		!strings.Contains(links[0], "#proxy") || !strings.Contains(links[1], "#hop") {
		t.Fatalf("selected links = %v, want proxy and next-hop node", links)
	}
	if _, ok := got["unused"]; ok {
		t.Fatalf("unused subscription nodes were cached: %v", got)
	}
}
