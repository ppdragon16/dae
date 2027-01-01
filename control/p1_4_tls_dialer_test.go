package control

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/dae/config"
	D "github.com/daeuniverse/outbound/dialer"
	_ "github.com/daeuniverse/outbound/dialer/trojan"
)

func writeTempCAPEM(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "dae-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCaPathTransportMaskValidationAndChangeDetection(t *testing.T) {
	caPath := writeTempCAPEM(t)
	if err := ValidateTransportGlobals(&config.Global{CaPath: caPath}); err != nil {
		t.Fatalf("ValidateTransportGlobals valid ca_path: %v", err)
	}
	if err := ValidateTransportGlobals(&config.Global{CaPath: filepath.Join(t.TempDir(), "missing.pem")}); err == nil {
		t.Fatal("expected ValidateTransportGlobals to reject missing ca_path")
	}

	oldG := &config.Global{CaPath: ""}
	newG := &config.Global{CaPath: caPath}
	if changedTransportOptions(oldG, newG)&transportCAPath == 0 {
		t.Fatal("changedTransportOptions did not report transportCAPath")
	}

	oldOpt := dialer.NewGlobalOption(oldG.Trim())
	newOpt := dialer.NewGlobalOption(newG.Trim())
	for _, proto := range []string{"vless", "vmess", "trojan", "anytls", "hysteria2", "tuic", "juicity", "masque", "shadowtls"} {
		prop := &dialer.Property{Property: D.Property{Protocol: proto}}
		if transportOptionKey(prop, oldOpt) == transportOptionKey(prop, newOpt) {
			t.Fatalf("ca_path change did not affect transportOptionKey for %s", proto)
		}
	}
	for _, proto := range []string{"wireguard", "socks5", "http", "shadowsocksr"} {
		prop := &dialer.Property{Property: D.Property{Protocol: proto}}
		if transportOptionKey(prop, oldOpt) != transportOptionKey(prop, newOpt) {
			t.Fatalf("ca_path change unexpectedly affected transportOptionKey for %s", proto)
		}
	}

	// Non-empty tls_fragment_length/interval validated even when tls_fragment=false.
	if err := ValidateTransportGlobals(&config.Global{TlsFragment: false, TlsFragmentLength: "bad"}); err == nil {
		t.Fatal("expected invalid tls_fragment_length rejected even when tls_fragment=false")
	}
	if err := ValidateTransportGlobals(&config.Global{TlsFragment: false, TlsFragmentInterval: "bad"}); err == nil {
		t.Fatal("expected invalid tls_fragment_interval rejected even when tls_fragment=false")
	}

	// Per-node tls_fragment=true / tls-fragment=1 in link must track global length/interval changes,
	// while unrelated #fragment text must not false-positive.
	fragOld := dialer.NewGlobalOption((&config.Global{TlsFragment: false, TlsFragmentLength: "10-20", TlsFragmentInterval: "5-10"}).Trim())
	fragNew := dialer.NewGlobalOption((&config.Global{TlsFragment: false, TlsFragmentLength: "30-40", TlsFragmentInterval: "5-10"}).Trim())
	for _, link := range []string{
		"trojan://pass@example.com:443?tls_fragment=true",
		"trojan://pass@example.com:443?tls-fragment=1",
		"trojan://pass@example.com:443?tls_fragment=TRUE",
	} {
		fragProp := &dialer.Property{Property: D.Property{Protocol: "trojan", Link: link}}
		if transportOptionKey(fragProp, fragOld) == transportOptionKey(fragProp, fragNew) {
			t.Fatalf("expected %q to reflect global tls_fragment_length change", link)
		}
	}
	nonFragProp := &dialer.Property{Property: D.Property{Protocol: "trojan", Link: "trojan://pass@example.com:443#tls_fragment=true"}}
	if transportOptionKey(nonFragProp, fragOld) != transportOptionKey(nonFragProp, fragNew) {
		t.Fatal("expected #tls_fragment=true fragment name not to trigger tls_fragment key change")
	}
}

func TestDialerSetSeparatesPerNodeOverrides(t *testing.T) {
	opt := dialer.NewGlobalOption(&config.GlobalTrimmed{})
	linkA := "trojan://pass@127.0.0.1:443?sni=example.com&ip_version=ipv4_only#node"
	linkB := "trojan://pass@127.0.0.1:443?sni=example.com&ip_version=ipv6_only#node"
	ds := outbound.NewDialerSetFromLinks(opt, map[string][]string{
		"": {linkA, linkB},
	})
	dialers, _, _, err := ds.FilterAndAnnotateOwners(nil, nil, "", "")
	if err != nil {
		t.Fatalf("FilterAndAnnotateOwners: %v", err)
	}
	if len(dialers) != 2 {
		t.Fatalf("got %d dialers, want 2", len(dialers))
	}
	defer dialers[0].Close()
	defer dialers[1].Close()
	if dialers[0].Property.Link == dialers[1].Property.Link {
		t.Fatalf("expected distinct Property.Link for different per-node overrides: %s", dialers[0].Property.Link)
	}
}

func TestPrepareTransportRebuildRecoversMissingFailedNode(t *testing.T) {
	caPath := writeTempCAPEM(t)
	links := map[string][]string{"sub": {"trojan://pass@127.0.0.1:443?sni=example.com#t1"}}
	text := `group {
  mix {
    filter: subtag(sub)
    policy: min_moving_avg
  }
}`
	f := newTopoFixture(t, text, links)
	f.c.config.Group = f.oldCfg
	f.c.globalConfig = config.Global{CaPath: "/nonexistent/ca.pem"}
	f.c.config.Global = f.c.globalConfig.Trim()
	// Replace group with an empty one to simulate a node that failed to build earlier.
	tbl := f.c.outboundTable()
	emptyGroups := append([]*outbound.DialerGroup(nil), tbl.groups...)
	emptyGroups[2] = outbound.NewDialerGroup(dialer.NewGlobalOption(f.c.config.Global), "mix", nil, nil, dialer.DialerSelectionPolicy{}, nil)
	f.c.outbounds.Store(&outboundTable{
		groups:  emptyGroups,
		order:   tbl.order,
		name2ID: tbl.name2ID,
	})

	rebuild, err := f.c.prepareTransportRebuild((&config.Global{CaPath: caPath}).Trim())
	if err != nil {
		t.Fatalf("prepareTransportRebuild: %v", err)
	}
	if rebuild == nil {
		t.Fatal("expected prepareTransportRebuild to trigger rebuild from resolvedLinks when oldInuse lacks the failed node")
	}
	rebuild.close()
}
