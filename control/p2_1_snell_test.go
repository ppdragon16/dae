package control

import (
	"testing"

	"github.com/daeuniverse/dae/component/outbound/dialer"
	D "github.com/daeuniverse/outbound/dialer"
)

func TestP21SnellRegistrationAndTransportMask(t *testing.T) {
	link := "snell://strong-secret-psk@127.0.0.1:8388?version=6&reuse=1#snell-v6"
	ds, prop, err := D.NewFromLink(link)
	if err != nil {
		t.Fatalf("NewFromLink(snell) failed: %v", err)
	}
	if len(ds) != 1 || prop.Protocol != "snell" || prop.Name != "snell-v6" {
		t.Fatalf("unexpected snell result: len=%d prop=%+v", len(ds), prop)
	}

	chain1 := "trojan://pw@127.0.0.1:443 -> " + link
	ds1, prop1, err := D.NewFromLink(chain1)
	if err != nil {
		t.Fatalf("NewFromLink(trojan->snell) failed: %v", err)
	}
	if len(ds1) != 2 || prop1.Protocol != "trojan->snell" {
		t.Fatalf("unexpected chain1: len=%d proto=%q", len(ds1), prop1.Protocol)
	}

	chain2 := link + " -> wireguard://u4Y3sQ4r5W6x7y8z9a0b1c2d3e4f5g6h7i8j9k0l1m0=@127.0.0.1:51820?address=172.16.0.2/32&publickey=u4Y3sQ4r5W6x7y8z9a0b1c2d3e4f5g6h7i8j9k0l1m0="
	ds2, prop2, err := D.NewFromLink(chain2)
	if err != nil {
		t.Fatalf("NewFromLink(snell->wireguard) failed: %v", err)
	}
	if len(ds2) != 2 || prop2.Protocol != "snell->wireguard" {
		t.Fatalf("unexpected chain2: len=%d proto=%q", len(ds2), prop2.Protocol)
	}

	mask := protocolTransportMask("snell")
	want := transportAllowInsecure | transportUtlsImitate | transportTLSFragment | transportCAPath
	if mask != want {
		t.Fatalf("protocolTransportMask(snell) = %v, want %v", mask, want)
	}

	p := &dialer.Property{Property: D.Property{Protocol: "snell"}}
	base := &dialer.GlobalOption{AllowInsecure: false, UtlsImitate: "chrome", BandwidthMaxRx: "100mbps"}
	bwChanged := &dialer.GlobalOption{AllowInsecure: false, UtlsImitate: "chrome", BandwidthMaxRx: "200mbps"}
	fpChanged := &dialer.GlobalOption{AllowInsecure: false, UtlsImitate: "firefox", BandwidthMaxRx: "100mbps"}
	if transportOptionKey(p, base) != transportOptionKey(p, bwChanged) {
		t.Fatal("bandwidth change unexpectedly invalidated snell transportOptionKey")
	}
	if transportOptionKey(p, base) == transportOptionKey(p, fpChanged) {
		t.Fatal("utls_imitate change failed to invalidate snell transportOptionKey")
	}
}
