package control

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/dns"
	"github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/dae/component/sniffing"
	D "github.com/daeuniverse/outbound/dialer"
)

func TestNewDoHUsesHostnameForAuthority(t *testing.T) {
	u443 := &dns.Upstream{Hostname: "dns.google", Path: "/dns-query", Port: 443}
	d443 := NewDoH(u443, dialArgument{Target: netip.MustParseAddrPort("8.8.8.8:443")}, false)
	if d443.serverURL.Host != "dns.google" {
		t.Fatalf("port 443 Host = %q, want dns.google", d443.serverURL.Host)
	}

	u8443 := &dns.Upstream{Hostname: "dns.example.com", Path: "/dns-query", Port: 8443}
	d8443 := NewDoH(u8443, dialArgument{Target: netip.MustParseAddrPort("1.1.1.1:8443")}, false)
	if d8443.serverURL.Host != "dns.example.com:8443" {
		t.Fatalf("port 8443 Host = %q, want dns.example.com:8443", d8443.serverURL.Host)
	}

	uV6 := &dns.Upstream{Hostname: "2001:4860:4860::8888", Path: "/dns-query", Port: 443}
	dV6 := NewDoH(uV6, dialArgument{Target: netip.MustParseAddrPort("[2001:4860:4860::8888]:443")}, false)
	if dV6.serverURL.Host != "[2001:4860:4860::8888]" {
		t.Fatalf("IPv6 Host = %q, want [2001:4860:4860::8888]", dV6.serverURL.Host)
	}
}

func TestReparseDnsSectionRejectsInvalidFallback(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.dae")
	bad := `dns {
  upstream {
    googledns: 'udp://8.8.8.8:53'
  }
  routing {
    request {
      fallback: a() && b()
    }
  }
}
`
	if err := os.WriteFile(cfgPath, []byte(bad), 0o600); err != nil {
		t.Fatal(err)
	}
	cp := &ControlPlane{cfgFile: cfgPath}
	if _, err := cp.reparseDnsSection(); err == nil {
		t.Fatal("expected reparseDnsSection to reject invalid fallback syntax")
	}
}

func TestSnifferIsClosed(t *testing.T) {
	s := sniffing.NewPacketSniffer([]byte("hello"))
	if s.IsClosed() {
		t.Fatal("fresh sniffer must not be closed")
	}
	_ = s.Close()
	if !s.IsClosed() {
		t.Fatal("closed sniffer must report IsClosed() == true")
	}
}

func TestWriteRealtimeIncludesTotalConnectionsAcrossAllOutbounds(t *testing.T) {
	common.InitMetrics()
	ac := common.Metrics.ActiveConnections
	ac.Reset()
	defer ac.Reset()

	ac.With5([5]string{"us", "sub", "d1", "tcp4", "1"}).Set(3)
	ac.With5([5]string{"direct", "", "direct", "tcp4", "0"}).Set(5)

	option := &dialer.GlobalOption{CheckOptionsProvider: dialer.NewStaticCheckOptionsProvider(dialer.CheckOptions{UdpCheckDns: []string{"1.1.1.1:53"}, CheckInterval: time.Hour})}
	d := dialer.NewDialer(&raceStubProxy{}, option, &dialer.Property{Property: D.Property{Name: "d1"}}, false)
	g := outbound.NewDialerGroup(option, "us", []*dialer.Dialer{d}, []*dialer.Annotation{{}},
		dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed, FixedIndex: 0},
		func(bool, *common.NetworkType) {})
	defer g.Close()
	dd := dialer.NewDialer(&raceStubProxy{}, option, &dialer.Property{Property: D.Property{Name: "direct"}}, false)
	dg := outbound.NewDialerGroup(option, "direct", []*dialer.Dialer{dd}, []*dialer.Annotation{{}},
		dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed, FixedIndex: 0},
		func(bool, *common.NetworkType) {})
	defer dg.Close()

	var cp ControlPlane
	cp.outbounds.Store(testOutboundTable([]*outbound.DialerGroup{g, dg}))

	var buf bytes.Buffer
	if err := cp.WriteRealtime(&buf); err != nil {
		t.Fatalf("WriteRealtime: %v", err)
	}
	var doc struct {
		TotalConnections int64 `json:"total_connections"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if doc.TotalConnections != 8 {
		t.Fatalf("total_connections = %d, want 8 (3 proxy + 5 direct)", doc.TotalConnections)
	}
}
