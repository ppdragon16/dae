package control

import (
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/dnswire"
	"github.com/daeuniverse/dae/component/dns"
	"github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/dae/config"
	D "github.com/daeuniverse/outbound/dialer"
)

func TestBuildStaticWireResponseRejectsOversizedMessage(t *testing.T) {
	big := make([]string, 300)
	for i := range big {
		big[i] = string(make([]byte, 240))
	}
	routing, err := dns.New(&config.Dns{
		Static: map[string]config.DnsStaticEntry{
			"big": {TXT: big, TTL: 60},
		},
		Routing: config.DnsRouting{
			Request:  config.DnsRequestRouting{Fallback: "big"},
			Response: config.DnsResponseRouting{Fallback: "accept"},
		},
	}, &dns.NewOption{}, nil)
	if err != nil {
		t.Fatalf("dns.New: %v", err)
	}
	defer routing.Release()

	q := buildRaceDNSQuery(t, "big.example.com", dnswire.TypeTXT)
	if _, err := forwardStaticDNS(routing, "big", q); err == nil {
		t.Fatal("expected error for static DNS response exceeding 65535 bytes, got nil")
	}
}

func TestTrafficLogConnRecordRTTNilOutboundSafe(t *testing.T) {
	common.InitMetrics()
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	entry := &connectionEntry{}
	tc := NewTrafficLogConn(c1, nil, entry, nil)
	tc.EnableRTT([4]string{"out", "sub", "d1", "id1"}, nil)
	tc.recordRTT(12 * time.Millisecond)
	if entry.rttMS.Load() != 12 {
		t.Fatalf("entry.rttMS = %d, want 12", entry.rttMS.Load())
	}
	if tc.rttOutbound != nil {
		t.Fatal("expected rttOutbound cleared after recordRTT")
	}
}

type netErrBoom struct{ msg string }

func (e netErrBoom) Error() string   { return e.msg }
func (e netErrBoom) Timeout() bool   { return false }
func (e netErrBoom) Temporary() bool { return false }

func TestForwardCandidatesRaceDemotesAllFailedPrimaries(t *testing.T) {
	common.InitMetrics()
	opt := &dialer.GlobalOption{
		CheckOptionsProvider: dialer.NewStaticCheckOptionsProvider(dialer.CheckOptions{
			UdpCheckDns:   []string{"1.1.1.1:53"},
			CheckInterval: time.Hour,
		}),
	}
	mkDialer := func(name string) *dialer.Dialer {
		p := &dnsMockProxy{name: name, dialErr: netErrBoom{msg: name + " boom"}, done: make(chan struct{})}
		t.Cleanup(p.close)
		return dialer.NewDialer(
			p,
			opt,
			&dialer.Property{Property: D.Property{Name: name}, SubscriptionTag: "sub"},
			true,
		)
	}
	d1 := mkDialer("p1")
	d2 := mkDialer("p2")
	nt := common.IndexToNetworkType(0)
	d1.Update(true, time.Millisecond, nt, nil)
	d2.Update(true, time.Millisecond, nt, nil)
	g := &outbound.DialerGroup{Name: "grp"}

	up1 := &dns.Upstream{Scheme: dns.UpstreamScheme_TCP, Hostname: "1.1.1.1", Port: 53, Label: "tcp://1.1.1.1:53"}
	up2 := &dns.Upstream{Scheme: dns.UpstreamScheme_TCP, Hostname: "8.8.8.8", Port: 53, Label: "tcp://8.8.8.8:53"}
	cands := []dnsForwardCandidate{
		{upstream: up1, dialArg: dialArgument{networkType: nt, Outbound: g, Dialer: d1, Target: netip.MustParseAddrPort("1.1.1.1:53")}},
		{upstream: up2, dialArg: dialArgument{networkType: nt, Outbound: g, Dialer: d2, Target: netip.MustParseAddrPort("8.8.8.8:53")}},
	}

	c, err := NewDnsController(nil, &DnsControllerOption{})
	if err != nil {
		t.Fatalf("NewDnsController: %v", err)
	}
	defer c.Close()

	data := buildRaceDNSQuery(t, "demote.example.com", dnswire.TypeA)
	qi := queryInfo{qname: "demote.example.com", qtype: dnswire.TypeA}
	var resp dnsResponseData
	var out dialArgument
	if _, err := c.forwardCandidatesRace(data, qi, cands, 2, &resp, &out); err == nil {
		t.Fatal("expected error when all primaries fail")
	} else if !errors.Is(err, netErrBoom{msg: "p1 boom"}) {
		t.Fatalf("expected primary error wrapping p1 boom, got: %v", err)
	}
	if dialerCheckNotified(t, d1) == 0 || dialerCheckNotified(t, d2) == 0 {
		t.Fatalf("expected both primaries demoted, got checkCh lens d1=%d d2=%d", dialerCheckNotified(t, d1), dialerCheckNotified(t, d2))
	}
}
