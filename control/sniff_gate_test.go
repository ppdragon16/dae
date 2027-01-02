package control

import (
	"net/netip"
	"sync"
	"testing"

	"github.com/daeuniverse/dae/common/consts"
)

// TestNeedsBlockingSniff pins the gate that decides whether the relay waits
// for the sniff: control-plane routing, force reroute, dial_target_override,
// and cold destination IPs under while_needed block; warm kernel-routed IPs
// and reroute_mode=none relay immediately.
func TestNeedsBlockingSniff(t *testing.T) {
	node := consts.OutboundIndex(7)
	cases := []struct {
		name               string
		outbound           consts.OutboundIndex
		rerouteMode        consts.RerouteMode
		dialTargetOverride bool
		ipKnownInKernel    bool
		want               bool
	}{
		{"control plane routing", consts.OutboundControlPlaneRouting, consts.RerouteMode_WhileNeed, false, true, true},
		{"force reroute", node, consts.RerouteMode_Force, false, true, true},
		{"dial target override", node, consts.RerouteMode_WhileNeed, true, true, true},
		{"while_needed cold IP (node)", node, consts.RerouteMode_WhileNeed, false, false, true},
		{"while_needed cold IP (direct)", consts.OutboundDirect, consts.RerouteMode_WhileNeed, false, false, true},
		{"while_needed warm IP (node)", node, consts.RerouteMode_WhileNeed, false, true, false},
		{"while_needed warm IP (direct)", consts.OutboundDirect, consts.RerouteMode_WhileNeed, false, true, false},
		{"none reroute cold IP", node, consts.RerouteMode_None, false, false, false},
		{"force wins over everything", consts.OutboundDirect, consts.RerouteMode_Force, true, true, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := needsBlockingSniff(tc.outbound, tc.rerouteMode, tc.dialTargetOverride, tc.ipKnownInKernel); got != tc.want {
				t.Fatalf("needsBlockingSniff(%v, %v, %v, %v) = %v, want %v", tc.outbound, tc.rerouteMode, tc.dialTargetOverride, tc.ipKnownInKernel, got, tc.want)
			}
		})
	}
}

func TestHasDomainForIP(t *testing.T) {
	var nilCore *controlPlaneCore
	if nilCore.HasDomainForIP(netip.MustParseAddr("198.51.100.1")) {
		t.Fatal("nil core must report false")
	}

	core := &controlPlaneCore{
		domainStates:    make(map[netip.Addr]*domainState),
		domainBitLength: 32,
		domainMapOps: &domainMapOps{
			updateBump:    func([4]uint32, bpfDomainRouting) error { return nil },
			deleteBump:    func([4]uint32) error { return nil },
			updateRouting: func([4]uint32, bpfDomainRouting) error { return nil },
			deleteRouting: func([4]uint32) error { return nil },
		},
	}

	ip4 := netip.MustParseAddr("198.51.100.1")
	ip4Mapped := netip.MustParseAddr("::ffff:198.51.100.1")
	ip6 := netip.MustParseAddr("2001:4860:4843:400::")
	zeroBM := &[32]uint32{}

	if core.HasDomainForIP(ip4) || core.HasDomainForIP(ip6) {
		t.Fatal("cold IPs must report false")
	}

	if err := core.BatchNewDomain(ip4, zeroBM); err != nil {
		t.Fatal(err)
	}
	if err := core.BatchNewDomain(ip6, zeroBM); err != nil {
		t.Fatal(err)
	}
	if !core.HasDomainForIP(ip4) || !core.HasDomainForIP(ip4Mapped) || !core.HasDomainForIP(ip6) {
		t.Fatalf("expected warm IPs (including IPv4-mapped IPv6 and all-zero bitmap) to report true")
	}

	if err := core.BatchRemoveDomain(ip4, zeroBM); err != nil {
		t.Fatal(err)
	}
	if core.HasDomainForIP(ip4) || core.HasDomainForIP(ip4Mapped) {
		t.Fatal("removed IPv4 must report false")
	}
	if !core.HasDomainForIP(ip6) {
		t.Fatal("IPv6 must remain true after removing IPv4")
	}

	if err := core.ClearDomainStates(); err != nil {
		t.Fatal(err)
	}
	if core.HasDomainForIP(ip6) {
		t.Fatal("IPv6 must report false after ClearDomainStates")
	}

	// Verify concurrent readers and writers run race-free under -race.
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for range 200 {
			_ = core.BatchNewDomain(ip4, zeroBM)
			_ = core.BatchRemoveDomain(ip4, zeroBM)
		}
	}()
	go func() {
		defer wg.Done()
		for range 400 {
			_ = core.HasDomainForIP(ip4)
			_ = core.HasDomainForIP(ip4Mapped)
		}
	}()
	wg.Wait()
}
