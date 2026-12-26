// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"net"
	"net/netip"
	"testing"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/dae/config"
	D "github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/protocol/direct"
)

func TestDoTcpOrUdpZeroPoolReturnsErrorWithoutPanic(t *testing.T) {
	fwd := &DoTcpOrUdp{}
	if _, err := fwd.ForwardDNS([]byte{0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}); err == nil {
		t.Fatal("ForwardDNS on empty DoTcpOrUdp succeeded, want error")
	}
}

func TestRouteDialOptionRejectsOutOfRangeRedirect(t *testing.T) {
	cp := &ControlPlane{
		outboundRedirects: map[consts.OutboundIndex]consts.OutboundIndex{
			consts.OutboundDirect: consts.OutboundIndex(99), // out of range of groups
		},
	}
	cp.outbounds.Store(&outboundTable{
		groups: []*outbound.DialerGroup{
			consts.OutboundDirect: {Name: consts.OutboundDirect.String()},
			consts.OutboundBlock:  {Name: consts.OutboundBlock.String()},
		},
	})
	rr := &bpfRoutingResult{Outbound: uint8(consts.OutboundDirect)}
	var out DialOption
	err := cp.RouteDialOption(
		netip.MustParseAddrPort("10.0.0.1:1234"),
		netip.MustParseAddrPort("1.1.1.1:443"),
		"",
		common.NETWORK_TCP4,
		rr,
		&out,
	)
	if err == nil {
		t.Fatal("RouteDialOption succeeded on out-of-range redirect, want error")
	}
}

func TestMultiHopOutboundRedirectsAndCycleRejection(t *testing.T) {
	groups := []*outbound.DialerGroup{
		consts.OutboundDirect: {Name: consts.OutboundDirect.String()},
		consts.OutboundBlock:  {Name: consts.OutboundBlock.String()},
		2:                     {Name: "a"},
		3:                     {Name: "b"},
		4:                     {Name: "c"},
	}
	cp := &ControlPlane{}
	cp.outbounds.Store(&outboundTable{
		groups: groups,
		order:  []consts.OutboundIndex{0, 1, 2, 3, 4},
		name2ID: map[string]uint8{
			"direct": 0, "block": 1, "a": 2, "b": 3, "c": 4,
		},
	})

	// Multi-hop chain a -> b -> block resolves transitively to block.
	if err := cp.rebuildOutboundRedirects([]config.Group{
		{Name: "a", Redirect: "b"},
		{Name: "b", Redirect: "block"},
	}); err != nil {
		t.Fatalf("rebuildOutboundRedirects chain failed: %v", err)
	}
	if to, ok := cp.lookupOutboundRedirect(2); !ok || to != consts.OutboundBlock {
		t.Fatalf("lookupOutboundRedirect(a) = (%v, %v), want (block, true)", to, ok)
	}
	// Cycle a -> b -> c -> a must be rejected in config rebuild and runtime API.
	if err := cp.rebuildOutboundRedirects([]config.Group{
		{Name: "a", Redirect: "b"},
		{Name: "b", Redirect: "c"},
		{Name: "c", Redirect: "a"},
	}); err == nil {
		t.Fatal("rebuildOutboundRedirects accepted a redirect cycle")
	}
	if err := cp.ValidateRedirect("b", "a"); err == nil {
		t.Fatal("ValidateRedirect accepted cycle b -> a while a -> b is active")
	}
	if err := cp.SetRedirect("b", "a"); err == nil {
		t.Fatal("SetRedirect accepted cycle b -> a while a -> b is active")
	}
}

type fakeNonTimeoutNetErr struct{}

func (fakeNonTimeoutNetErr) Error() string   { return "connection refused" }
func (fakeNonTimeoutNetErr) Timeout() bool   { return false }
func (fakeNonTimeoutNetErr) Temporary() bool { return false }

func TestForwardErrorDemotesOnNonTimeoutNetError(t *testing.T) {
	dc := &DnsController{}
	var _ net.Error = fakeNonTimeoutNetErr{}
	d := dialer.NewDialer(direct.Direct, &dialer.GlobalOption{}, &dialer.Property{Property: D.Property{Name: "node1"}}, true)
	defer d.Close()
	dialArg := &dialArgument{
		Outbound: &outbound.DialerGroup{Name: "proxy"},
		Dialer:   d,
	}
	err, demote := dc.forwardError(fakeNonTimeoutNetErr{}, dialArg, queryInfo{qname: "example.com.", qtype: 1})
	if err == nil {
		t.Fatal("forwardError returned nil error")
	}
	if !demote {
		t.Fatal("forwardError returned demote=false for non-timeout net.Error on checkable dialer, want true")
	}
}
