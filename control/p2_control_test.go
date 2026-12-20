// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"net/netip"
	"testing"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/outbound"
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
