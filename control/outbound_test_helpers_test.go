package control

import (
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/outbound"
)

// testOutboundTable builds the atomic outbound snapshot used by unit tests:
// contiguous ids in the given order and a matching name map.
func testOutboundTable(groups []*outbound.DialerGroup) *outboundTable {
	order := make([]consts.OutboundIndex, 0, len(groups))
	name2ID := make(map[string]uint8, len(groups))
	for i, g := range groups {
		order = append(order, consts.OutboundIndex(i))
		if g != nil && g.Name != "" {
			name2ID[g.Name] = uint8(i)
		}
	}
	return &outboundTable{groups: groups, order: order, name2ID: name2ID}
}
