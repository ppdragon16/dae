package dns

import (
	"testing"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/config"
	"github.com/daeuniverse/dae/pkg/config_parser"
)

func TestDnsViaDeduplicationAndFallbackResponseSupport(t *testing.T) {
	viaParam := []*config_parser.Param{{Key: consts.OutboundParam_Via, Val: "proxy"}}
	dnsCfg := config.Dns{
		Upstream: []config.KeyableString{
			"googledns:udp://8.8.8.8:53",
		},
		Routing: config.DnsRouting{
			Request: config.DnsRequestRouting{
				Rules: []*config_parser.RoutingRule{
					{
						AndFunctions: []*config_parser.Function{{Name: "qname", Params: []*config_parser.Param{{Key: "full", Val: "a.example.com"}}}},
						Outbound:     config_parser.Function{Name: "googledns", Params: viaParam},
					},
					{
						AndFunctions: []*config_parser.Function{{Name: "qname", Params: []*config_parser.Param{{Key: "full", Val: "b.example.com"}}}},
						Outbound:     config_parser.Function{Name: "googledns", Params: viaParam},
					},
				},
				Fallback: &config_parser.Function{Name: "googledns", Params: viaParam},
			},
			Response: config.DnsResponseRouting{
				Rules: []*config_parser.RoutingRule{
					{
						AndFunctions: []*config_parser.Function{{Name: "qname", Params: []*config_parser.Param{{Key: "full", Val: "c.example.com"}}}},
						Outbound:     config_parser.Function{Name: "googledns", Params: viaParam},
					},
				},
				Fallback: &config_parser.Function{Name: "googledns", Params: viaParam},
			},
		},
	}

	d, err := New(&dnsCfg, &NewOption{
		UpstreamReadyCallback: func(*Upstream) {},
	}, map[string]uint8{"proxy": 2})
	if err != nil {
		t.Fatalf("dns.New failed: %v", err)
	}
	defer d.Release()

	// Expect exactly 2 resolvers: plain "googledns" + single deduplicated "googledns(proxy)".
	if len(d.upstream) != 2 {
		t.Fatalf("len(d.upstream) = %d, want 2 (plain + deduplicated via)", len(d.upstream))
	}
}

func TestRegisterRaceGroupRejectsOverflow(t *testing.T) {
	s := &Dns{
		upstream: make([]*UpstreamResolver, int(consts.OutboundUserDefinedMax)),
	}
	if _, err := s.registerRaceGroup("overflow", []string{"a", "b"}, []uint8{0, 1}, &NewOption{}); err == nil {
		t.Fatal("expected registerRaceGroup to reject exceeding OutboundUserDefinedMax")
	}
}
