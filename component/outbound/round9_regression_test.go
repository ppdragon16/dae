package outbound

import (
	"testing"

	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/dae/config"
	"github.com/daeuniverse/dae/pkg/config_parser"
	_ "github.com/daeuniverse/outbound/dialer/socks"
)

func TestNextHopDoesNotCreateOrphanFirstHopDialer(t *testing.T) {
	opt := dialer.NewGlobalOption(&config.GlobalTrimmed{})
	link1 := "socks5://127.0.0.1:1080#hop1"
	link2 := "socks5://127.0.0.1:1081#hop2"
	ds := NewDialerSetFromLinks(opt, map[string][]string{
		"": {link1, link2},
	})

	filters := [][]*config_parser.Function{{
		{Name: "name", Params: []*config_parser.Param{{Val: "hop1"}}},
	}}
	annotations := [][]*config_parser.Param{nil}
	dialers, _, _, err := ds.FilterAndAnnotateOwners(filters, annotations, "hop2", "")
	if err != nil {
		t.Fatalf("FilterAndAnnotateOwners: %v", err)
	}
	if len(dialers) != 1 {
		t.Fatalf("got %d dialers, want 1", len(dialers))
	}
	defer dialers[0].Close()

	// Verify standalone hop1 NodeInfo did not allocate an orphaned *dialer.Dialer.
	for _, info := range ds.nodeInfos {
		if info.Property.Name == "hop1" && info.CreatedDialer != nil {
			t.Fatalf("next_hop created leaked standalone first-hop dialer for %s", info.Property.Name)
		}
	}
}
