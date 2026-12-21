package routing

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/daeuniverse/dae/pkg/config_parser"
)

func TestParsePrefixesBareIPv6Uses128(t *testing.T) {
	prefixes, err := parsePrefixes([]string{"2001:4860:4860::8888", "1.2.3.4", "2001:db8::/32"})
	if err != nil {
		t.Fatalf("parsePrefixes: %v", err)
	}
	want := []netip.Prefix{
		netip.MustParsePrefix("2001:4860:4860::8888/128"),
		netip.MustParsePrefix("1.2.3.4/32"),
		netip.MustParsePrefix("2001:db8::/32"),
	}
	if len(prefixes) != len(want) {
		t.Fatalf("len = %d, want %d", len(prefixes), len(want))
	}
	for i := range want {
		if prefixes[i] != want[i] {
			t.Fatalf("prefix[%d] = %v, want %v", i, prefixes[i], want[i])
		}
	}
}

func TestDatReaderOptimizerRejectsMalformedMMDBAndExtWithoutPanic(t *testing.T) {
	opt := &DatReaderOptimizer{}

	t.Run("malformed mmdb", func(t *testing.T) {
		rules := []*config_parser.RoutingRule{{
			AndFunctions: []*config_parser.Function{{
				Name:   "dip",
				Params: []*config_parser.Param{{Key: "mmdb", Val: "cn"}},
			}},
		}}
		if _, err := opt.Optimize(rules); err == nil || !strings.Contains(err.Error(), "invalid mmdb parameter") {
			t.Fatalf("Optimize malformed mmdb = %v, want invalid mmdb parameter error", err)
		}
	})

	t.Run("malformed ext", func(t *testing.T) {
		rules := []*config_parser.RoutingRule{{
			AndFunctions: []*config_parser.Function{{
				Name:   "domain",
				Params: []*config_parser.Param{{Key: "ext", Val: "no_colon_here"}},
			}},
		}}
		if _, err := opt.Optimize(rules); err == nil || !strings.Contains(err.Error(), "invalid ext parameter") {
			t.Fatalf("Optimize malformed ext = %v, want invalid ext parameter error", err)
		}
	})
}
