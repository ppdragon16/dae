package outbound

import (
	"strings"
	"testing"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/outbound/dialer"
)

func TestFixedSelectorNegativeIndexNoPanic(t *testing.T) {
	g := &DialerGroup{
		Name: "neg-group",
		selectionPolicy: &dialer.DialerSelectionPolicy{
			Policy:     consts.DialerSelectionPolicy_Fixed,
			FixedIndex: -1,
		},
	}
	empty := []*dialer.Dialer{}
	g.dialersSnap.Store(&empty)
	sel := NewFixedSelector(g, func(bool, *common.NetworkType) {})

	if got := sel.Select(common.NETWORK_TCP4); got != nil {
		t.Fatalf("Select with negative FixedIndex = %v, want nil", got)
	}
	// Must not panic.
	sel.NotifyStatusChange(nil)

	var printed strings.Builder
	sel.PrintLatencies(common.NETWORK_TCP4, func(args ...any) {
		for _, a := range args {
			if s, ok := a.(string); ok {
				printed.WriteString(s)
			}
		}
	})
	if !strings.Contains(printed.String(), "<Index Out Of Range>") {
		t.Fatalf("PrintLatencies output = %q, want <Index Out Of Range>", printed.String())
	}
}
