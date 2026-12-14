package outbound

import (
	"reflect"
	"testing"
	"time"
	"unsafe"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	D "github.com/daeuniverse/outbound/dialer"
)

func newNamedDialer(option *dialer.GlobalOption, name string) *dialer.Dialer {
	d := dialer.NewDialer(&mockDialer{}, option, &dialer.Property{Property: D.Property{Name: name}}, false)
	supportedField := reflect.ValueOf(d).Elem().FieldByName("supported")
	if supportedField.IsValid() {
		ptr := unsafe.Pointer(supportedField.UnsafeAddr())
		*(*[4]bool)(ptr) = [4]bool{true, true, true, true}
	}
	return d
}

// TestReplaceDialersPurgesSelectorState guards against update-sub retaining
// removed dialer instances through the selector's per-dialer maps.
func TestReplaceDialersPurgesSelectorState(t *testing.T) {
	option := &dialer.GlobalOption{CheckOptionsProvider: dialer.NewStaticCheckOptionsProvider(dialer.CheckOptions{CheckInterval: time.Hour})}
	keep := newNamedDialer(option, "keep")
	removed := newNamedDialer(option, "removed")

	g := NewDialerGroup(option, "replace-test",
		[]*dialer.Dialer{keep, removed},
		[]*dialer.Annotation{{}, {}},
		dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_MinLastLatency},
		nil,
	)

	// Seed the selector as an initial build does.
	g.NotifyStatusChange(keep)
	g.NotifyStatusChange(removed)

	sel, ok := g.selector.(*LatencyBasedSelector)
	if !ok {
		t.Fatalf("selector = %T, want *LatencyBasedSelector", g.selector)
	}
	if _, ok := sel.dialerToAlive[removed]; !ok {
		t.Fatal("precondition: removed dialer missing from selector alive map")
	}
	// Either network index may still point at the removed dialer here; what this
	// test guards is that the pointer does not survive the replace below.

	g.ReplaceDialers([]*dialer.Dialer{keep}, []*dialer.Annotation{{}})

	if _, ok := sel.dialerToAlive[removed]; ok {
		t.Fatal("selector alive map still holds the removed dialer")
	}
	if _, ok := sel.dialerToLatency[removed]; ok {
		t.Fatal("selector latency map still holds the removed dialer")
	}
	for i, d := range sel.networkIndexToDialer {
		if d == removed {
			t.Fatalf("selector network index %d still points at the removed dialer", i)
		}
	}

	d, err := g.Select(TestNetworkType)
	if err != nil {
		t.Fatalf("Select after replace: %v", err)
	}
	if d != keep {
		t.Fatalf("Select after replace = %v, want %v", d, keep)
	}
}

// TestRandomSelectorRemoveDialers covers the random selector's slices.
func TestRandomSelectorRemoveDialers(t *testing.T) {
	option := &dialer.GlobalOption{CheckOptionsProvider: dialer.NewStaticCheckOptionsProvider(dialer.CheckOptions{CheckInterval: time.Hour})}
	keep := newNamedDialer(option, "keep")
	removed := newNamedDialer(option, "removed")

	g := NewDialerGroup(option, "replace-test",
		[]*dialer.Dialer{keep, removed},
		[]*dialer.Annotation{{}, {}},
		dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Random},
		nil,
	)
	g.NotifyStatusChange(keep)
	g.NotifyStatusChange(removed)

	sel, ok := g.selector.(*RandomSelector)
	if !ok {
		t.Fatalf("selector = %T, want *RandomSelector", g.selector)
	}
	if _, ok := sel.dialerToAlive[removed]; !ok {
		t.Fatal("precondition: removed dialer missing from selector alive map")
	}

	g.ReplaceDialers([]*dialer.Dialer{keep}, []*dialer.Annotation{{}})

	if _, ok := sel.dialerToAlive[removed]; ok {
		t.Fatal("random selector alive map still holds the removed dialer")
	}
	if _, ok := sel.dialerToLatency[removed]; ok {
		t.Fatal("random selector latency map still holds the removed dialer")
	}
	for i, dialers := range sel.networkIndexToDialers {
		for _, d := range dialers {
			if d == removed {
				t.Fatalf("random selector network index %d still holds the removed dialer", i)
			}
		}
	}
}
