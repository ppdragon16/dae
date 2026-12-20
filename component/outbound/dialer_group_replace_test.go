package outbound

import (
	"reflect"
	"sync"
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
	for i := range sel.networkIndexToDialer {
		if sel.networkIndexToDialer[i].Load() == removed {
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
	for i := range sel.networkIndexToDialers {
		ptr := sel.networkIndexToDialers[i].Load()
		if ptr == nil {
			continue
		}
		for _, d := range *ptr {
			if d == removed {
				t.Fatalf("random selector network index %d still holds the removed dialer", i)
			}
		}
	}
}

// TestDialerGroupSelectorConcurrentNoDeadlockOrRace hammers ReplaceDialers,
// PrintLatency, dialer.Update (which invokes NotifyStatusChange), Select,
// CurrentLatency, and CurrentPriority concurrently under -race. Before fixing
// lock ordering (s.mu -> g.mu -> d.mu) and nil-checking removed annotations,
// this deadlocked or triggered data races / nil-pointer panics.
func TestDialerGroupSelectorConcurrentNoDeadlockOrRace(t *testing.T) {
	for _, policy := range []consts.DialerSelectionPolicy{
		consts.DialerSelectionPolicy_MinMovingAverageLatencies,
		consts.DialerSelectionPolicy_MinLastLatency,
		consts.DialerSelectionPolicy_Random,
	} {
		t.Run(string(policy), func(t *testing.T) {
			option := &dialer.GlobalOption{
				CheckOptionsProvider: dialer.NewStaticCheckOptionsProvider(dialer.CheckOptions{
					CheckInterval:  time.Hour,
					CheckTolerance: 5 * time.Millisecond,
				}),
			}
			d1 := newNamedDialer(option, "d1")
			d2 := newNamedDialer(option, "d2")
			d3 := newNamedDialer(option, "d3")

			g := NewDialerGroup(option, "stress",
				[]*dialer.Dialer{d1, d2},
				[]*dialer.Annotation{{Priority: 1, AddLatency: 5 * time.Millisecond}, {Priority: 1}},
				dialer.DialerSelectionPolicy{
					Policy:         policy,
					EmaAlpha:       0.3,
					TimeoutPenalty: 5 * time.Second,
				},
				nil,
			)
			defer g.Close()

			done := make(chan struct{})
			go func() {
				var wg sync.WaitGroup
				// Writer 1: ReplaceDialers alternating membership (g.mu -> d.mu, then s.mu).
				wg.Add(1)
				go func() {
					defer wg.Done()
					for i := range 60 {
						if i%2 == 0 {
							g.ReplaceDialers(
								[]*dialer.Dialer{d1, d3},
								[]*dialer.Annotation{{Priority: 2, AddLatency: 2 * time.Millisecond}, {Priority: 1}},
							)
						} else {
							g.ReplaceDialers(
								[]*dialer.Dialer{d1, d2},
								[]*dialer.Annotation{{Priority: 1, AddLatency: 5 * time.Millisecond}, {Priority: 2}},
							)
						}
					}
				}()

				// Writer 2: dialer.Update -> d.mu then NotifyStatusChange (s.mu -> g.mu -> d.mu).
				for _, d := range []*dialer.Dialer{d1, d2, d3} {
					wg.Add(1)
					go func(dl *dialer.Dialer) {
						defer wg.Done()
						for i := range 80 {
							dl.Update(true, time.Duration(10+i%50)*time.Millisecond, TestNetworkType, nil)
						}
					}(d)
				}

				// Reader 1: PrintLatency (s.mu.RLock -> g.mu.RLock).
				wg.Add(1)
				go func() {
					defer wg.Done()
					for range 80 {
						g.selector.PrintLatencies(TestNetworkType, func(...any) {})
						g.PrintLatency()
					}
				}()

				// Reader 2: Select / CurrentLatency / CurrentPriority / GetPriority on all dialers
				// (including dialers temporarily removed from the group).
				wg.Add(1)
				go func() {
					defer wg.Done()
					for range 120 {
						_, _ = g.Select(TestNetworkType)
						for _, d := range []*dialer.Dialer{d1, d2, d3} {
							_ = g.CurrentLatency(d)
							_ = g.CurrentPriority(d)
							_ = g.GetPriority(d, 20*time.Millisecond)
						}
					}
				}()

				wg.Wait()
				close(done)
			}()

			select {
			case <-done:
			case <-time.After(10 * time.Second):
				t.Fatal("deadlock detected in concurrent DialerGroup/Selector stress test")
			}
		})
	}
}
