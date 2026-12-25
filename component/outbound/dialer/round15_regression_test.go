package dialer

import (
	"sync"
	"testing"
	"time"

	"github.com/daeuniverse/dae/config"
	"github.com/daeuniverse/dae/pkg/config_parser"
	D "github.com/daeuniverse/outbound/dialer"
)

func TestParseDialerSelectionPolicyFixedRejectsNegativeIndex(t *testing.T) {
	fn := &config_parser.Function{
		Name:   "fixed",
		Params: []*config_parser.Param{{Val: "-1"}},
	}
	if _, err := NewDialerSelectionPolicyFromGroupParam(&config.Group{Policy: fn}); err == nil {
		t.Fatalf("expected error for fixed(-1), got nil")
	}

	fn0 := &config_parser.Function{
		Name:   "fixed",
		Params: []*config_parser.Param{{Val: "0"}},
	}
	p, err := NewDialerSelectionPolicyFromGroupParam(&config.Group{Policy: fn0})
	if err != nil {
		t.Fatalf("expected fixed(0) to succeed, got %v", err)
	}
	if p.FixedIndex != 0 {
		t.Fatalf("FixedIndex = %d, want 0", p.FixedIndex)
	}
}

func TestDialerActivateReactivateCloseRetireRace(t *testing.T) {
	for _, retireFirst := range []bool{false, true} {
		probe := &flakyProbeDialer{}
		probe.failing.Store(true)
		option := &GlobalOption{CheckOptionsProvider: NewStaticCheckOptionsProvider(CheckOptions{
			UdpCheckDns:   []string{"1.1.1.1:53"},
			CheckInterval: 10 * time.Millisecond,
		})}
		d := NewDialer(probe, option, &Property{Property: D.Property{Name: "race-node"}}, true)
		d.RegisterDialerGroup(&mockDialerGroup{id: 1})

		var wg sync.WaitGroup
		for range 4 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for range 20 {
					d.ActivateCheck()
					d.ReactivateCheck()
				}
			}()
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if retireFirst {
				d.Retire()
			}
			_ = d.Close()
		}()
		wg.Wait()

		// After Close (or Retire+Close), further ActivateCheck/ReactivateCheck
		// must not resurrect checks.
		d.ActivateCheck()
		d.ReactivateCheck()
		d.mu.Lock()
		activated := d.checkActivated
		ctxErr := d.checkCtx.Err()
		d.mu.Unlock()
		if activated {
			t.Fatalf("retireFirst=%v: checkActivated is true after Close", retireFirst)
		}
		if ctxErr == nil {
			t.Fatalf("retireFirst=%v: checkCtx not cancelled after Close", retireFirst)
		}
	}
}
