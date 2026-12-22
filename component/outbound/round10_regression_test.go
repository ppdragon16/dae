package outbound

import (
	"testing"
	"time"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/outbound/dialer"
)

func TestNewDialerGroup_EmptyInitializesConnectivityState(t *testing.T) {
	option := &dialer.GlobalOption{
		CheckOptionsProvider: dialer.NewStaticCheckOptionsProvider(dialer.CheckOptions{
			UdpCheckDns:   []string{testUdpCheckDns},
			CheckInterval: 15 * time.Second,
		}),
	}
	policies := []struct {
		name   string
		policy dialer.DialerSelectionPolicy
	}{
		{
			name:   "fixed",
			policy: dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed},
		},
		{
			name:   "random",
			policy: dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Random},
		},
		{
			name:   "latency",
			policy: dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_MinMovingAverageLatencies},
		},
	}

	for _, tc := range policies {
		t.Run(tc.name, func(t *testing.T) {
			var notified [4]int
			var states [4]bool
			g := NewDialerGroup(option, "empty-"+tc.name, nil, nil, tc.policy, func(alive bool, networkType *common.NetworkType) {
				idx := common.NetworkTypeToIndex(networkType)
				notified[idx]++
				states[idx] = alive
			})
			defer g.Close()

			for i := range 4 {
				if notified[i] != 1 {
					t.Fatalf("network %d notified %d times, want 1", i, notified[i])
				}
				if states[i] {
					t.Fatalf("network %d reported alive=true for empty group", i)
				}
			}

			var replayed [4]bool
			visited, err := g.ForEachAliveState(func(alive bool, networkType *common.NetworkType) error {
				idx := common.NetworkTypeToIndex(networkType)
				replayed[idx] = true
				if alive {
					t.Errorf("ForEachAliveState network %d alive=true, want false", idx)
				}
				return nil
			})
			if err != nil {
				t.Fatalf("ForEachAliveState: %v", err)
			}
			if visited != 4 {
				t.Fatalf("ForEachAliveState visited %d entries, want 4", visited)
			}
			for i := range 4 {
				if !replayed[i] {
					t.Fatalf("ForEachAliveState missed network %d", i)
				}
			}
		})
	}
}
