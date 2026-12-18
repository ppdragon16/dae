// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"context"
	"errors"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// TestJanitorStopIsIdempotent pins the crash seen on the router: a plane closed
// by a reload and again by the deferred shutdown panicked with "close of closed
// channel" inside Stop, which aborted the rest of the shutdown cleanup.
func TestJanitorStopIsIdempotent(t *testing.T) {
	j := newBpfMapJanitor(func() *bpfObjects { return nil })
	j.Start(context.Background())
	j.Stop()
	j.Stop() // must not panic
	j.Stop()
}

func TestRoutingTuplesTimeoutFor(t *testing.T) {
	tcp := bpfTuplesKey{L4proto: unix.IPPROTO_TCP}
	udp := bpfTuplesKey{L4proto: unix.IPPROTO_UDP}
	if got := routingTuplesTimeoutFor(tcp, bpfRoutingResult{State: 0}); got != routingTuplesTimeoutActive {
		t.Fatalf("live TCP timeout = %v, want %v", got, routingTuplesTimeoutActive)
	}
	if got := routingTuplesTimeoutFor(tcp, bpfRoutingResult{State: 1}); got != routingTuplesTimeoutClosing {
		t.Fatalf("closing TCP timeout = %v, want %v", got, routingTuplesTimeoutClosing)
	}
	if got := routingTuplesTimeoutFor(udp, bpfRoutingResult{}); got != routingTuplesTimeoutUdp {
		t.Fatalf("UDP timeout = %v, want %v", got, routingTuplesTimeoutUdp)
	}
}

// TestRoutingTuplesStale pins the per-protocol timeout boundaries: an entry is
// only stale once it has been idle past its timeout.
func TestRoutingTuplesStale(t *testing.T) {
	now := int64(10 * time.Hour)
	for _, tc := range []struct {
		name    string
		key     bpfTuplesKey
		state   uint8
		timeout time.Duration
	}{
		{"udp", bpfTuplesKey{L4proto: unix.IPPROTO_UDP}, 0, routingTuplesTimeoutUdp},
		{"tcp active", bpfTuplesKey{L4proto: unix.IPPROTO_TCP}, 0, routingTuplesTimeoutActive},
		{"tcp closing", bpfTuplesKey{L4proto: unix.IPPROTO_TCP}, 1, routingTuplesTimeoutClosing},
	} {
		for _, boundary := range []struct {
			name    string
			elapsed time.Duration
			want    bool
		}{
			{"within timeout", tc.timeout - time.Second, false},
			{"at timeout", tc.timeout, false},
			{"past timeout", tc.timeout + time.Nanosecond, true},
		} {
			val := bpfRoutingResult{State: tc.state, LastSeenNs: uint64(now - int64(boundary.elapsed))}
			if got := routingTuplesStale(tc.key, val, now); got != boundary.want {
				t.Errorf("%s/%s: routingTuplesStale = %v, want %v", tc.name, boundary.name, got, boundary.want)
			}
		}
	}
}

// TestRoutingTuplesFilterStale pins the pre-delete re-read: a candidate whose
// scan snapshot was stale but whose current value was refreshed, re-created or
// already deleted must not be deleted from the stale snapshot.
func TestRoutingTuplesFilterStale(t *testing.T) {
	now := int64(10 * time.Hour)
	staleKey := bpfTuplesKey{L4proto: unix.IPPROTO_UDP}
	freshKey := bpfTuplesKey{L4proto: unix.IPPROTO_UDP}
	freshKey.Sip.U6Addr8[15] = 1
	goneKey := bpfTuplesKey{L4proto: unix.IPPROTO_UDP}
	goneKey.Sip.U6Addr8[15] = 2

	staleVal := bpfRoutingResult{
		LastSeenNs: uint64(now - int64(routingTuplesTimeoutUdp+time.Second)),
	}
	freshVal := bpfRoutingResult{LastSeenNs: uint64(now - int64(time.Second))}
	lookup := func(k *bpfTuplesKey, v *bpfRoutingResult) error {
		switch *k {
		case staleKey:
			*v = staleVal
			return nil
		case freshKey:
			*v = freshVal
			return nil
		default:
			return errors.New("key not exist")
		}
	}

	got := routingTuplesFilterStale([]bpfTuplesKey{staleKey, freshKey, goneKey}, lookup, now)
	if len(got) != 1 || got[0] != staleKey {
		t.Fatalf("kept keys = %v, want only the still-stale key", got)
	}
}
