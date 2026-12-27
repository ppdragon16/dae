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

//go:noinline
func sinkAnyLookup(k, v any) {
	_ = k
	_ = v
}

func TestFilterStaleKeysZeroPerItemAlloc(t *testing.T) {
	const n = 64
	src := make([]bpfTuplesKey, n)
	for i := range src {
		src[i].Sport = uint16(i)
		src[i].L4proto = unix.IPPROTO_UDP
	}
	candidates := make([]bpfTuplesKey, n)
	now := int64(10 * time.Hour)
	staleNs := uint64(now - int64(routingTuplesTimeoutUdp+time.Second))
	freshNs := uint64(now - int64(time.Second))

	lookup := func(k *bpfTuplesKey, v *bpfRoutingResult) error {
		sinkAnyLookup(k, v)
		// Leave v partially untouched on even indices to confirm cur = zeroV
		// clears stale fields between iterations.
		if k.Sport%2 == 0 {
			v.LastSeenNs = staleNs
			if v.State != 0 {
				t.Fatalf("cur.State leaked across iterations: %d", v.State)
			}
			return nil
		}
		v.State = 1
		v.LastSeenNs = freshNs
		return nil
	}

	copy(candidates, src)
	kept := routingTuplesFilterStale(candidates, lookup, now)
	if len(kept) != n/2 {
		t.Fatalf("kept len = %d, want %d", len(kept), n/2)
	}
	for i, k := range kept {
		if want := uint16(i * 2); k.Sport != want {
			t.Fatalf("kept[%d].Sport = %d, want %d", i, k.Sport, want)
		}
	}

	allocs := testing.AllocsPerRun(50, func() {
		copy(candidates, src)
		_ = routingTuplesFilterStale(candidates, lookup, now)
	})
	if allocs > 2 {
		t.Fatalf("filterStaleKeys allocs = %.1f per run for %d keys, want <= 2", allocs, n)
	}
}
