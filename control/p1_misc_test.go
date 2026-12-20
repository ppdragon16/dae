// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

func TestBpfMapJanitorWakeConcurrentWithStopNoPanic(t *testing.T) {
	for iter := 0; iter < 16; iter++ {
		j := newBpfMapJanitor(func() *bpfObjects { return nil })
		j.Start(context.Background())

		var wg sync.WaitGroup
		stopWriters := make(chan struct{})
		for g := 0; g < 8; g++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					select {
					case <-stopWriters:
						return
					default:
						j.Wake()
						j.WakePressure(janitorPressureRoutingTuples)
					}
				}
			}()
		}

		time.Sleep(2 * time.Millisecond)
		j.Stop()
		// Wake after Stop must also be safe.
		j.Wake()
		j.Stop() // idempotent
		close(stopWriters)
		wg.Wait()
	}
}

func TestUdpEndpointPoolRemoveIfMatchKeepsReplacedEndpoint(t *testing.T) {
	pool := &UdpEndpointPool{}
	key := UdpEndpointKey{
		Src: netip.MustParseAddrPort("10.0.0.1:1000"),
		Dst: netip.MustParseAddrPort("8.8.8.8:53"),
	}

	c1, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	c2, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		_ = c1.Close()
		t.Fatal(err)
	}
	ctx1, cancel1 := context.WithCancel(context.Background())
	ctx2, cancel2 := context.WithCancel(context.Background())
	ue1 := &UdpEndpoint{UdpEndpointKey: key, conn: c1, ctx: ctx1, cancel: cancel1}
	ue2 := &UdpEndpoint{UdpEndpointKey: key, conn: c2, ctx: ctx2, cancel: cancel2}

	pool.pool.Store(key, ue2)

	// Exiting ue1 must NOT delete or close ue2.
	pool.RemoveIfMatch(key, ue1)
	if !ue1.IsClosed() {
		t.Fatal("ue1 should be closed after RemoveIfMatch")
	}
	if ue2.IsClosed() {
		t.Fatal("ue2 was mistakenly closed by ue1's RemoveIfMatch")
	}
	got, ok := pool.Get(key)
	if !ok || got != ue2 {
		t.Fatalf("pool.Get(key) = (%v, %v), want ue2", got, ok)
	}

	// Now ue2 removes itself cleanly.
	pool.RemoveIfMatch(key, ue2)
	if !ue2.IsClosed() {
		t.Fatal("ue2 should be closed after its own RemoveIfMatch")
	}
	if _, ok := pool.Get(key); ok {
		t.Fatal("key should be removed after ue2's RemoveIfMatch")
	}
}

func TestAnyfromPoolCreateAfterShutdownDoesNotDeadlockAndMmsghdrSize(t *testing.T) {
	// Verify mmsghdr matches Linux struct mmsghdr ABI size on both 32-bit and 64-bit.
	wantSize := unsafe.Sizeof(unix.Msghdr{}) + unsafe.Alignof(unix.Msghdr{})
	if got := unsafe.Sizeof(mmsghdr{}); got != wantSize {
		t.Fatalf("unsafe.Sizeof(mmsghdr{}) = %d, want %d", got, wantSize)
	}

	// Simulate a stopped AnyfromPool (done closed, no reader on afReqCh).
	// Previously, >128 calls blocked forever on p.afReqCh <- req while holding p.mu.
	p := NewAnyfromPool()
	close(p.done)

	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 200; i++ {
			addr := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), uint16(10000+i))
			_, err := p.Obtain(addr, time.Second)
			if !errors.Is(err, net.ErrClosed) {
				t.Errorf("Obtain #%d err = %v, want net.ErrClosed", i, err)
				return
			}
		}
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("AnyfromPool.Obtain deadlocked after shutdown")
	}
}
