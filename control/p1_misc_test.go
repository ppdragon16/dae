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

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	D "github.com/daeuniverse/outbound/dialer"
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

	pool.store(key, ue2)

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

// TestHandlePktFastPathSkipsKeyLockerAndIsRaceFree verifies that established
// UDP flows bypass UdpEndpointKeyLocker (completing even while the per-key
// lock is held elsewhere) and remain race-free under concurrent WriteTo, Close,
// and RemoveIfMatch.
func TestHandlePktFastPathSkipsKeyLockerAndIsRaceFree(t *testing.T) {
	common.InitMetrics()
	recv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer recv.Close()
	_ = recv.SetReadBuffer(4 << 20)
	dst := recv.LocalAddr().(*net.UDPAddr).AddrPort()
	src := netip.MustParseAddrPort("10.99.0.1:44321")
	key := UdpEndpointKey{Src: src, Dst: dst}

	sendConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	d := dialer.NewDialer(ttlTestDialer{}, &dialer.GlobalOption{},
		&dialer.Property{Property: D.Property{Name: "fastpath"}, SubscriptionTag: "sub"}, false)

	ue := &UdpEndpoint{
		UdpEndpointKey: key,
		conn:           sendConn,
		ctx:            ctx,
		cancel:         cancel,
		dialer:         d,
		labels:         [4]string{"out", "sub", "fastpath", "udp4"},
		counterTraffic: common.Metrics.TrafficBytes.With4([4]string{"out", "sub", "fastpath", "udp4"}),
	}
	ue.connEntry = newTestEntry("udp", src.String(), dst.String(), "out", "fastpath", "", [6]uint8{})
	connID := registerConnection(ue.connEntry)
	defer unregisterConnection(connID)
	DefaultUdpEndpointPool.store(key, ue)
	defer DefaultUdpEndpointPool.RemoveIfMatch(key, ue)

	// Hold the per-key lock on this goroutine; the fast path must NOT block on it.
	kl := DefaultUdpEndpointPool.UdpEndpointKeyLocker.Lock(key)
	cp := &ControlPlane{}
	done := make(chan error, 1)
	go func() {
		done <- cp.handlePkt([]byte("fast-path"), src, dst)
	}()
	select {
	case err := <-done:
		if err != nil {
			kl.Unlock()
			t.Fatalf("handlePkt fast path returned error: %v", err)
		}
	case <-time.After(2 * time.Second):
		kl.Unlock()
		t.Fatal("handlePkt fast path blocked on UdpEndpointKeyLocker")
	}
	kl.Unlock()

	// Concurrent WriteTo + Close + RemoveIfMatch must be race-free.
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for range 64 {
				_, _ = ue.WriteTo([]byte("pkt"), dst)
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-start
		time.Sleep(time.Millisecond)
		DefaultUdpEndpointPool.RemoveIfMatch(key, ue)
	}()
	close(start)
	wg.Wait()
}
