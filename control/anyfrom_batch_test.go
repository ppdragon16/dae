/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"errors"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/pool"
)

// TestAnyfromBatchedWritesDeliverEveryPacket pins the opportunistic batch
// writer: under concurrent sends every packet must reach the destination, no
// packet may be stranded in the queue, and the buffers must be recycled without
// double-put (the pool would panic or corrupt otherwise).
func TestAnyfromBatchedWritesDeliverEveryPacket(t *testing.T) {
	recv, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer recv.Close()
	sendConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	af := &Anyfrom{UDPConn: sendConn, ttl: time.Second, refCount: 1}
	defer af.Close()
	dst := recv.LocalAddr().(*net.UDPAddr).AddrPort()
	if !dst.IsValid() {
		t.Fatalf("bad dst")
	}
	// The receiver must drain while the writers run: a slow reader overflows the
	// kernel socket buffer long before any batching bug shows up.
	_ = recv.SetReadBuffer(8 << 20)

	const writers, perWriter = 64, 8
	want := writers * perWriter
	received := make(chan int, 1)
	go func() {
		buf := make([]byte, 64)
		got := 0
		_ = recv.SetReadDeadline(time.Now().Add(5 * time.Second))
		for got < want {
			if _, _, err := recv.ReadFromUDPAddrPort(buf); err != nil {
				break
			}
			got++
		}
		received <- got
	}()

	var wg sync.WaitGroup
	for range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range perWriter {
				b := pool.GetBuffer(16)
				b = append(b[:0], "ping"...)
				if _, err := af.WriteToAddrPortBatched(b, dst); err != nil {
					t.Errorf("batched write: %v", err)
				}
			}
		}()
	}
	wg.Wait()

	if got := <-received; got != want {
		t.Fatalf("received %d packets, want %d (stranded in the batch queue)", got, want)
	}
}

// TestAnyfromSendBatchDoesNotWriteReusedFD verifies that sendBatch executes
// sendmmsg inside rawConn.Control rather than calling the syscall on a cached
// raw integer fd. Closing the underlying UDPConn and reusing its fd number for
// another socket must not cause sendBatch to transmit on the replacement fd.
func TestAnyfromSendBatchDoesNotWriteReusedFD(t *testing.T) {
	recv, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen recv: %v", err)
	}
	defer recv.Close()
	dst := recv.LocalAddr().(*net.UDPAddr).AddrPort()

	sendConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen send: %v", err)
	}
	af := &Anyfrom{UDPConn: sendConn, ttl: time.Second, refCount: 1}

	// Prime rawConn with one real packet and drain it.
	b0 := pool.GetBuffer(16)
	b0 = append(b0[:0], "warm"...)
	if _, err := af.WriteToAddrPortBatched(b0, dst); err != nil {
		t.Fatalf("warmup write: %v", err)
	}
	_ = recv.SetReadDeadline(time.Now().Add(time.Second))
	var tmp [64]byte
	if _, _, err := recv.ReadFromUDPAddrPort(tmp[:]); err != nil {
		t.Fatalf("warmup read: %v", err)
	}

	// Close the underlying UDPConn directly (simulating a Close racing with an
	// already-dequeued flush) and immediately allocate a fresh UDP socket so
	// Linux recycles the freed fd number.
	if err := sendConn.Close(); err != nil {
		t.Fatalf("close sendConn: %v", err)
	}
	reused, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen reused: %v", err)
	}
	defer reused.Close()

	// Also open a pipe/file? A UDP socket is the worst-case target because
	// sendmmsg with a valid UDP sockaddr would actually deliver a datagram to
	// recv if the stale fd number were reused.
	b1 := pool.GetBuffer(16)
	b1 = append(b1[:0], "leak"...)
	af.sendBatch([]sendReq{{data: b1, dst: dst}})

	_ = recv.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	n, _, err := recv.ReadFromUDPAddrPort(tmp[:])
	if err == nil {
		t.Fatalf("stale sendBatch delivered %d bytes (%q) via reused fd!", n, string(tmp[:n]))
	}
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("unexpected read err: %v", err)
	}
}

// TestAnyfromSinglePendingBatchPreservesOrdering pins the pending flag for a
// one-entry timed batch. A direct WriteToAddrPort after singleWriteCount expires
// must first flush that lone pending datagram; otherwise scheduling delay of the
// 10ms timer can put the direct datagram ahead of it.
func TestAnyfromSinglePendingBatchPreservesOrdering(t *testing.T) {
	af, peer := newAnyfromOnLoopback(t)
	defer af.Close()
	dst := peer.peer.LocalAddr().(*net.UDPAddr).AddrPort()

	batch := pool.GetBuffer(16)
	batch = append(batch[:0], "batch"...)
	if _, err := af.BatchWriteToAddrPort(batch, dst); err != nil {
		t.Fatalf("BatchWriteToAddrPort: %v", err)
	}
	if !af.sBufPending.Load() {
		t.Fatal("single-entry batch did not mark sBufPending; a direct write can overtake it")
	}

	// Force WriteToAddrPort onto the direct path while the single-entry batch
	// is still pending. With the flag set, it flushes the batch first.
	af.singleWriteCount.Store(0)
	af.lastWriteNano.Store(0)
	direct := pool.GetBuffer(16)
	direct = append(direct[:0], "direct"...)
	if _, err := af.WriteToAddrPort(direct, dst); err != nil {
		t.Fatalf("WriteToAddrPort: %v", err)
	}

	buf := make([]byte, 16)
	_ = peer.peer.SetReadDeadline(time.Now().Add(2 * time.Second))
	got := make([]string, 0, 2)
	for range 2 {
		n, _, err := peer.peer.ReadFromUDPAddrPort(buf)
		if err != nil {
			t.Fatalf("read datagram: %v", err)
		}
		got = append(got, string(buf[:n]))
	}
	if got[0] != "batch" || got[1] != "direct" {
		t.Fatalf("receive order = %v, want [batch direct]", got)
	}
}

// TestAnyfromCloseRaceWithConcurrentWrites hammers concurrent batched/timed
// writes against Close() under -race to verify no panic, no out-of-bounds
// fastBuf index, and clean net.ErrClosed once closed.
func TestAnyfromCloseRaceWithConcurrentWrites(t *testing.T) {
	recv, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen recv: %v", err)
	}
	defer recv.Close()
	dst := recv.LocalAddr().(*net.UDPAddr).AddrPort()

	for range 8 {
		sendConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatalf("listen send: %v", err)
		}
		af := &Anyfrom{UDPConn: sendConn, ttl: time.Second, refCount: 1}

		const writers = 64
		start := make(chan struct{})
		var wg sync.WaitGroup
		for w := range writers {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				<-start
				for range 32 {
					b := pool.GetBuffer(16)
					b = append(b[:0], "race"...)
					if id%2 == 0 {
						_, _ = af.WriteToAddrPortBatched(b, dst)
					} else {
						_, _ = af.BatchWriteToAddrPort(b, dst)
					}
				}
			}(w)
		}

		close(start)
		time.Sleep(time.Millisecond)
		_ = af.Close()
		wg.Wait()

		// Post-close writes must return net.ErrClosed and recycle b.
		b := pool.GetBuffer(16)
		if _, err := af.WriteToAddrPortBatched(b, dst); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("post-close WriteToAddrPortBatched err = %v, want net.ErrClosed", err)
		}
		b2 := pool.GetBuffer(16)
		if _, err := af.BatchWriteToAddrPort(b2, dst); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("post-close BatchWriteToAddrPort err = %v, want net.ErrClosed", err)
		}
	}
}

// TestAnyfromSendBatchZeroAllocs verifies the pooled sendBatchOp keeps the
// rawConn.Control sendmmsg path allocation-free after warmup.
func TestAnyfromSendBatchZeroAllocs(t *testing.T) {
	recv, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen recv: %v", err)
	}
	defer recv.Close()
	_ = recv.SetReadBuffer(4 << 20)
	dst := recv.LocalAddr().(*net.UDPAddr).AddrPort()

	sendConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen send: %v", err)
	}
	af := &Anyfrom{UDPConn: sendConn, ttl: time.Second, refCount: 1}
	defer af.Close()

	// Warm rawConn + sendBatchOpPool + buffer pool.
	warm := pool.GetBuffer(16)
	warm = append(warm[:0], "warm"...)
	af.sendBatch([]sendReq{{data: warm, dst: dst}})

	reqs := make([]sendReq, 1)
	allocs := testing.AllocsPerRun(50, func() {
		b := pool.GetBuffer(16)
		b = append(b[:0], "ping"...)
		reqs[0] = sendReq{data: b, dst: dst}
		af.sendBatch(reqs)
	})
	if allocs != 0 {
		t.Fatalf("sendBatch allocated %.1f times per call, want 0", allocs)
	}
}

// TestAnyfromBatchWriteFullAndPartialLazyTimer verifies that full 16-packet
// batches flush without holding sBuf.mu across sendmmsg, leave the lazy timer
// untouched, and still flush trailing partial batches within sendBufTimeout.
func TestAnyfromBatchWriteFullAndPartialLazyTimer(t *testing.T) {
	recv, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen recv: %v", err)
	}
	defer recv.Close()
	_ = recv.SetReadBuffer(8 << 20)
	dst := recv.LocalAddr().(*net.UDPAddr).AddrPort()

	sendConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen send: %v", err)
	}
	af := &Anyfrom{UDPConn: sendConn, ttl: time.Second, refCount: 1}
	defer af.Close()

	// Send 3 full batches (48) + 5 trailing partial packets = 53 total.
	const want = 3*sendBufSlots + 5
	received := make(chan int, 1)
	go func() {
		buf := make([]byte, 64)
		got := 0
		_ = recv.SetReadDeadline(time.Now().Add(2 * time.Second))
		for got < want {
			if _, _, err := recv.ReadFromUDPAddrPort(buf); err != nil {
				break
			}
			got++
		}
		received <- got
	}()

	for range want {
		b := pool.GetBuffer(16)
		b = append(b[:0], "batch"...)
		if _, err := af.BatchWriteToAddrPort(b, dst); err != nil {
			t.Fatalf("BatchWriteToAddrPort: %v", err)
		}
	}

	if got := <-received; got != want {
		t.Fatalf("received %d packets, want %d", got, want)
	}
}
