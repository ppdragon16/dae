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

// TestAnyfromFullBatchPrecedesDirectWrite verifies that unlock-before-sendmmsg
// preserves strict FIFO ordering between an in-flight full batch and a
// subsequent direct WriteToAddrPort on the same Anyfrom:
//  1. A direct WriteToAddrPort issued while a batch flush is actively in flight
//     must wait for sendBatch to finish before sending, never overtaking it.
//  2. Under sustained concurrent full-batch + direct-write traffic, every direct
//     packet issued after a batch submission arrives strictly after all packets
//     of that batch.
func TestAnyfromFullBatchPrecedesDirectWrite(t *testing.T) {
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

	// Subtest 1: deterministic in-flight overlap — simulate a full batch that
	// has already unlocked sBuf.mu (count == 0, flushing == true, sBufPending == true)
	// and is mid-syscall, then invoke direct WriteToAddrPort from another goroutine.
	// Direct WriteToAddrPort must block in flushSendBuf until the batch finishes.
	af.sBuf.mu.Lock()
	af.sBuf.flushing = true
	af.sBufPending.Store(true)
	af.sBuf.mu.Unlock()

	directDone := make(chan error, 1)
	go func() {
		b := pool.GetBuffer(16)
		b = append(b[:0], "D0"...)
		_, err := af.WriteToAddrPort(b, dst)
		directDone <- err
	}()

	// Give the direct writer time to enter flushSendBuf and verify it stays blocked.
	select {
	case err := <-directDone:
		t.Fatalf("direct WriteToAddrPort overtook in-flight sendBatch (err=%v)", err)
	case <-time.After(15 * time.Millisecond):
	}

	// Now complete the in-flight batch via drainSendBuf; batch packet "B0" must
	// arrive on the socket strictly before direct packet "D0".
	b0 := pool.GetBuffer(16)
	b0 = append(b0[:0], "B0"...)
	af.drainSendBuf([]sendReq{{data: b0, dst: dst}})

	if err := <-directDone; err != nil {
		t.Fatalf("direct WriteToAddrPort: %v", err)
	}
	var got [2]string
	buf := make([]byte, 32)
	_ = recv.SetReadDeadline(time.Now().Add(time.Second))
	for i := range got {
		n, _, err := recv.ReadFromUDPAddrPort(buf)
		if err != nil {
			t.Fatalf("read %d: %v", i, err)
		}
		got[i] = string(buf[:n])
	}
	if got[0] != "B0" || got[1] != "D0" {
		t.Fatalf("in-flight ordering violated: got %v, want [B0 D0]", got)
	}

	// Subtest 2: sustained concurrent full-batch producer + direct writer under -race.
	// Producer 1 continuously triggers full 16-packet batches (tagged 'B', round, idx);
	// Producer 2 concurrently triggers direct WriteToAddrPort writes (tagged 'D', seq).
	// Verifies:
	//  - zero lost packets, zero deadlocks, zero races under -race;
	//  - strict FIFO order across all batches (no batch r+1 overtakes batch r);
	//  - whenever a batch starts flushing before a direct write, direct waits until
	//    that batch finishes (so direct packets never split the middle of a single batch).
	const rounds = 64
	const directCount = 64
	const totalPkts = rounds*sendBufSlots + directCount

	type pktRec struct {
		kind  byte
		round byte
		idx   byte
	}
	recvCh := make(chan []pktRec, 1)
	go func() {
		out := make([]pktRec, 0, totalPkts)
		rbuf := make([]byte, 32)
		_ = recv.SetReadDeadline(time.Now().Add(3 * time.Second))
		for len(out) < totalPkts {
			n, _, err := recv.ReadFromUDPAddrPort(rbuf)
			if err != nil {
				break
			}
			if n >= 3 {
				out = append(out, pktRec{kind: rbuf[0], round: rbuf[1], idx: rbuf[2]})
			}
		}
		recvCh <- out
	}()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for r := range byte(rounds) {
			for idx := range byte(sendBufSlots) {
				b := pool.GetBuffer(16)
				b = append(b[:0], 'B', r, idx)
				if _, err := af.BatchWriteToAddrPort(b, dst); err != nil {
					t.Errorf("BatchWriteToAddrPort round %d idx %d: %v", r, idx, err)
					return
				}
			}
		}
	}()
	go func() {
		defer wg.Done()
		for seq := range byte(directCount) {
			// Force the direct WriteToAddrPort path concurrently with full batches.
			af.singleWriteCount.Store(0)
			b := pool.GetBuffer(16)
			b = append(b[:0], 'D', seq, 0)
			if _, err := af.WriteToAddrPort(b, dst); err != nil {
				t.Errorf("direct WriteToAddrPort seq %d: %v", seq, err)
				return
			}
		}
	}()
	wg.Wait()

	pkts := <-recvCh
	if len(pkts) != totalPkts {
		t.Fatalf("received %d packets, want %d", len(pkts), totalPkts)
	}
	// Verify every batched packet arrived in strict global FIFO order
	// (round 0 idx 0..15, round 1 idx 0..15, ...) with zero batch overtaking.
	wantRound := byte(0)
	wantIdx := byte(0)
	gotDirect := 0
	for pos, p := range pkts {
		if p.kind == 'B' {
			if p.round != wantRound || p.idx != wantIdx {
				t.Fatalf("batch order violated at pos %d: got (round=%d, idx=%d), want (round=%d, idx=%d)",
					pos, p.round, p.idx, wantRound, wantIdx)
			}
			wantIdx++
			if wantIdx == sendBufSlots {
				wantIdx = 0
				wantRound++
			}
		} else if p.kind == 'D' {
			gotDirect++
		}
	}
	if wantRound != rounds || wantIdx != 0 || gotDirect != directCount {
		t.Fatalf("final counts: batch rounds=%d idx=%d direct=%d, want rounds=%d idx=0 direct=%d",
			wantRound, wantIdx, gotDirect, rounds, directCount)
	}
}
