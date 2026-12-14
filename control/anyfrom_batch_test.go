/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"net"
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
