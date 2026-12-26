/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"
	"unsafe"

	"github.com/daeuniverse/dae/common/consts"
	"golang.org/x/sys/unix"
)

func enableOrigDstAddr(t testing.TB, conn *net.UDPConn, v4, v6 bool) {
	t.Helper()
	raw, err := conn.SyscallConn()
	if err != nil {
		t.Fatalf("SyscallConn: %v", err)
	}
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		if v4 {
			if e := unix.SetsockoptInt(int(fd), unix.SOL_IP, unix.IP_RECVORIGDSTADDR, 1); e != nil {
				sockErr = e
				return
			}
		}
		if v6 {
			if e := unix.SetsockoptInt(int(fd), unix.SOL_IPV6, unix.IPV6_RECVORIGDSTADDR, 1); e != nil {
				sockErr = e
				return
			}
		}
	}); err != nil {
		t.Fatalf("raw.Control: %v", err)
	}
	if sockErr != nil {
		t.Fatalf("setsockopt RECVORIGDSTADDR: %v", sockErr)
	}
}

func TestUdpBatchReceiverIPv4BurstAndOrder(t *testing.T) {
	ln, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer ln.Close()
	_ = ln.SetReadBuffer(1 << 20)
	enableOrigDstAddr(t, ln, true, false)

	sender, err := net.DialUDP("udp4", nil, ln.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatalf("DialUDP: %v", err)
	}
	defer sender.Close()

	wantSrc := sender.LocalAddr().(*net.UDPAddr).AddrPort()
	wantDst := ln.LocalAddr().(*net.UDPAddr).AddrPort()

	const total = udpRecvBatchSize*2 + 8 // 40 packets
	for i := range total {
		var payload [8]byte
		binary.BigEndian.PutUint64(payload[:], uint64(i))
		if _, err := sender.Write(payload[:]); err != nil {
			t.Fatalf("Write(%d): %v", i, err)
		}
	}

	raw, err := ln.SyscallConn()
	if err != nil {
		t.Fatalf("SyscallConn: %v", err)
	}
	rx := newUdpBatchReceiver()
	defer rx.close()

	_ = ln.SetReadDeadline(time.Now().Add(2 * time.Second))
	var batch [udpRecvBatchSize]*udpRoutineParam
	received := 0
	maxBatch := 0
	for received < total {
		n, err := rx.recvBatch(raw, &batch)
		if err != nil {
			t.Fatalf("recvBatch (after %d): %v", received, err)
		}
		if n > maxBatch {
			maxBatch = n
		}
		for i := range n {
			p := batch[i]
			batch[i] = nil
			if p.src != wantSrc {
				t.Fatalf("pkt %d src = %v, want %v", received, p.src, wantSrc)
			}
			if p.dst != wantDst {
				t.Fatalf("pkt %d dst = %v, want %v", received, p.dst, wantDst)
			}
			if len(p.buf) != 8 {
				t.Fatalf("pkt %d len = %d, want 8", received, len(p.buf))
			}
			gotSeq := binary.BigEndian.Uint64(p.buf)
			if gotSeq != uint64(received) {
				t.Fatalf("pkt %d seq = %d, want %d (out of order)", received, gotSeq, received)
			}
			putUdpRxBuf(p.buf)
			recycleUdpRoutineParam(p)
			received++
		}
	}
	if maxBatch < 2 {
		t.Fatalf("expected recvmmsg to coalesce queued datagrams, maxBatch = %d", maxBatch)
	}
}

func TestUdpBatchReceiverIPv6AndDualStack(t *testing.T) {
	ln, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv6unspecified, Port: 0})
	if err != nil {
		t.Skipf("dual-stack IPv6 listen unavailable: %v", err)
	}
	defer ln.Close()
	_ = ln.SetReadBuffer(1 << 20)
	enableOrigDstAddr(t, ln, true, true)
	port := ln.LocalAddr().(*net.UDPAddr).Port

	s4, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		t.Fatalf("DialUDP v4: %v", err)
	}
	defer s4.Close()
	if _, err := s4.Write([]byte("hello-v4")); err != nil {
		t.Fatalf("Write v4: %v", err)
	}

	s6, err := net.DialUDP("udp6", nil, &net.UDPAddr{IP: net.IPv6loopback, Port: port})
	hasV6 := err == nil
	if hasV6 {
		defer s6.Close()
		if _, err := s6.Write([]byte("hello-v6")); err != nil {
			t.Fatalf("Write v6: %v", err)
		}
	}

	raw, err := ln.SyscallConn()
	if err != nil {
		t.Fatalf("SyscallConn: %v", err)
	}
	rx := newUdpBatchReceiver()
	defer rx.close()

	_ = ln.SetReadDeadline(time.Now().Add(2 * time.Second))
	var batch [udpRecvBatchSize]*udpRoutineParam
	want := 1
	if hasV6 {
		want = 2
	}
	seenV4, seenV6 := false, false
	for got := 0; got < want; {
		n, err := rx.recvBatch(raw, &batch)
		if err != nil {
			t.Fatalf("recvBatch: %v", err)
		}
		for i := range n {
			p := batch[i]
			batch[i] = nil
			switch string(p.buf) {
			case "hello-v4":
				if !p.src.Addr().Is4() || !p.dst.Addr().Is4() {
					t.Fatalf("v4 packet on dual-stack socket not converged to IPv4: src=%v dst=%v", p.src, p.dst)
				}
				if p.dst.Port() != uint16(port) {
					t.Fatalf("v4 dst port = %d, want %d", p.dst.Port(), port)
				}
				seenV4 = true
			case "hello-v6":
				if !p.src.Addr().Is6() || p.src.Addr().Is4In6() || !p.dst.Addr().Is6() {
					t.Fatalf("v6 packet addresses unexpected: src=%v dst=%v", p.src, p.dst)
				}
				if p.dst.Port() != uint16(port) {
					t.Fatalf("v6 dst port = %d, want %d", p.dst.Port(), port)
				}
				seenV6 = true
			default:
				t.Fatalf("unexpected payload %q", string(p.buf))
			}
			putUdpRxBuf(p.buf)
			recycleUdpRoutineParam(p)
			got++
		}
	}
	if !seenV4 {
		t.Fatal("missing v4 datagram")
	}
	if hasV6 && !seenV6 {
		t.Fatal("missing v6 datagram")
	}
}

func TestUdpBatchReceiverDropsTruncatedAndPreservesNeighbors(t *testing.T) {
	ln, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer ln.Close()
	_ = ln.SetReadBuffer(1 << 20)
	enableOrigDstAddr(t, ln, true, false)

	sender, err := net.DialUDP("udp4", nil, ln.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatalf("DialUDP: %v", err)
	}
	defer sender.Close()

	oversize := bytes.Repeat([]byte{0x5A}, consts.EthernetMtu+128)
	if _, err := sender.Write([]byte("before")); err != nil {
		t.Fatalf("Write before: %v", err)
	}
	if _, err := sender.Write(oversize); err != nil {
		t.Fatalf("Write oversize: %v", err)
	}
	if _, err := sender.Write([]byte("after")); err != nil {
		t.Fatalf("Write after: %v", err)
	}

	raw, err := ln.SyscallConn()
	if err != nil {
		t.Fatalf("SyscallConn: %v", err)
	}
	rx := newUdpBatchReceiver()
	defer rx.close()

	_ = ln.SetReadDeadline(time.Now().Add(2 * time.Second))
	var batch [udpRecvBatchSize]*udpRoutineParam
	var got []string
	for len(got) < 2 {
		n, err := rx.recvBatch(raw, &batch)
		if err != nil {
			t.Fatalf("recvBatch: %v", err)
		}
		for i := range n {
			p := batch[i]
			batch[i] = nil
			got = append(got, string(p.buf))
			putUdpRxBuf(p.buf)
			recycleUdpRoutineParam(p)
		}
	}
	if len(got) != 2 || got[0] != "before" || got[1] != "after" {
		t.Fatalf("received = %v, want [before after]", got)
	}
}

func TestUdpBatchReceiverUnblocksOnDeadlineAndClose(t *testing.T) {
	ln, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	raw, err := ln.SyscallConn()
	if err != nil {
		t.Fatalf("SyscallConn: %v", err)
	}
	rx := newUdpBatchReceiver()
	defer rx.close()

	// 1) SetDeadline(time.Unix(0, 1)) — the exact shutdown/reload trigger used
	// by ControlPlane.Serve — must unblock recvBatch immediately.
	errCh := make(chan error, 1)
	go func() {
		var batch [udpRecvBatchSize]*udpRoutineParam
		_, err := rx.recvBatch(raw, &batch)
		errCh <- err
	}()
	time.Sleep(20 * time.Millisecond)
	_ = ln.SetDeadline(time.Unix(0, 1))

	select {
	case err := <-errCh:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("recvBatch after SetDeadline err = %v, want os.ErrDeadlineExceeded", err)
		}
		if netErr, ok := err.(net.Error); !ok || !netErr.Timeout() {
			t.Fatalf("recvBatch deadline err %v does not implement Timeout() == true", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("recvBatch did not unblock on SetDeadline")
	}

	// 2) Close() must unblock recvBatch cleanly as well.
	_ = ln.SetDeadline(time.Time{})
	go func() {
		var batch [udpRecvBatchSize]*udpRoutineParam
		_, err := rx.recvBatch(raw, &batch)
		errCh <- err
	}()
	time.Sleep(20 * time.Millisecond)
	_ = ln.Close()

	select {
	case err := <-errCh:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("recvBatch after Close err = %v, want net.ErrClosed", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("recvBatch did not unblock on Close")
	}
}

func TestLoopUdpBatchDispatchesAndStopsCleanly(t *testing.T) {
	// Bind an unordered-bypass port (5004..5060) so loopUdp dispatches straight
	// to udpTaskChan without needing udpTaskPool.
	var ln *net.UDPConn
	for port := 5040; port <= 5060; port++ {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
		if err == nil {
			ln = c
			break
		}
	}
	if ln == nil {
		t.Skip("no free loopback port in 5040..5060")
	}
	defer ln.Close()
	enableOrigDstAddr(t, ln, true, false)

	ctx, cancel := context.WithCancel(context.Background())
	cp := &ControlPlane{ctx: ctx, cancel: cancel}
	udpCh := make(chan *udpRoutineParam, 64)
	dnsCh := make(chan *udpRoutineParam, 64)

	done := make(chan struct{})
	go func() {
		defer close(done)
		cp.loopUdp(ln, udpCh, dnsCh)
	}()

	sender, err := net.DialUDP("udp4", nil, ln.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatalf("DialUDP: %v", err)
	}
	defer sender.Close()

	const count = 20
	for i := range count {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(i))
		if _, err := sender.Write(b[:]); err != nil {
			t.Fatalf("Write(%d): %v", i, err)
		}
	}

	for i := range count {
		select {
		case p := <-udpCh:
			if got := binary.BigEndian.Uint32(p.buf); got != uint32(i) {
				t.Fatalf("seq = %d, want %d", got, i)
			}
			putUdpRxBuf(p.buf)
			recycleUdpRoutineParam(p)
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for packet %d/%d", i, count)
		}
	}

	cancel()
	_ = ln.SetDeadline(time.Unix(0, 1))
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("loopUdp did not exit after cancel + SetDeadline")
	}
}

func TestParseRawSockaddrAndAlignment(t *testing.T) {
	rx := newUdpBatchReceiver()
	defer rx.close()
	cmsgAlign := unsafe.Alignof(unix.Cmsghdr{})
	for i := range udpRecvBatchSize {
		ptr := uintptr(unsafe.Pointer(&rx.oobs[i][0]))
		if ptr%cmsgAlign != 0 {
			t.Fatalf("oobs[%d] pointer %#x is not %d-byte aligned", i, ptr, cmsgAlign)
		}
	}

	// IPv4
	var sa4 [16]byte
	binary.NativeEndian.PutUint16(sa4[0:2], unix.AF_INET)
	binary.BigEndian.PutUint16(sa4[2:4], 5353)
	copy(sa4[4:8], []byte{192, 0, 2, 10})
	ap, ok := parseRawSockaddr(sa4[:], 16)
	if !ok || ap != netip.MustParseAddrPort("192.0.2.10:5353") {
		t.Fatalf("parseRawSockaddr(v4) = (%v, %v)", ap, ok)
	}

	// IPv6
	var sa6 [28]byte
	binary.NativeEndian.PutUint16(sa6[0:2], unix.AF_INET6)
	binary.BigEndian.PutUint16(sa6[2:4], 443)
	ip6 := netip.MustParseAddr("2001:db8::42").As16()
	copy(sa6[8:24], ip6[:])
	ap, ok = parseRawSockaddr(sa6[:], 28)
	if !ok || ap != netip.MustParseAddrPort("[2001:db8::42]:443") {
		t.Fatalf("parseRawSockaddr(v6) = (%v, %v)", ap, ok)
	}

	// Truncated / unknown family
	if _, ok := parseRawSockaddr(sa4[:], 4); ok {
		t.Fatal("expected truncated v4 sockaddr to fail")
	}
	if _, ok := parseRawSockaddr(sa6[:], 16); ok {
		t.Fatal("expected truncated v6 sockaddr to fail")
	}
	var bad [16]byte
	binary.NativeEndian.PutUint16(bad[0:2], unix.AF_UNIX)
	if _, ok := parseRawSockaddr(bad[:], 16); ok {
		t.Fatal("expected AF_UNIX sockaddr to fail")
	}

	// IPv6 link-local with valid scopeID: cached lookup resolves interface name
	// with zero allocations on steady-state hits.
	if ift, err := net.Interfaces(); err == nil && len(ift) > 0 {
		ifi := ift[0]
		var saLL [28]byte
		binary.NativeEndian.PutUint16(saLL[0:2], unix.AF_INET6)
		binary.BigEndian.PutUint16(saLL[2:4], 5353)
		llIP := netip.MustParseAddr("fe80::1").As16()
		copy(saLL[8:24], llIP[:])
		binary.NativeEndian.PutUint32(saLL[24:28], uint32(ifi.Index))

		ap, ok := parseRawSockaddr(saLL[:], 28)
		if !ok || ap.Addr().Zone() != ifi.Name || ap.Port() != 5353 {
			t.Fatalf("parseRawSockaddr(link-local valid) = (%v, %v), want zone %q", ap, ok, ifi.Name)
		}
		allocs := testing.AllocsPerRun(100, func() {
			got, ok := parseRawSockaddr(saLL[:], 28)
			if !ok || got.Addr().Zone() != ifi.Name {
				t.Fatalf("cached parseRawSockaddr = (%v, %v)", got, ok)
			}
		})
		if allocs != 0 {
			t.Fatalf("cached link-local parseRawSockaddr allocs/op = %v, want 0", allocs)
		}
	}

	// IPv6 link-local with unknown scopeID falls back to numeric zone string
	// (matching Go stdlib net.ReadMsgUDPAddrPort) instead of dropping the zone.
	var saUnknown [28]byte
	binary.NativeEndian.PutUint16(saUnknown[0:2], unix.AF_INET6)
	binary.BigEndian.PutUint16(saUnknown[2:4], 5353)
	llIP := netip.MustParseAddr("fe80::2").As16()
	copy(saUnknown[8:24], llIP[:])
	binary.NativeEndian.PutUint32(saUnknown[24:28], 999999)
	ap, ok = parseRawSockaddr(saUnknown[:], 28)
	if !ok || ap.Addr().Zone() != "999999" {
		t.Fatalf("parseRawSockaddr(unknown scopeID) = (%v, %v), want numeric zone \"999999\"", ap, ok)
	}

	// Seccomp / LSM fallback error codes.
	for _, err := range []error{unix.ENOSYS, unix.EPERM, unix.EACCES, unix.EOPNOTSUPP} {
		if !isRecvmmsgUnsupported(err) {
			t.Fatalf("isRecvmmsgUnsupported(%v) = false, want true", err)
		}
	}
	if isRecvmmsgUnsupported(unix.EAGAIN) {
		t.Fatal("isRecvmmsgUnsupported(EAGAIN) = true, want false")
	}

	// Verify udpIPv6ZoneCache clears stale entries in place on TTL refresh.
	var zc udpIPv6ZoneCache
	zc.update(false)
	zc.mu.Lock()
	zc.toName[888888] = "stale0"
	zc.lastFetched = time.Now().Add(-ipv6ZoneCacheTTL - time.Second)
	zc.mu.Unlock()
	zc.update(false)
	zc.mu.RLock()
	_, stillPresent := zc.toName[888888]
	zc.mu.RUnlock()
	if stillPresent {
		t.Fatal("udpIPv6ZoneCache.update did not clear stale entry on TTL refresh")
	}
}

func TestUdpBatchReceiverZeroAllocs(t *testing.T) {
	ln, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer ln.Close()
	_ = ln.SetReadBuffer(1 << 20)
	enableOrigDstAddr(t, ln, true, false)

	sender, err := net.DialUDP("udp4", nil, ln.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatalf("DialUDP: %v", err)
	}
	defer sender.Close()

	raw, err := ln.SyscallConn()
	if err != nil {
		t.Fatalf("SyscallConn: %v", err)
	}
	rx := newUdpBatchReceiver()
	defer rx.close()

	payload := [64]byte{1, 2, 3, 4}
	var batch [udpRecvBatchSize]*udpRoutineParam

	// Warm pools.
	for range 4 {
		_, _ = sender.Write(payload[:])
		n, err := rx.recvBatch(raw, &batch)
		if err != nil || n != 1 {
			t.Fatalf("warmup recvBatch = (%d, %v)", n, err)
		}
		putUdpRxBuf(batch[0].buf)
		recycleUdpRoutineParam(batch[0])
		batch[0] = nil
	}

	allocs := testing.AllocsPerRun(50, func() {
		if _, err := sender.Write(payload[:]); err != nil {
			t.Fatalf("Write: %v", err)
		}
		n, err := rx.recvBatch(raw, &batch)
		if err != nil || n != 1 {
			t.Fatalf("recvBatch = (%d, %v)", n, err)
		}
		putUdpRxBuf(batch[0].buf)
		recycleUdpRoutineParam(batch[0])
		batch[0] = nil
	})
	if allocs != 0 {
		t.Fatalf("recvBatch allocs/op = %v, want 0", allocs)
	}
}

// BenchmarkUdpReceiveSingleVsBatch compares single-packet ReadMsgUDPAddrPort
// against recvmmsg(2) batch receive under a saturated loopback UDP stream.
// Each op processes udpRecvBatchSize (16) datagrams.
func BenchmarkUdpReceiveSingleVsBatch(b *testing.B) {
	startProducer := func(b *testing.B) (*net.UDPConn, func()) {
		b.Helper()
		ln, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			b.Fatalf("ListenUDP: %v", err)
		}
		_ = ln.SetReadBuffer(4 << 20)
		enableOrigDstAddr(b, ln, true, false)

		const numSenders = 4
		senders := make([]*net.UDPConn, 0, numSenders)
		for range numSenders {
			s, err := net.DialUDP("udp4", nil, ln.LocalAddr().(*net.UDPAddr))
			if err != nil {
				for _, prev := range senders {
					_ = prev.Close()
				}
				_ = ln.Close()
				b.Fatalf("DialUDP: %v", err)
			}
			_ = s.SetWriteBuffer(1 << 20)
			senders = append(senders, s)
		}

		// Four dedicated sendmmsg(2) producers keep the kernel receive queue
		// saturated so the benchmark measures pure RX throughput (not sender
		// speed or per-iteration StopTimer/ReadMemStats overhead).
		stop := make(chan struct{})
		done := make(chan struct{}, numSenders)
		for _, s := range senders {
			go func(sender *net.UDPConn) {
				defer func() { done <- struct{}{} }()
				sRaw, err := sender.SyscallConn()
				if err != nil {
					return
				}
				var payload [64]byte
				var msgs [udpRecvBatchSize]mmsghdr
				var iovs [udpRecvBatchSize]unix.Iovec
				for i := range udpRecvBatchSize {
					iovs[i].Base = &payload[0]
					iovs[i].SetLen(len(payload))
					msgs[i].hdr.Iov = &iovs[i]
					msgs[i].hdr.SetIovlen(1)
				}
				sendFn := func(fd uintptr) {
					_, _, _ = unix.Syscall6(
						unix.SYS_SENDMMSG,
						fd,
						uintptr(unsafe.Pointer(&msgs[0])),
						uintptr(udpRecvBatchSize),
						uintptr(unix.MSG_DONTWAIT),
						0, 0,
					)
				}
				for {
					select {
					case <-stop:
						return
					default:
						if err := sRaw.Control(sendFn); err != nil {
							return
						}
					}
				}
			}(s)
		}

		cleanup := func() {
			close(stop)
			for range numSenders {
				<-done
			}
			for _, s := range senders {
				_ = s.Close()
			}
			_ = ln.Close()
		}
		return ln, cleanup
	}

	b.Run("single_recvmsg_16pkts", func(b *testing.B) {
		ln, cleanup := startProducer(b)
		defer cleanup()

		var oob [128]byte
		b.ReportAllocs()
		b.ResetTimer()
		for range b.N {
			for range udpRecvBatchSize {
				p, err := obtainUdpRoutineParam(ln, oob[:])
				if err != nil {
					b.Fatalf("obtainUdpRoutineParam: %v", err)
				}
				putUdpRxBuf(p.buf)
				recycleUdpRoutineParam(p)
			}
		}
		b.StopTimer()
	})

	b.Run("batch_recvmmsg_16pkts", func(b *testing.B) {
		ln, cleanup := startProducer(b)
		defer cleanup()

		raw, err := ln.SyscallConn()
		if err != nil {
			b.Fatalf("SyscallConn: %v", err)
		}
		rx := newUdpBatchReceiver()
		defer rx.close()

		var batch [udpRecvBatchSize]*udpRoutineParam
		b.ReportAllocs()
		b.ResetTimer()
		for range b.N {
			got := 0
			for got < udpRecvBatchSize {
				n, err := rx.recvBatch(raw, &batch)
				if err != nil {
					b.Fatalf("recvBatch: %v", err)
				}
				for i := range n {
					putUdpRxBuf(batch[i].buf)
					recycleUdpRoutineParam(batch[i])
					batch[i] = nil
				}
				got += n
			}
		}
		b.StopTimer()
	})
}
