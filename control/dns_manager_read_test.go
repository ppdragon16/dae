/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/outbound/pool"
)

// cannedConn serves a fixed byte slice through Read and discards writes, so a
// DnsManager read path can be driven without an upstream.
type cannedConn struct {
	data []byte
	off  int
}

func (c *cannedConn) Read(p []byte) (int, error) {
	if c.off >= len(c.data) {
		return 0, io.EOF
	}
	n := copy(p, c.data[c.off:])
	c.off += n
	return n, nil
}
func (c *cannedConn) Write(p []byte) (int, error)      { return len(p), nil }
func (c *cannedConn) Close() error                     { return nil }
func (c *cannedConn) LocalAddr() net.Addr              { return &net.UDPAddr{} }
func (c *cannedConn) RemoteAddr() net.Addr             { return &net.UDPAddr{} }
func (c *cannedConn) SetDeadline(time.Time) error      { return nil }
func (c *cannedConn) SetReadDeadline(time.Time) error  { return nil }
func (c *cannedConn) SetWriteDeadline(time.Time) error { return nil }

// TestDnsManagerReadUDPBufferHoldsTheClampedUpstreamMaximum pins the coupling
// behind option B: the upstream query is clamped to dnsUDPPayloadCap before it
// is sent (dnsClampUDPSize), so an MTU-sized UDP read buffer can hold every
// answer a plain UDP upstream may legitimately return. Anything larger is
// expected to arrive over TCP via the TC bit, where the message is
// length-framed and read whole — which is why the clamp and this buffer must
// be changed together.
func TestDnsManagerReadUDPBufferHoldsTheClampedUpstreamMaximum(t *testing.T) {
	if dnsUDPPayloadCap > consts.EthernetMtu {
		t.Fatalf("dnsUDPPayloadCap (%d) exceeds the MTU-sized UDP read buffer (%d): "+
			"an upstream answer at the cap would be truncated again",
			dnsUDPPayloadCap, consts.EthernetMtu)
	}
	resp := bytes.Repeat([]byte{0xAB}, dnsUDPPayloadCap)
	m := &DnsManager{conn: &cannedConn{data: resp}}

	got, err := m.read()
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if len(got) != len(resp) {
		t.Fatalf("read %d bytes, want %d: the buffer no longer holds a clamped answer",
			len(got), len(resp))
	}
	if !bytes.Equal(got, resp) {
		t.Fatal("payload mismatch")
	}
}

// TestDnsManagerReadTCPKeepsFullResponse pins the upstream TCP path, which
// used to reject any framed message longer than EthernetMtu (1500) even though
// the two-byte length field allows 65535.
func TestDnsManagerReadTCPKeepsFullResponse(t *testing.T) {
	resp := bytes.Repeat([]byte{0xCD}, 4096)
	framed := make([]byte, 2+len(resp))
	binary.BigEndian.PutUint16(framed[:2], uint16(len(resp)))
	copy(framed[2:], resp)

	m := &DnsManager{conn: &cannedConn{data: framed}, stream: true}

	got, err := m.read()
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if len(got) != len(resp) {
		t.Fatalf("read %d bytes, want %d", len(got), len(resp))
	}
	if !bytes.Equal(got, resp) {
		t.Fatal("payload mismatch")
	}
}

// TestDnsManagerConcurrentStreamWritesNoInterleaveOrDataMutation verifies that
// concurrent Resolve calls on a stream DnsManager serialize their 2-byte length
// prefix + payload writes (preventing frame interleaving on non-writev conns
// like TLS or proxy streams) and never mutate the caller's shared query slice.
func TestDnsManagerConcurrentStreamWritesNoInterleaveOrDataMutation(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()

	// Echo server reading RFC 1035 2-byte length-prefixed DNS frames. Any
	// interleaved length/payload write corrupts msgLen and fails the test.
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		var lenBuf [2]byte
		for {
			if _, err := io.ReadFull(server, lenBuf[:]); err != nil {
				return
			}
			msgLen := int(binary.BigEndian.Uint16(lenBuf[:]))
			if msgLen != 32 {
				t.Errorf("corrupted stream frame length: got %d, want 32", msgLen)
				return
			}
			msg := make([]byte, msgLen)
			if _, err := io.ReadFull(server, msg); err != nil {
				return
			}
			// Mark QR response bit and echo back with length prefix.
			msg[2] |= 0x80
			out := make([]byte, 2+msgLen)
			binary.BigEndian.PutUint16(out[:2], uint16(msgLen))
			copy(out[2:], msg)
			if _, err := server.Write(out); err != nil {
				return
			}
		}
	}()

	mgr := NewDnsManager(client, true, "test")
	defer func() {
		_ = mgr.Close()
		<-srvDone
	}()

	sharedQuery := make([]byte, 32)
	binary.BigEndian.PutUint16(sharedQuery[:2], 0xBEEF)
	copy(sharedQuery[12:], "example.test")

	const workers = 32
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			resp, err := mgr.Resolve(ctx, sharedQuery)
			if err != nil {
				t.Errorf("Resolve failed: %v", err)
				return
			}
			if len(resp) != len(sharedQuery) || resp[2]&0x80 == 0 {
				t.Errorf("unexpected response: len=%d qr=%v", len(resp), len(resp) >= 3 && resp[2]&0x80 != 0)
			}
		}()
	}
	wg.Wait()

	if got := binary.BigEndian.Uint16(sharedQuery[:2]); got != 0xBEEF {
		t.Fatalf("caller query transaction id mutated: got %#x, want 0xBEEF", got)
	}
}

// TestDoTcpAndUdpDoesNotRaceCallerData verifies that DoTcpAndUdp.ForwardDNS
// copies data synchronously before spawning the racing TCP and UDP goroutines,
// so recycling and overwriting the caller's pooled buffer immediately upon
// ForwardDNS return causes no data race or UAF in the losing goroutine.
func TestDoTcpAndUdpDoesNotRaceCallerData(t *testing.T) {
	serveEcho := func(conn net.Conn, stream bool, delay time.Duration) {
		defer conn.Close()
		buf := make([]byte, 256)
		for {
			var msg []byte
			if stream {
				var lenBuf [2]byte
				if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
					return
				}
				n := int(binary.BigEndian.Uint16(lenBuf[:]))
				msg = make([]byte, n)
				if _, err := io.ReadFull(conn, msg); err != nil {
					return
				}
			} else {
				n, err := conn.Read(buf)
				if err != nil {
					return
				}
				msg = append([]byte(nil), buf[:n]...)
			}
			if delay > 0 {
				time.Sleep(delay)
			}
			msg[2] |= 0x80
			if stream {
				out := make([]byte, 2+len(msg))
				binary.BigEndian.PutUint16(out[:2], uint16(len(msg)))
				copy(out[2:], msg)
				if _, err := conn.Write(out); err != nil {
					return
				}
			} else {
				if _, err := conn.Write(msg); err != nil {
					return
				}
			}
		}
	}

	for _, tc := range []struct {
		name     string
		tcpDelay time.Duration
		udpDelay time.Duration
	}{
		{name: "udp_wins_fast", tcpDelay: 25 * time.Millisecond, udpDelay: 0},
		{name: "tcp_wins_fast", tcpDelay: 0, udpDelay: 25 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tcpC, tcpS := net.Pipe()
			udpC, udpS := net.Pipe()
			go serveEcho(tcpS, true, tc.tcpDelay)
			go serveEcho(udpS, false, tc.udpDelay)

			doTcp := &DoTcpOrUdp{
				network:    "tcp",
				ttl:        time.Minute,
				mu:         make([]sync.Mutex, 1),
				dnsManager: make([]atomic.Pointer[DnsManager], 1),
			}
			doTcp.dnsManager[0].Store(NewDnsManager(tcpC, true, "tcp"))
			doUdp := &DoTcpOrUdp{
				network:    "udp",
				ttl:        time.Minute,
				mu:         make([]sync.Mutex, 1),
				dnsManager: make([]atomic.Pointer[DnsManager], 1),
			}
			doUdp.dnsManager[0].Store(NewDnsManager(udpC, false, "udp"))
			defer doTcp.Close()
			defer doUdp.Close()

			fwd := &DoTcpAndUdp{doTcp: doTcp, doUdp: doUdp}

			for range 8 {
				q := pool.GetBuffer(24)
				binary.BigEndian.PutUint16(q[:2], 0x4242)
				copy(q[2:], "0123456789abcdef012345")

				resp, err := fwd.ForwardDNS(q)
				if err != nil {
					pool.PutBuffer(q)
					t.Fatalf("ForwardDNS: %v", err)
				}
				if len(resp) != 24 {
					pool.PutBuffer(q)
					t.Fatalf("resp len = %d, want 24", len(resp))
				}
				// Immediately clobber and return caller buffer; under -race
				// this catches any losing goroutine still touching q.
				for i := range q {
					q[i] = 0xFF
				}
				pool.PutBuffer(q)
			}
			// Let the slower leg finish before closing managers.
			time.Sleep(40 * time.Millisecond)
		})
	}
}

func TestDoTcpAndUdpReturnsLoserRespBufWhenBothSucceedConcurrently(t *testing.T) {
	serveEcho := func(conn net.Conn, stream bool) {
		defer conn.Close()
		buf := make([]byte, 256)
		for {
			var msg []byte
			if stream {
				var lenBuf [2]byte
				if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
					return
				}
				n := int(binary.BigEndian.Uint16(lenBuf[:]))
				msg = make([]byte, n)
				if _, err := io.ReadFull(conn, msg); err != nil {
					return
				}
			} else {
				n, err := conn.Read(buf)
				if err != nil {
					return
				}
				msg = append([]byte(nil), buf[:n]...)
			}
			msg[2] |= 0x80
			if stream {
				out := make([]byte, 2+len(msg))
				binary.BigEndian.PutUint16(out[:2], uint16(len(msg)))
				copy(out[2:], msg)
				if _, err := conn.Write(out); err != nil {
					return
				}
			} else {
				if _, err := conn.Write(msg); err != nil {
					return
				}
			}
		}
	}

	tcpC, tcpS := net.Pipe()
	udpC, udpS := net.Pipe()
	go serveEcho(tcpS, true)
	go serveEcho(udpS, false)

	doTcp := &DoTcpOrUdp{
		network:    "tcp",
		ttl:        time.Minute,
		mu:         make([]sync.Mutex, 1),
		dnsManager: make([]atomic.Pointer[DnsManager], 1),
	}
	doTcp.dnsManager[0].Store(NewDnsManager(tcpC, true, "tcp"))
	doUdp := &DoTcpOrUdp{
		network:    "udp",
		ttl:        time.Minute,
		mu:         make([]sync.Mutex, 1),
		dnsManager: make([]atomic.Pointer[DnsManager], 1),
	}
	doUdp.dnsManager[0].Store(NewDnsManager(udpC, false, "udp"))
	defer doTcp.Close()
	defer doUdp.Close()

	fwd := &DoTcpAndUdp{doTcp: doTcp, doUdp: doUdp}
	q := make([]byte, 24)
	binary.BigEndian.PutUint16(q[:2], 0x5656)
	copy(q[2:], "0123456789abcdef012345")

	for range 64 {
		resp, err := fwd.ForwardDNS(q)
		if err != nil {
			t.Fatalf("ForwardDNS: %v", err)
		}
		if len(resp) != 24 {
			t.Fatalf("resp len = %d, want 24", len(resp))
		}
		if cap(resp) == dnsRespSmallCap {
			putDnsRespBuf(resp)
		}
	}
}

func TestDnsManagerStreamTimeoutLiveness(t *testing.T) {
	makeQuery := func(tag byte) []byte {
		q := make([]byte, 24)
		binary.BigEndian.PutUint16(q[:2], 0x1234)
		q[12] = tag
		return q
	}

	t.Run("healthy_stream_survives_single_slow_query", func(t *testing.T) {
		t.Parallel()
		client, server := net.Pipe()
		defer server.Close()

		go func() {
			var lenBuf [2]byte
			for {
				if _, err := io.ReadFull(server, lenBuf[:]); err != nil {
					return
				}
				n := int(binary.BigEndian.Uint16(lenBuf[:]))
				msg := make([]byte, n)
				if _, err := io.ReadFull(server, msg); err != nil {
					return
				}
				// Drop queries tagged 'S' (slow/lame domain), reply immediately to 'F' (fast).
				if msg[12] == 'S' {
					continue
				}
				msg[2] |= 0x80
				out := make([]byte, 2+n)
				binary.BigEndian.PutUint16(out[:2], uint16(n))
				copy(out[2:], msg)
				if _, err := server.Write(out); err != nil {
					return
				}
			}
		}()

		mgr := NewDnsManager(client, true, "test-healthy")
		defer mgr.Close()

		slowErrCh := make(chan error, 1)
		go func() {
			_, err := mgr.Resolve(context.Background(), makeQuery('S'))
			slowErrCh <- err
		}()

		// While the slow query is waiting, a healthy query receives a response.
		time.Sleep(100 * time.Millisecond)
		if resp, err := mgr.Resolve(context.Background(), makeQuery('F')); err != nil || len(resp) != 24 {
			t.Fatalf("fast Resolve during slow query failed: resp=%d err=%v", len(resp), err)
		}

		if err := <-slowErrCh; !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("slow Resolve err = %v, want context.DeadlineExceeded", err)
		}
		if mgr.IsClosed() {
			t.Fatal("healthy shared TCP DnsManager was closed after a single slow query timed out")
		}
		// Subsequent query still succeeds on the same manager.
		if resp, err := mgr.Resolve(context.Background(), makeQuery('F')); err != nil || len(resp) != 24 {
			t.Fatalf("follow-up Resolve failed: resp=%d err=%v", len(resp), err)
		}
	})

	t.Run("silent_stream_closes_on_idle_timeout", func(t *testing.T) {
		t.Parallel()
		client, server := net.Pipe()
		defer server.Close()

		// Drain writes and never send any response.
		go func() {
			_, _ = io.Copy(io.Discard, server)
		}()

		mgr := NewDnsManager(client, true, "test-silent-idle")
		defer mgr.Close()

		_, err := mgr.Resolve(context.Background(), makeQuery('S'))
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Resolve err = %v, want context.DeadlineExceeded", err)
		}
		if !mgr.IsClosed() {
			t.Fatal("silent TCP DnsManager should close when sole query times out")
		}
	})

	t.Run("silent_stream_closes_after_threshold_with_concurrent_queries", func(t *testing.T) {
		t.Parallel()
		client, server := net.Pipe()
		defer server.Close()

		go func() {
			_, _ = io.Copy(io.Discard, server)
		}()

		mgr := NewDnsManager(client, true, "test-silent-concurrent")
		defer mgr.Close()

		errCh := make(chan error, 3)
		for i := range 3 {
			go func(delay time.Duration) {
				time.Sleep(delay)
				_, err := mgr.Resolve(context.Background(), makeQuery('S'))
				errCh <- err
			}(time.Duration(i) * 80 * time.Millisecond)
		}

		for range 3 {
			err := <-errCh
			if !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, net.ErrClosed) {
				t.Fatalf("unexpected err: %v", err)
			}
		}
		if !mgr.IsClosed() {
			t.Fatal("silent TCP DnsManager should close after consecutive timeouts without any response")
		}
	})
}
