/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	D "github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/pool"
)

type raceStubPacketDialer struct {
	listenFn func(ctx context.Context, addr string) (net.PacketConn, error)
}

func (s *raceStubPacketDialer) Alive() bool       { return true }
func (s *raceStubPacketDialer) Connect() error    { return nil }
func (s *raceStubPacketDialer) Disconnect() error { return nil }
func (s *raceStubPacketDialer) Dial(string, string) (net.Conn, error) {
	return nil, errors.New("unused")
}
func (s *raceStubPacketDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	return nil, errors.New("unused")
}
func (s *raceStubPacketDialer) ListenPacket(ctx context.Context, addr string) (net.PacketConn, error) {
	return s.listenFn(ctx, addr)
}

func newTestRacePacketDialer(t *testing.T, name string, fn func(ctx context.Context, addr string) (net.PacketConn, error)) *dialer.Dialer {
	t.Helper()
	d := dialer.NewDialer(&raceStubPacketDialer{listenFn: fn}, &dialer.GlobalOption{
		CheckOptionsProvider: dialer.NewStaticCheckOptionsProvider(dialer.CheckOptions{
			UdpCheckDns:   []string{"1.1.1.1:53"},
			CheckInterval: time.Hour,
		}),
	}, &dialer.Property{Property: D.Property{Name: name}}, false)
	t.Cleanup(func() { _ = d.Close() })
	return d
}

type mockRacePacketConn struct {
	mu           sync.Mutex
	closed       atomic.Bool
	closedCh     chan struct{}
	closeOnce    sync.Once
	readDeadline time.Time
	dlCh         chan struct{}
	written      [][]byte
	onWrite      func(p []byte, addr net.Addr, count int)
	replyCh      chan mockPacketReply
	fromAddr     net.Addr
}

type mockPacketReply struct {
	data []byte
	from net.Addr
	err  error
}

func newMockRacePacketConn(from net.Addr, onWrite func(p []byte, addr net.Addr, count int)) *mockRacePacketConn {
	return &mockRacePacketConn{
		closedCh: make(chan struct{}),
		dlCh:     make(chan struct{}),
		replyCh:  make(chan mockPacketReply, 16),
		fromAddr: from,
		onWrite:  onWrite,
	}
}

func (c *mockRacePacketConn) sendReply(data []byte, err error) {
	c.replyCh <- mockPacketReply{data: data, from: c.fromAddr, err: err}
}

func (c *mockRacePacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	cp := append([]byte(nil), p...)
	c.mu.Lock()
	c.written = append(c.written, cp)
	cnt := len(c.written)
	c.mu.Unlock()
	if c.onWrite != nil {
		c.onWrite(cp, addr, cnt)
	}
	return len(p), nil
}

func (c *mockRacePacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		c.mu.Lock()
		dl := c.readDeadline
		dlCh := c.dlCh
		c.mu.Unlock()

		var timer *time.Timer
		var timerCh <-chan time.Time
		if !dl.IsZero() {
			rem := time.Until(dl)
			if rem <= 0 {
				return 0, nil, osTimeoutErr{}
			}
			timer = time.NewTimer(rem)
			timerCh = timer.C
		}
		select {
		case rep := <-c.replyCh:
			if timer != nil {
				timer.Stop()
			}
			if rep.err != nil {
				return 0, nil, rep.err
			}
			if len(rep.data) > len(p) {
				return 0, nil, netproxy.DatagramDropped(io.ErrShortBuffer)
			}
			n := copy(p, rep.data)
			return n, rep.from, nil
		case <-c.closedCh:
			if timer != nil {
				timer.Stop()
			}
			return 0, nil, net.ErrClosed
		case <-dlCh:
			if timer != nil {
				timer.Stop()
			}
			continue
		case <-timerCh:
			return 0, nil, osTimeoutErr{}
		}
	}
}

func (c *mockRacePacketConn) Close() error {
	c.closed.Store(true)
	c.closeOnce.Do(func() { close(c.closedCh) })
	return nil
}

func (c *mockRacePacketConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0}
}

func (c *mockRacePacketConn) SetDeadline(t time.Time) error {
	return c.SetReadDeadline(t)
}

func (c *mockRacePacketConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadline = t
	old := c.dlCh
	c.dlCh = make(chan struct{})
	c.mu.Unlock()
	close(old)
	return nil
}

func (c *mockRacePacketConn) SetWriteDeadline(time.Time) error { return nil }

type osTimeoutErr struct{}

func (osTimeoutErr) Error() string   { return "i/o timeout" }
func (osTimeoutErr) Timeout() bool   { return true }
func (osTimeoutErr) Temporary() bool { return true }

func makeDelayedReplyPacketConn(delay time.Duration, reply []byte, from net.Addr, replyErr error) *mockRacePacketConn {
	var pc *mockRacePacketConn
	pc = newMockRacePacketConn(from, func(_ []byte, _ net.Addr, count int) {
		if count != 1 {
			return
		}
		go func() {
			if delay > 0 {
				t := time.NewTimer(delay)
				defer t.Stop()
				select {
				case <-t.C:
				case <-pc.closedCh:
					return
				}
			}
			pc.sendReply(reply, replyErr)
		}()
	})
	return pc
}

func TestDialAndRaceUDP_ZeroDelayPicksFasterFirstReply(t *testing.T) {
	fromSlow := &net.UDPAddr{IP: net.IPv4(1, 1, 1, 1), Port: 443}
	fromFast := &net.UDPAddr{IP: net.IPv4(8, 8, 8, 8), Port: 443}
	var slowPC atomic.Pointer[mockRacePacketConn]
	var slowOnce sync.Once
	slowDialed := make(chan struct{})

	slow := newTestRacePacketDialer(t, "slow", func(context.Context, string) (net.PacketConn, error) {
		pc := makeDelayedReplyPacketConn(250*time.Millisecond, []byte("SLOW"), fromSlow, nil)
		slowPC.Store(pc)
		slowOnce.Do(func() { close(slowDialed) })
		return pc, nil
	})
	fast := newTestRacePacketDialer(t, "fast", func(ctx context.Context, _ string) (net.PacketConn, error) {
		select {
		case <-slowDialed:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		return makeDelayedReplyPacketConn(10*time.Millisecond, []byte("FAST"), fromFast, nil), nil
	})

	dst := netip.MustParseAddrPort("93.184.216.34:443")
	win, err := dialAndRaceUDP(context.Background(), []outbound.RaceCandidate{
		{Dialer: slow},
		{Dialer: fast, Delay: 0},
	}, dst.String(), dst, [][]byte{testQuicStream3})
	if err != nil {
		t.Fatalf("dialAndRaceUDP: %v", err)
	}
	defer func() { pool.PutBuffer(win.firstBuf); _ = win.conn.Close() }()

	if win.dialer != fast {
		t.Fatalf("winner = %s, want fast", win.dialer.Name)
	}
	if string(win.firstBuf[:win.firstN]) != "FAST" {
		t.Fatalf("first reply = %q, want FAST", win.firstBuf[:win.firstN])
	}
	if win.firstFrom != netip.MustParseAddrPort("8.8.8.8:443") {
		t.Fatalf("firstFrom = %v, want 8.8.8.8:443", win.firstFrom)
	}
	if win.rtt <= 0 {
		t.Fatalf("expected positive RTT, got %v", win.rtt)
	}
	waitForCondition(t, time.Second, "losing conn closed immediately", func() bool {
		pc := slowPC.Load()
		return pc != nil && pc.closed.Load()
	})
}

func TestDialAndRaceUDP_HedgeDelayKeepsPrimaryWhenFast(t *testing.T) {
	var backupCalls atomic.Int32
	from := &net.UDPAddr{IP: net.IPv4(1, 1, 1, 1), Port: 443}
	primary := newTestRacePacketDialer(t, "primary", func(context.Context, string) (net.PacketConn, error) {
		return makeDelayedReplyPacketConn(5*time.Millisecond, []byte("PRIMARY"), from, nil), nil
	})
	backup := newTestRacePacketDialer(t, "backup", func(context.Context, string) (net.PacketConn, error) {
		backupCalls.Add(1)
		return makeDelayedReplyPacketConn(0, []byte("BACKUP"), from, nil), nil
	})

	dst := netip.MustParseAddrPort("93.184.216.34:443")
	win, err := dialAndRaceUDP(context.Background(), []outbound.RaceCandidate{
		{Dialer: primary},
		{Dialer: backup, Delay: 200 * time.Millisecond},
	}, dst.String(), dst, [][]byte{testQuicStream3})
	if err != nil {
		t.Fatalf("dialAndRaceUDP: %v", err)
	}
	defer func() { pool.PutBuffer(win.firstBuf); _ = win.conn.Close() }()

	if win.dialer != primary {
		t.Fatalf("winner = %s, want primary", win.dialer.Name)
	}
	if backupCalls.Load() != 0 {
		t.Fatalf("backup called %d times, want 0", backupCalls.Load())
	}
}

func TestDialAndRaceUDP_PerBackupDelayScheduling(t *testing.T) {
	from := &net.UDPAddr{IP: net.IPv4(93, 184, 216, 34), Port: 443}
	dst := netip.MustParseAddrPort("93.184.216.34:443")

	t.Run("primary fast skips delayed backups", func(t *testing.T) {
		var d2Calls, d3Calls atomic.Int32
		d1 := newTestRacePacketDialer(t, "d1", func(context.Context, string) (net.PacketConn, error) {
			return makeDelayedReplyPacketConn(10*time.Millisecond, []byte("D1"), from, nil), nil
		})
		d2 := newTestRacePacketDialer(t, "d2", func(context.Context, string) (net.PacketConn, error) {
			d2Calls.Add(1)
			return makeDelayedReplyPacketConn(0, []byte("D2"), from, nil), nil
		})
		d3 := newTestRacePacketDialer(t, "d3", func(context.Context, string) (net.PacketConn, error) {
			d3Calls.Add(1)
			return makeDelayedReplyPacketConn(0, []byte("D3"), from, nil), nil
		})

		win, err := dialAndRaceUDP(context.Background(), []outbound.RaceCandidate{
			{Dialer: d1, Delay: 5 * time.Second},
			{Dialer: d2, Delay: 200 * time.Millisecond},
			{Dialer: d3, Delay: 200 * time.Millisecond},
		}, dst.String(), dst, [][]byte{testQuicStream3})
		if err != nil {
			t.Fatalf("dialAndRaceUDP: %v", err)
		}
		defer func() { pool.PutBuffer(win.firstBuf); _ = win.conn.Close() }()
		if win.dialer != d1 || d2Calls.Load() != 0 || d3Calls.Load() != 0 {
			t.Fatalf("got winner=%s d2=%d d3=%d, want d1/0/0", win.dialer.Name, d2Calls.Load(), d3Calls.Load())
		}
	})

	t.Run("equal backup delays launch both backups together", func(t *testing.T) {
		var d2Calls atomic.Int32
		var d2Once sync.Once
		d2Dialed := make(chan struct{})
		d1 := newTestRacePacketDialer(t, "d1", func(context.Context, string) (net.PacketConn, error) {
			return makeDelayedReplyPacketConn(600*time.Millisecond, []byte("D1"), from, nil), nil
		})
		d2 := newTestRacePacketDialer(t, "d2", func(context.Context, string) (net.PacketConn, error) {
			d2Calls.Add(1)
			d2Once.Do(func() { close(d2Dialed) })
			return makeDelayedReplyPacketConn(600*time.Millisecond, []byte("D2"), from, nil), nil
		})
		d3 := newTestRacePacketDialer(t, "d3", func(ctx context.Context, _ string) (net.PacketConn, error) {
			select {
			case <-d2Dialed:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			return makeDelayedReplyPacketConn(0, []byte("D3"), from, nil), nil
		})

		start := time.Now()
		win, err := dialAndRaceUDP(context.Background(), []outbound.RaceCandidate{
			{Dialer: d1, Delay: 5 * time.Second},
			{Dialer: d2, Delay: 35 * time.Millisecond},
			{Dialer: d3, Delay: 35 * time.Millisecond},
		}, dst.String(), dst, [][]byte{testQuicStream3})
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("dialAndRaceUDP: %v", err)
		}
		defer func() { pool.PutBuffer(win.firstBuf); _ = win.conn.Close() }()
		if win.dialer != d3 {
			t.Fatalf("winner = %s, want d3", win.dialer.Name)
		}
		if elapsed > 250*time.Millisecond {
			t.Fatalf("expected concurrent launch of d2 and d3 after 35ms, took %v", elapsed)
		}
		if d2Calls.Load() != 1 {
			t.Fatalf("d2Calls = %d, want 1", d2Calls.Load())
		}
	})

	t.Run("mixed backup delays launch 0ms backup immediately regardless of order", func(t *testing.T) {
		var d2Calls atomic.Int32
		d1 := newTestRacePacketDialer(t, "d1", func(context.Context, string) (net.PacketConn, error) {
			return makeDelayedReplyPacketConn(600*time.Millisecond, []byte("D1"), from, nil), nil
		})
		d2 := newTestRacePacketDialer(t, "d2", func(context.Context, string) (net.PacketConn, error) {
			d2Calls.Add(1)
			return makeDelayedReplyPacketConn(0, []byte("D2"), from, nil), nil
		})
		d3 := newTestRacePacketDialer(t, "d3", func(context.Context, string) (net.PacketConn, error) {
			return makeDelayedReplyPacketConn(5*time.Millisecond, []byte("D3"), from, nil), nil
		})

		start := time.Now()
		win, err := dialAndRaceUDP(context.Background(), []outbound.RaceCandidate{
			{Dialer: d1, Delay: 5 * time.Second},
			{Dialer: d2, Delay: 200 * time.Millisecond},
			{Dialer: d3, Delay: 0},
		}, dst.String(), dst, [][]byte{testQuicStream3})
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("dialAndRaceUDP: %v", err)
		}
		defer func() { pool.PutBuffer(win.firstBuf); _ = win.conn.Close() }()
		if win.dialer != d3 {
			t.Fatalf("winner = %s, want d3", win.dialer.Name)
		}
		if elapsed >= 150*time.Millisecond {
			t.Fatalf("expected d3 to launch at 0ms and win immediately, took %v", elapsed)
		}
		if d2Calls.Load() != 0 {
			t.Fatalf("d2 (200ms delay) must not be dialed, got %d calls", d2Calls.Load())
		}
	})

	t.Run("staggered distinct backup delays isolate early backup failure", func(t *testing.T) {
		var d2Calls atomic.Int32
		d1 := newTestRacePacketDialer(t, "d1", func(context.Context, string) (net.PacketConn, error) {
			return makeDelayedReplyPacketConn(600*time.Millisecond, []byte("D1"), from, nil), nil
		})
		d2 := newTestRacePacketDialer(t, "d2", func(context.Context, string) (net.PacketConn, error) {
			d2Calls.Add(1)
			return nil, &net.OpError{Op: "dial", Net: "udp", Err: errors.New("d2 boom")}
		})
		d3 := newTestRacePacketDialer(t, "d3", func(context.Context, string) (net.PacketConn, error) {
			return makeDelayedReplyPacketConn(0, []byte("D3"), from, nil), nil
		})

		start := time.Now()
		win, err := dialAndRaceUDP(context.Background(), []outbound.RaceCandidate{
			{Dialer: d1, Delay: 5 * time.Second},
			{Dialer: d2, Delay: 25 * time.Millisecond},
			{Dialer: d3, Delay: 90 * time.Millisecond},
		}, dst.String(), dst, [][]byte{testQuicStream3})
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("dialAndRaceUDP: %v", err)
		}
		defer func() { pool.PutBuffer(win.firstBuf); _ = win.conn.Close() }()
		if win.dialer != d3 {
			t.Fatalf("winner = %s, want d3", win.dialer.Name)
		}
		if d2Calls.Load() != 1 {
			t.Fatalf("d2Calls = %d, want 1", d2Calls.Load())
		}
		if elapsed < 70*time.Millisecond || elapsed >= 400*time.Millisecond {
			t.Fatalf("expected d3 to launch at ~90ms relative to t=0 (not prematurely on d2 failure), took %v", elapsed)
		}
	})

	t.Run("primary early ListenPacket failure launches all unlaunched backups immediately", func(t *testing.T) {
		var d2Calls atomic.Int32
		var d2Once sync.Once
		d2Dialed := make(chan struct{})
		d1 := newTestRacePacketDialer(t, "d1", func(context.Context, string) (net.PacketConn, error) {
			return nil, &net.OpError{Op: "dial", Net: "udp", Err: errors.New("d1 boom")}
		})
		d2 := newTestRacePacketDialer(t, "d2", func(context.Context, string) (net.PacketConn, error) {
			d2Calls.Add(1)
			d2Once.Do(func() { close(d2Dialed) })
			return makeDelayedReplyPacketConn(600*time.Millisecond, []byte("D2"), from, nil), nil
		})
		d3 := newTestRacePacketDialer(t, "d3", func(ctx context.Context, _ string) (net.PacketConn, error) {
			select {
			case <-d2Dialed:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			return makeDelayedReplyPacketConn(0, []byte("D3"), from, nil), nil
		})

		start := time.Now()
		win, err := dialAndRaceUDP(context.Background(), []outbound.RaceCandidate{
			{Dialer: d1},
			{Dialer: d2, Delay: 5 * time.Second},
			{Dialer: d3, Delay: 6 * time.Second},
		}, dst.String(), dst, [][]byte{testQuicStream3})
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("dialAndRaceUDP: %v", err)
		}
		defer func() { pool.PutBuffer(win.firstBuf); _ = win.conn.Close() }()
		if win.dialer != d3 {
			t.Fatalf("winner = %s, want d3", win.dialer.Name)
		}
		if elapsed > 400*time.Millisecond {
			t.Fatalf("expected immediate 0ms launch of d2 and d3 after d1 failed, took %v", elapsed)
		}
		if d2Calls.Load() != 1 {
			t.Fatalf("d2Calls = %d, want 1", d2Calls.Load())
		}
	})

	t.Run("zero backup delays launch all three immediately", func(t *testing.T) {
		var d1Calls, d2Calls atomic.Int32
		var d1Once, d2Once sync.Once
		d1Dialed := make(chan struct{})
		d2Dialed := make(chan struct{})
		d1 := newTestRacePacketDialer(t, "d1", func(context.Context, string) (net.PacketConn, error) {
			d1Calls.Add(1)
			d1Once.Do(func() { close(d1Dialed) })
			return makeDelayedReplyPacketConn(600*time.Millisecond, []byte("D1"), from, nil), nil
		})
		d2 := newTestRacePacketDialer(t, "d2", func(context.Context, string) (net.PacketConn, error) {
			d2Calls.Add(1)
			d2Once.Do(func() { close(d2Dialed) })
			return makeDelayedReplyPacketConn(600*time.Millisecond, []byte("D2"), from, nil), nil
		})
		d3 := newTestRacePacketDialer(t, "d3", func(ctx context.Context, _ string) (net.PacketConn, error) {
			select {
			case <-d1Dialed:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			select {
			case <-d2Dialed:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			return makeDelayedReplyPacketConn(0, []byte("D3"), from, nil), nil
		})

		win, err := dialAndRaceUDP(context.Background(), []outbound.RaceCandidate{
			{Dialer: d1, Delay: 5 * time.Second},
			{Dialer: d2, Delay: 0},
			{Dialer: d3, Delay: 0},
		}, dst.String(), dst, [][]byte{testQuicStream3})
		if err != nil {
			t.Fatalf("dialAndRaceUDP: %v", err)
		}
		defer func() { pool.PutBuffer(win.firstBuf); _ = win.conn.Close() }()
		if win.dialer != d3 {
			t.Fatalf("winner = %s, want d3", win.dialer.Name)
		}
		if d1Calls.Load() != 1 || d2Calls.Load() != 1 {
			t.Fatalf("got d1Calls=%d d2Calls=%d, want 1/1", d1Calls.Load(), d2Calls.Load())
		}
	})
}

func TestDialAndRaceUDP_MultiPacketInitialSendsAllFragments(t *testing.T) {
	frag1 := append([]byte(nil), testQuicStream2_1...)
	frag2 := append([]byte(nil), testQuicStream2_2...)
	cloned, total := cloneRaceDatagrams([][]byte{frag1}, frag2)
	if total != int64(len(frag1)+len(frag2)) {
		t.Fatalf("total = %d, want %d", total, len(frag1)+len(frag2))
	}
	// Mutate caller buffers to confirm cloneRaceDatagrams isolated the copies.
	frag1[0] ^= 0xff
	frag2[0] ^= 0xff

	var received [][]byte
	var mu sync.Mutex
	from := &net.UDPAddr{IP: net.IPv4(1, 1, 1, 1), Port: 443}
	d1 := newTestRacePacketDialer(t, "d1", func(context.Context, string) (net.PacketConn, error) {
		var pc *mockRacePacketConn
		pc = newMockRacePacketConn(from, func(p []byte, _ net.Addr, count int) {
			mu.Lock()
			received = append(received, p)
			mu.Unlock()
			if count == 2 {
				pc.sendReply([]byte("SERVER_HELLO"), nil)
			}
		})
		return pc, nil
	})
	dst := netip.MustParseAddrPort("93.184.216.34:443")
	win, err := dialAndRaceUDP(context.Background(), []outbound.RaceCandidate{{Dialer: d1}}, dst.String(), dst, cloned)
	if err != nil {
		t.Fatalf("dialAndRaceUDP: %v", err)
	}
	defer func() { pool.PutBuffer(win.firstBuf); _ = win.conn.Close() }()

	mu.Lock()
	defer mu.Unlock()
	if len(received) != 2 || !bytes.Equal(received[0], testQuicStream2_1) || !bytes.Equal(received[1], testQuicStream2_2) {
		t.Fatalf("fragments mismatch: got %d packets", len(received))
	}
}

func TestDialAndRaceUDP_ShortBufferGrowsAndWins(t *testing.T) {
	largeReply := bytes.Repeat([]byte{0xab}, udpRaceFirstReadBufSize+512)
	from := &net.UDPAddr{IP: net.IPv4(1, 1, 1, 1), Port: 443}
	d1 := newTestRacePacketDialer(t, "d1", func(context.Context, string) (net.PacketConn, error) {
		var pc *mockRacePacketConn
		pc = newMockRacePacketConn(from, func(_ []byte, _ net.Addr, count int) {
			if count == 1 {
				// First reply exceeds 4096B and is dropped (ErrShortBuffer), growing the
				// race read buffer to 8192B; second reply fits and wins the race.
				pc.sendReply(largeReply, nil)
				pc.sendReply(largeReply, nil)
			}
		})
		return pc, nil
	})
	dst := netip.MustParseAddrPort("93.184.216.34:443")
	win, err := dialAndRaceUDP(context.Background(), []outbound.RaceCandidate{{Dialer: d1}}, dst.String(), dst, [][]byte{testQuicStream3})
	if err != nil {
		t.Fatalf("dialAndRaceUDP: %v", err)
	}
	defer func() { pool.PutBuffer(win.firstBuf); _ = win.conn.Close() }()

	if win.firstN != len(largeReply) || !bytes.Equal(win.firstBuf[:win.firstN], largeReply) {
		t.Fatalf("got len=%d, want %d", win.firstN, len(largeReply))
	}
}

func TestDialAndRaceUDP_AllFailReturnsPrimaryError(t *testing.T) {
	errPrimary := errors.New("primary boom")
	errBackup := errors.New("backup boom")
	d1 := newTestRacePacketDialer(t, "primary", func(context.Context, string) (net.PacketConn, error) {
		return nil, errPrimary
	})
	d2 := newTestRacePacketDialer(t, "backup", func(context.Context, string) (net.PacketConn, error) {
		return nil, errBackup
	})
	dst := netip.MustParseAddrPort("93.184.216.34:443")
	if _, err := dialAndRaceUDP(context.Background(), []outbound.RaceCandidate{{Dialer: d1}, {Dialer: d2}}, dst.String(), dst, [][]byte{testQuicStream3}); !errors.Is(err, errPrimary) {
		t.Fatalf("err = %v, want %v", err, errPrimary)
	}

	// Fast backup error must not mask primary timeout.
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	dSlow := newTestRacePacketDialer(t, "slow-primary", func(ctx context.Context, _ string) (net.PacketConn, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	})
	if _, err := dialAndRaceUDP(ctx, []outbound.RaceCandidate{{Dialer: dSlow}, {Dialer: d2}}, dst.String(), dst, [][]byte{testQuicStream3}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want context.DeadlineExceeded", err)
	}
}

func seedLoopbackAnyfrom(t *testing.T, afPool *AnyfromPool, dst netip.AddrPort) {
	t.Helper()
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	af := &Anyfrom{UDPConn: pc, ttl: time.Minute, refCount: 2}
	s := afPool.shardFor(dst)
	s.mu.Lock()
	s.pool[dst] = af
	s.mu.Unlock()
}

func readUDPWithTimeout(t *testing.T, c *net.UDPConn, timeout time.Duration) []byte {
	t.Helper()
	buf := make([]byte, 4096)
	_ = c.SetReadDeadline(time.Now().Add(timeout))
	n, _, err := c.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("ReadFromUDP: %v", err)
	}
	return buf[:n]
}

func TestCreateUdpEndpoint_QuicRaceOnUdpSniffPortsAndFallback(t *testing.T) {
	common.InitMetrics()
	prevPool := getDefaultAnyfromPool()
	afPool := NewAnyfromPool()
	setDefaultAnyfromPool(afPool)
	t.Cleanup(func() { setDefaultAnyfromPool(prevPool) })

	newFixture := func(t *testing.T, dstPort uint16, udpSniffPorts []uint16, primaryFn, backupFn func(context.Context, string) (net.PacketConn, error), delay time.Duration) (*ControlPlane, *net.UDPConn, netip.AddrPort, netip.AddrPort, *dialer.Dialer, *dialer.Dialer) {
		t.Helper()
		client, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatalf("ListenUDP client: %v", err)
		}
		t.Cleanup(func() { _ = client.Close() })
		src := client.LocalAddr().(*net.UDPAddr).AddrPort()
		dst := netip.AddrPortFrom(netip.MustParseAddr("198.51.100.10"), dstPort)
		seedLoopbackAnyfrom(t, afPool, dst)

		d1 := newTestRacePacketDialer(t, "primary", primaryFn)
		d2 := newTestRacePacketDialer(t, "backup", backupFn)
		grp := outbound.NewDialerGroup(
			&dialer.GlobalOption{CheckOptionsProvider: dialer.NewStaticCheckOptionsProvider(dialer.CheckOptions{UdpCheckDns: []string{"1.1.1.1:53"}, CheckInterval: time.Hour})},
			"proxy",
			[]*dialer.Dialer{d1, d2},
			[]*dialer.Annotation{
				{RaceTag: "q", RaceDelay: 0, HasRaceDelay: true, Priority: 2},
				{RaceTag: "q", RaceDelay: delay, HasRaceDelay: true, Priority: 1},
			},
			dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed, FixedIndex: 0},
			func(bool, *common.NetworkType) {},
		)
		directGrp := &outbound.DialerGroup{Name: consts.OutboundDirect.String()}
		blockGrp := &outbound.DialerGroup{Name: consts.OutboundBlock.String()}
		cp := &ControlPlane{
			runtimeStore: &runtimeConfigStore{},
		}
		cp.runtimeStore.store(&globalRuntime{udpSniffPorts: udpSniffPorts})
		cp.outbounds.Store(&outboundTable{groups: []*outbound.DialerGroup{directGrp, blockGrp, grp}})
		cp.routingMatcher.Store(buildExplainMatcher(t, "routing { fallback: proxy }\n"))

		t.Cleanup(func() {
			ueKey := UdpEndpointKey{Src: src, Dst: dst}
			_ = DefaultUdpEndpointPool.Remove(ueKey)
			_ = d1.Close()
			_ = d2.Close()
		})
		return cp, client, src, dst, d1, d2
	}

	t.Run("port 443 single-packet QUIC Initial races and preserves reply order", func(t *testing.T) {
		var winnerWrites atomic.Int32
		var primaryCalls atomic.Int32
		var primaryOnce sync.Once
		primaryDialed := make(chan struct{})
		from := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 10), Port: 443}
		cp, client, src, dst, _, d2 := newFixture(t, 443, []uint16{443},
			func(context.Context, string) (net.PacketConn, error) {
				primaryCalls.Add(1)
				primaryOnce.Do(func() { close(primaryDialed) })
				return makeDelayedReplyPacketConn(400*time.Millisecond, []byte("SLOW"), from, nil), nil
			},
			func(ctx context.Context, _ string) (net.PacketConn, error) {
				select {
				case <-primaryDialed:
				case <-ctx.Done():
					return nil, ctx.Err()
				}
				var pc *mockRacePacketConn
				pc = newMockRacePacketConn(from, func(_ []byte, _ net.Addr, count int) {
					winnerWrites.Add(1)
					if count == 1 {
						pc.sendReply([]byte("REPLY-1"), nil)
						pc.sendReply([]byte("REPLY-2"), nil)
					}
				})
				return pc, nil
			},
			0,
		)

		if err := cp.handlePkt(testQuicStream3, src, dst); err != nil {
			t.Fatalf("handlePkt: %v", err)
		}
		r1 := readUDPWithTimeout(t, client, time.Second)
		r2 := readUDPWithTimeout(t, client, time.Second)
		if string(r1) != "REPLY-1" || string(r2) != "REPLY-2" {
			t.Fatalf("replies = [%q, %q], want [REPLY-1, REPLY-2]", r1, r2)
		}
		if winnerWrites.Load() != 1 || primaryCalls.Load() != 1 {
			t.Fatalf("winnerWrites=%d primaryCalls=%d, want 1/1 (no duplicate WriteTo)", winnerWrites.Load(), primaryCalls.Load())
		}
		ue, ok := DefaultUdpEndpointPool.Get(UdpEndpointKey{Src: src, Dst: dst})
		if !ok || ue.dialer != d2 || ue.connEntry.dialerName != "backup" || ue.sniffedDomain == "" {
			t.Fatalf("expected backup endpoint with sniffed domain, ok=%v dialer=%v domain=%q", ok, ue.dialer, ue.sniffedDomain)
		}
		if ue.connEntry.rttMS.Load() < 1 {
			t.Fatalf("expected rttMS >= 1, got %d", ue.connEntry.rttMS.Load())
		}
		if got := cp.outbounds.Load().groups[2].LastConnRTT(time.Minute); got != ue.connEntry.rttMS.Load() {
			t.Fatalf("outbound LastConnRTT = %d, want %d", got, ue.connEntry.rttMS.Load())
		}
		if ue.connEntry.Up.Load() != int64(len(testQuicStream3)) {
			t.Fatalf("Up = %d, want %d", ue.connEntry.Up.Load(), len(testQuicStream3))
		}
		wantDown := int64(len("REPLY-1") + len("REPLY-2"))
		waitForCondition(t, time.Second, "Down counts both replies", func() bool {
			return ue.connEntry.Down.Load() == wantDown
		})
	})

	t.Run("port 443 multi-packet QUIC Initial sniffs SNI and races both fragments", func(t *testing.T) {
		var mu sync.Mutex
		var backupPkts [][]byte
		from := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 10), Port: 443}
		cp, client, src, dst, _, d2 := newFixture(t, 443, []uint16{443},
			func(context.Context, string) (net.PacketConn, error) {
				return makeDelayedReplyPacketConn(400*time.Millisecond, []byte("SLOW"), from, nil), nil
			},
			func(context.Context, string) (net.PacketConn, error) {
				var pc *mockRacePacketConn
				pc = newMockRacePacketConn(from, func(p []byte, _ net.Addr, count int) {
					mu.Lock()
					backupPkts = append(backupPkts, p)
					mu.Unlock()
					if count == 2 {
						pc.sendReply([]byte("SNI-WIN"), nil)
					}
				})
				return pc, nil
			},
			0,
		)

		if err := cp.handlePkt(testQuicStream2_1, src, dst); err != nil {
			t.Fatalf("handlePkt frag1: %v", err)
		}
		if err := cp.handlePkt(testQuicStream2_2, src, dst); err != nil {
			t.Fatalf("handlePkt frag2: %v", err)
		}
		rep := readUDPWithTimeout(t, client, time.Second)
		if string(rep) != "SNI-WIN" {
			t.Fatalf("reply = %q, want SNI-WIN", rep)
		}
		ue, ok := DefaultUdpEndpointPool.Get(UdpEndpointKey{Src: src, Dst: dst})
		if !ok || ue.dialer != d2 || ue.sniffedDomain == "" {
			t.Fatalf("expected backup with sniffed domain, ok=%v dialer=%v domain=%q", ok, ue.dialer, ue.sniffedDomain)
		}
		mu.Lock()
		defer mu.Unlock()
		if len(backupPkts) != 2 || !bytes.Equal(backupPkts[0], testQuicStream2_1) || !bytes.Equal(backupPkts[1], testQuicStream2_2) {
			t.Fatalf("backup received %d packets, want [QuicStream2_1, QuicStream2_2]", len(backupPkts))
		}
	})

	t.Run("custom udp_sniff_ports enables racing on port 8443", func(t *testing.T) {
		from := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 10), Port: 8443}
		cp, client, src, dst, _, d2 := newFixture(t, 8443, []uint16{443, 8443},
			func(context.Context, string) (net.PacketConn, error) {
				return makeDelayedReplyPacketConn(400*time.Millisecond, []byte("SLOW"), from, nil), nil
			},
			func(context.Context, string) (net.PacketConn, error) {
				return makeDelayedReplyPacketConn(5*time.Millisecond, []byte("CUSTOM-WIN"), from, nil), nil
			},
			0,
		)
		if err := cp.handlePkt(testQuicStream3, src, dst); err != nil {
			t.Fatalf("handlePkt: %v", err)
		}
		if rep := readUDPWithTimeout(t, client, time.Second); string(rep) != "CUSTOM-WIN" {
			t.Fatalf("reply = %q, want CUSTOM-WIN", rep)
		}
		ue, ok := DefaultUdpEndpointPool.Get(UdpEndpointKey{Src: src, Dst: dst})
		if !ok || ue.dialer != d2 {
			t.Fatalf("expected backup endpoint, ok=%v dialer=%v", ok, ue.dialer)
		}
	})

	t.Run("port outside udp_sniff_ports skips racing", func(t *testing.T) {
		var backupCalls atomic.Int32
		from := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 10), Port: 8443}
		cp, _, src, dst, d1, _ := newFixture(t, 8443, []uint16{443},
			func(context.Context, string) (net.PacketConn, error) {
				return newMockRacePacketConn(from, nil), nil
			},
			func(context.Context, string) (net.PacketConn, error) {
				backupCalls.Add(1)
				return newMockRacePacketConn(from, nil), nil
			},
			0,
		)
		if err := cp.handlePkt(testQuicStream3, src, dst); err != nil {
			t.Fatalf("handlePkt: %v", err)
		}
		if backupCalls.Load() != 0 {
			t.Fatalf("port outside udp_sniff_ports must NOT race, backupCalls=%d", backupCalls.Load())
		}
		ue, ok := DefaultUdpEndpointPool.Get(UdpEndpointKey{Src: src, Dst: dst})
		if !ok || ue.dialer != d1 {
			t.Fatalf("expected primary endpoint, ok=%v", ok)
		}
	})

	t.Run("port 443 coalesced Initial+0-RTT falls back to primary", func(t *testing.T) {
		var backupCalls atomic.Int32
		from := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 10), Port: 443}
		v1ZeroRTT := append([]byte{0xd3, 0, 0, 0, 1, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0, 24}, make([]byte, 24)...)
		trimmed := bytes.TrimRight(testQuicStream3, "\x00")
		coalesced := append(append([]byte(nil), trimmed...), v1ZeroRTT...)
		cp, _, src, dst, d1, _ := newFixture(t, 443, []uint16{443},
			func(context.Context, string) (net.PacketConn, error) {
				return newMockRacePacketConn(from, nil), nil
			},
			func(context.Context, string) (net.PacketConn, error) {
				backupCalls.Add(1)
				return newMockRacePacketConn(from, nil), nil
			},
			0,
		)
		if err := cp.handlePkt(coalesced, src, dst); err != nil {
			t.Fatalf("handlePkt: %v", err)
		}
		if backupCalls.Load() != 0 {
			t.Fatalf("coalesced 0-RTT must NOT race, backupCalls=%d", backupCalls.Load())
		}
		ue, ok := DefaultUdpEndpointPool.Get(UdpEndpointKey{Src: src, Dst: dst})
		if !ok || ue.dialer != d1 || ue.sniffedDomain == "" {
			t.Fatalf("expected primary endpoint with SNI sniffed, ok=%v domain=%q", ok, ue.sniffedDomain)
		}
	})

	t.Run("port 443 multi-packet fallback flushes frag1 then frag2 to primary", func(t *testing.T) {
		var mu sync.Mutex
		var primaryPkts [][]byte
		var backupCalls atomic.Int32
		from := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 10), Port: 443}
		cp, _, src, dst, d1, _ := newFixture(t, 443, []uint16{443},
			func(context.Context, string) (net.PacketConn, error) {
				return newMockRacePacketConn(from, func(p []byte, _ net.Addr, _ int) {
					mu.Lock()
					primaryPkts = append(primaryPkts, p)
					mu.Unlock()
				}), nil
			},
			func(context.Context, string) (net.PacketConn, error) {
				backupCalls.Add(1)
				return newMockRacePacketConn(from, nil), nil
			},
			0,
		)
		v1ZeroRTT := append([]byte{0xd3, 0, 0, 0, 1, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0, 24}, make([]byte, 24)...)
		frag2WithZeroRTT := append(append([]byte(nil), testQuicStream2_2...), v1ZeroRTT...)

		if err := cp.handlePkt(testQuicStream2_1, src, dst); err != nil {
			t.Fatalf("handlePkt frag1: %v", err)
		}
		if err := cp.handlePkt(frag2WithZeroRTT, src, dst); err != nil {
			t.Fatalf("handlePkt frag2: %v", err)
		}
		if backupCalls.Load() != 0 {
			t.Fatalf("fallback must NOT dial backup, got %d calls", backupCalls.Load())
		}
		ue, ok := DefaultUdpEndpointPool.Get(UdpEndpointKey{Src: src, Dst: dst})
		if !ok || ue.dialer != d1 {
			t.Fatalf("expected primary endpoint, ok=%v", ok)
		}
		mu.Lock()
		defer mu.Unlock()
		if len(primaryPkts) != 2 || !bytes.Equal(primaryPkts[0], testQuicStream2_1) || !bytes.Equal(primaryPkts[1], frag2WithZeroRTT) {
			t.Fatalf("primary received %d packets, want [frag1, frag2WithZeroRTT]", len(primaryPkts))
		}
	})

	t.Run("port 443 non-QUIC UDP falls back to primary", func(t *testing.T) {
		var backupCalls atomic.Int32
		from := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 10), Port: 443}
		cp, _, src, dst, d1, _ := newFixture(t, 443, []uint16{443},
			func(context.Context, string) (net.PacketConn, error) {
				return newMockRacePacketConn(from, nil), nil
			},
			func(context.Context, string) (net.PacketConn, error) {
				backupCalls.Add(1)
				return newMockRacePacketConn(from, nil), nil
			},
			0,
		)
		if err := cp.handlePkt([]byte("hello-udp-game-packet"), src, dst); err != nil {
			t.Fatalf("handlePkt: %v", err)
		}
		if backupCalls.Load() != 0 {
			t.Fatalf("non-QUIC UDP must NOT race, backupCalls=%d", backupCalls.Load())
		}
		ue, ok := DefaultUdpEndpointPool.Get(UdpEndpointKey{Src: src, Dst: dst})
		if !ok || ue.dialer != d1 {
			t.Fatalf("expected primary endpoint, ok=%v", ok)
		}
	})
}

func dialerCheckNotified(t *testing.T, d *dialer.Dialer) int {
	t.Helper()
	f := reflect.ValueOf(d).Elem().FieldByName("checkCh")
	if !f.IsValid() {
		t.Fatal("checkCh field not found on Dialer")
	}
	return f.Len()
}

func TestDialAndRaceUDP_ReportUnavailableParity(t *testing.T) {
	newNeedAliveDialer := func(name string, fn func(context.Context, string) (net.PacketConn, error)) *dialer.Dialer {
		return dialer.NewDialer(&raceStubPacketDialer{listenFn: fn}, &dialer.GlobalOption{
			CheckOptionsProvider: dialer.NewStaticCheckOptionsProvider(dialer.CheckOptions{
				UdpCheckDns:   []string{"1.1.1.1:53"},
				CheckInterval: time.Hour,
			}),
		}, &dialer.Property{Property: D.Property{Name: name}}, true)
	}
	from := &net.UDPAddr{IP: net.IPv4(1, 1, 1, 1), Port: 443}
	dst := netip.MustParseAddrPort("93.184.216.34:443")
	netErr := &net.OpError{Op: "dial", Net: "udp", Err: errors.New("connection refused")}

	t.Run("primary rescued by backup reports primary once and never backup", func(t *testing.T) {
		var b2Once sync.Once
		b2Failed := make(chan struct{})
		d1 := newNeedAliveDialer("p1", func(context.Context, string) (net.PacketConn, error) {
			return nil, netErr
		})
		d2 := newNeedAliveDialer("b2", func(context.Context, string) (net.PacketConn, error) {
			b2Once.Do(func() { close(b2Failed) })
			return nil, netErr
		})
		d3 := newNeedAliveDialer("b3", func(ctx context.Context, _ string) (net.PacketConn, error) {
			select {
			case <-b2Failed:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			return makeDelayedReplyPacketConn(0, []byte("OK"), from, nil), nil
		})
		defer func() { _ = d1.Close(); _ = d2.Close(); _ = d3.Close() }()

		// Non-zero backup delay guarantees d1 fails and triggers 0ms backup launch
		// before d2/d3 run, removing any select-order flakiness.
		win, err := dialAndRaceUDP(context.Background(), []outbound.RaceCandidate{
			{Dialer: d1},
			{Dialer: d2, Delay: 5 * time.Second},
			{Dialer: d3, Delay: 5 * time.Second},
		}, dst.String(), dst, [][]byte{testQuicStream3})
		if err != nil {
			t.Fatalf("dialAndRaceUDP: %v", err)
		}
		pool.PutBuffer(win.firstBuf)
		_ = win.conn.Close()

		if got := dialerCheckNotified(t, d1); got != 1 {
			t.Fatalf("primary checkCh len = %d, want 1", got)
		}
		if got := dialerCheckNotified(t, d2); got != 0 {
			t.Fatalf("failed backup checkCh len = %d, want 0 (backups never demote)", got)
		}
		if got := dialerCheckNotified(t, d3); got != 0 {
			t.Fatalf("winning backup checkCh len = %d, want 0", got)
		}
	})

	t.Run("all fail defers primary ReportUnavailable to caller without double reporting", func(t *testing.T) {
		d1 := newNeedAliveDialer("p1", func(context.Context, string) (net.PacketConn, error) {
			return nil, netErr
		})
		d2 := newNeedAliveDialer("b2", func(context.Context, string) (net.PacketConn, error) {
			return nil, netErr
		})
		defer func() { _ = d1.Close(); _ = d2.Close() }()

		if _, err := dialAndRaceUDP(context.Background(), []outbound.RaceCandidate{{Dialer: d1}, {Dialer: d2}}, dst.String(), dst, [][]byte{testQuicStream3}); !errors.Is(err, netErr) {
			t.Fatalf("err = %v, want %v", err, netErr)
		}
		if got := dialerCheckNotified(t, d1); got != 0 {
			t.Fatalf("all-fail primary checkCh len = %d, want 0 (caller reportRelayOrDialError reports once)", got)
		}
		if got := dialerCheckNotified(t, d2); got != 0 {
			t.Fatalf("all-fail backup checkCh len = %d, want 0", got)
		}
	})
}
