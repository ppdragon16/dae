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

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/dae/component/sniffing"
	D "github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/pool"
)

type raceStubDialer struct {
	dialFn func(ctx context.Context, network, addr string) (net.Conn, error)
}

func (s *raceStubDialer) Alive() bool       { return true }
func (s *raceStubDialer) Connect() error    { return nil }
func (s *raceStubDialer) Disconnect() error { return nil }
func (s *raceStubDialer) Dial(network, addr string) (net.Conn, error) {
	return s.DialContext(context.Background(), network, addr)
}
func (s *raceStubDialer) ListenPacket(context.Context, string) (net.PacketConn, error) {
	return nil, errors.New("unsupported")
}
func (s *raceStubDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return s.dialFn(ctx, network, addr)
}

func newTestRaceDialer(name string, dialFn func(ctx context.Context, network, addr string) (net.Conn, error)) *dialer.Dialer {
	opt := &dialer.GlobalOption{
		CheckOptionsProvider: dialer.NewStaticCheckOptionsProvider(dialer.CheckOptions{CheckInterval: time.Hour}),
	}
	return dialer.NewDialer(&raceStubDialer{dialFn: dialFn}, opt, &dialer.Property{Property: D.Property{Name: name}}, false)
}

func makeSampleClientHello(sni string) []byte {
	var exts []byte
	if sni != "" {
		sniList := make([]byte, 3+len(sni))
		binary.BigEndian.PutUint16(sniList[1:3], uint16(len(sni)))
		copy(sniList[3:], sni)
		extData := make([]byte, 2+len(sniList))
		binary.BigEndian.PutUint16(extData[0:2], uint16(len(sniList)))
		copy(extData[2:], sniList)
		ext := make([]byte, 4+len(extData))
		binary.BigEndian.PutUint16(ext[2:4], uint16(len(extData)))
		copy(ext[4:], extData)
		exts = append(exts, ext...)
	}
	body := make([]byte, 0, 43+len(exts))
	body = append(body, 0x03, 0x03)
	body = append(body, make([]byte, 32)...)
	body = append(body, 0x00, 0x00, 0x02, 0x13, 0x01, 0x01, 0x00)
	body = binary.BigEndian.AppendUint16(body, uint16(len(exts)))
	body = append(body, exts...)
	hs := make([]byte, 4+len(body))
	hs[0] = sniffing.HandShakeType_Hello
	hs[1] = byte(len(body) >> 16)
	hs[2] = byte(len(body) >> 8)
	hs[3] = byte(len(body))
	copy(hs[4:], body)
	rec := make([]byte, 5+len(hs))
	rec[0] = sniffing.ContentType_HandShake
	rec[1] = 0x03
	rec[2] = 0x01
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(hs)))
	copy(rec[5:], hs)
	return rec
}

// makeZeroRTTPeer simulates a 0-RTT multiplexed proxy (like TUIC / Hysteria2 fast_open):
// DialContext returns immediately (0ms), while the server responds after respDelay.
func makeZeroRTTPeer(respDelay time.Duration, resp []byte, closedCh chan struct{}) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, _, _ string) (net.Conn, error) {
		client, server := net.Pipe()
		go func() {
			defer func() {
				_ = server.Close()
				if closedCh != nil {
					select {
					case <-closedCh:
					default:
						close(closedCh)
					}
				}
			}()
			buf := make([]byte, 2048)
			if _, err := server.Read(buf); err != nil {
				return
			}
			if respDelay > 0 {
				t := time.NewTimer(respDelay)
				defer t.Stop()
				select {
				case <-t.C:
				case <-ctx.Done():
					return
				}
			}
			if len(resp) > 0 {
				_, _ = server.Write(resp)
			}
			// Keep server side alive until client closes (or return EOF if resp empty).
			if len(resp) > 0 {
				_, _ = io.Copy(io.Discard, server)
			}
		}()
		return client, nil
	}
}

func TestDialAndRaceTLS_ZeroRTTZeroDelayPicksFasterFirstByte(t *testing.T) {
	hello := makeSampleClientHello("example.com")
	primaryClosed := make(chan struct{})
	primary := newTestRaceDialer("tuic-slow", makeZeroRTTPeer(250*time.Millisecond, []byte("SLOW_HELLO"), primaryClosed))
	backup := newTestRaceDialer("tuic-fast", makeZeroRTTPeer(10*time.Millisecond, []byte("FAST_HELLO"), nil))

	win, err := dialAndRaceTLS(context.Background(), []outbound.RaceCandidate{
		{Dialer: primary},
		{Dialer: backup, Delay: 0},
	}, "example.com:443", hello)
	if err != nil {
		t.Fatalf("dialAndRaceTLS: %v", err)
	}
	defer func() {
		pool.PutBuffer(win.firstBuf)
		_ = win.conn.Close()
	}()

	if win.dialer != backup {
		t.Fatalf("winner = %s, want tuic-fast", win.dialer.Name)
	}
	if got := string(win.firstBuf[:win.firstN]); got != "FAST_HELLO" {
		t.Fatalf("first response = %q, want FAST_HELLO", got)
	}

	// Losing primary connection must be closed promptly after backup wins.
	select {
	case <-primaryClosed:
	case <-time.After(200 * time.Millisecond):
		t.Fatal("losing primary connection was not closed promptly")
	}
}

func TestDialAndRaceTLS_HedgeDelayKeepsPrimaryWhenFast(t *testing.T) {
	hello := makeSampleClientHello("example.com")
	var backupCalls atomic.Int32
	primary := newTestRaceDialer("primary", makeZeroRTTPeer(10*time.Millisecond, []byte("PRIMARY_OK"), nil))
	backup := newTestRaceDialer("backup", func(ctx context.Context, n, a string) (net.Conn, error) {
		backupCalls.Add(1)
		return makeZeroRTTPeer(5*time.Millisecond, []byte("BACKUP_OK"), nil)(ctx, n, a)
	})

	win, err := dialAndRaceTLS(context.Background(), []outbound.RaceCandidate{
		{Dialer: primary},
		{Dialer: backup, Delay: 200 * time.Millisecond},
	}, "example.com:443", hello)
	if err != nil {
		t.Fatalf("dialAndRaceTLS: %v", err)
	}
	defer func() {
		pool.PutBuffer(win.firstBuf)
		_ = win.conn.Close()
	}()

	if win.dialer != primary {
		t.Fatalf("winner = %s, want primary", win.dialer.Name)
	}
	if backupCalls.Load() != 0 {
		t.Fatalf("backup was dialed %d times, want 0 when primary won within hedge delay", backupCalls.Load())
	}
}

func TestDialAndRaceTLS_HedgeDelayFiresBackupWhenPrimarySlow(t *testing.T) {
	hello := makeSampleClientHello("example.com")
	primaryClosed := make(chan struct{})
	primary := newTestRaceDialer("primary-slow", makeZeroRTTPeer(400*time.Millisecond, []byte("SLOW"), primaryClosed))
	backup := newTestRaceDialer("backup-fast", makeZeroRTTPeer(10*time.Millisecond, []byte("FAST"), nil))

	start := time.Now()
	win, err := dialAndRaceTLS(context.Background(), []outbound.RaceCandidate{
		{Dialer: primary},
		{Dialer: backup, Delay: 40 * time.Millisecond},
	}, "example.com:443", hello)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("dialAndRaceTLS: %v", err)
	}
	defer func() {
		pool.PutBuffer(win.firstBuf)
		_ = win.conn.Close()
	}()

	if win.dialer != backup {
		t.Fatalf("winner = %s, want backup-fast", win.dialer.Name)
	}
	if elapsed > 250*time.Millisecond {
		t.Fatalf("hedged dial took %v, expected < 250ms", elapsed)
	}
	select {
	case <-primaryClosed:
	case <-time.After(200 * time.Millisecond):
		t.Fatal("losing primary was not closed promptly")
	}
}

func TestDialAndRaceTLS_FastFailoverOnPrimaryEmptyEOF(t *testing.T) {
	hello := makeSampleClientHello("example.com")
	// Primary's DialContext succeeds immediately (like TUIC/Hy2), but upstream
	// immediately closes the stream with 0 bytes (target unreachable / refused).
	primary := newTestRaceDialer("primary-eof", makeZeroRTTPeer(0, nil, nil))
	backup := newTestRaceDialer("backup-ok", makeZeroRTTPeer(10*time.Millisecond, []byte("RECOVERED"), nil))

	start := time.Now()
	win, err := dialAndRaceTLS(context.Background(), []outbound.RaceCandidate{
		{Dialer: primary},
		{Dialer: backup, Delay: 500 * time.Millisecond},
	}, "example.com:443", hello)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("dialAndRaceTLS: %v", err)
	}
	defer func() {
		pool.PutBuffer(win.firstBuf)
		_ = win.conn.Close()
	}()

	if win.dialer != backup {
		t.Fatalf("winner = %s, want backup-ok", win.dialer.Name)
	}
	if elapsed > 200*time.Millisecond {
		t.Fatalf("expected immediate 0ms failover on primary EOF, took %v", elapsed)
	}
}

func TestDialAndRaceTLS_AllFailReturnsError(t *testing.T) {
	hello := makeSampleClientHello("example.com")
	errA := errors.New("dial A failed")
	errB := errors.New("dial B failed")
	dA := newTestRaceDialer("a", func(context.Context, string, string) (net.Conn, error) { return nil, errA })
	dB := newTestRaceDialer("b", func(context.Context, string, string) (net.Conn, error) { return nil, errB })

	win, err := dialAndRaceTLS(context.Background(), []outbound.RaceCandidate{
		{Dialer: dA},
		{Dialer: dB, Delay: 50 * time.Millisecond},
	}, "example.com:443", hello)
	if win.conn != nil || !errors.Is(err, errA) {
		t.Fatalf("got (%v, %v), want (nil, %v)", win, err, errA)
	}
}

func TestDialAndRaceTLS_PrimaryTimeoutNotAttributedToBackupError(t *testing.T) {
	hello := makeSampleClientHello("example.com")
	errBackup := errors.New("backup refused")
	// Primary stalls until context expires; backup fails immediately with errBackup.
	primary := newTestRaceDialer("primary-stall", func(ctx context.Context, _, _ string) (net.Conn, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	})
	backup := newTestRaceDialer("backup-err", func(context.Context, string, string) (net.Conn, error) {
		return nil, errBackup
	})

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	win, err := dialAndRaceTLS(ctx, []outbound.RaceCandidate{
		{Dialer: primary},
		{Dialer: backup, Delay: 0},
	}, "example.com:443", hello)
	if win.conn != nil {
		t.Fatalf("expected nil win, got %v", win)
	}
	if errors.Is(err, errBackup) {
		t.Fatalf("backup error %v was misattributed to stalled primary", err)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got err=%v, want context.DeadlineExceeded", err)
	}
}

func TestDialAndRaceTLS_PerBackupDelayScheduling(t *testing.T) {
	hello := makeSampleClientHello("example.com")

	t.Run("primary fast skips delayed backups", func(t *testing.T) {
		var d2Calls, d3Calls atomic.Int32
		d1 := newTestRaceDialer("d1", makeZeroRTTPeer(10*time.Millisecond, []byte("D1"), nil))
		d2 := newTestRaceDialer("d2", func(ctx context.Context, n, a string) (net.Conn, error) {
			d2Calls.Add(1)
			return makeZeroRTTPeer(0, []byte("D2"), nil)(ctx, n, a)
		})
		d3 := newTestRaceDialer("d3", func(ctx context.Context, n, a string) (net.Conn, error) {
			d3Calls.Add(1)
			return makeZeroRTTPeer(0, []byte("D3"), nil)(ctx, n, a)
		})

		win, err := dialAndRaceTLS(context.Background(), []outbound.RaceCandidate{
			{Dialer: d1, Delay: 5 * time.Second},
			{Dialer: d2, Delay: 200 * time.Millisecond},
			{Dialer: d3, Delay: 200 * time.Millisecond},
		}, "example.com:443", hello)
		if err != nil {
			t.Fatalf("dialAndRaceTLS: %v", err)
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
		d1 := newTestRaceDialer("d1", makeZeroRTTPeer(600*time.Millisecond, []byte("D1"), nil))
		d2 := newTestRaceDialer("d2", func(ctx context.Context, n, a string) (net.Conn, error) {
			d2Calls.Add(1)
			d2Once.Do(func() { close(d2Dialed) })
			return makeZeroRTTPeer(600*time.Millisecond, []byte("D2"), nil)(ctx, n, a)
		})
		d3 := newTestRaceDialer("d3", func(ctx context.Context, n, a string) (net.Conn, error) {
			select {
			case <-d2Dialed:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			return makeZeroRTTPeer(0, []byte("D3"), nil)(ctx, n, a)
		})

		start := time.Now()
		win, err := dialAndRaceTLS(context.Background(), []outbound.RaceCandidate{
			{Dialer: d1, Delay: 5 * time.Second},
			{Dialer: d2, Delay: 35 * time.Millisecond},
			{Dialer: d3, Delay: 35 * time.Millisecond},
		}, "example.com:443", hello)
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("dialAndRaceTLS: %v", err)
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
		d1 := newTestRaceDialer("d1", makeZeroRTTPeer(600*time.Millisecond, []byte("D1"), nil))
		d2 := newTestRaceDialer("d2", func(ctx context.Context, n, a string) (net.Conn, error) {
			d2Calls.Add(1)
			return makeZeroRTTPeer(0, []byte("D2"), nil)(ctx, n, a)
		})
		d3 := newTestRaceDialer("d3", makeZeroRTTPeer(5*time.Millisecond, []byte("D3"), nil))

		start := time.Now()
		win, err := dialAndRaceTLS(context.Background(), []outbound.RaceCandidate{
			{Dialer: d1, Delay: 5 * time.Second},
			{Dialer: d2, Delay: 200 * time.Millisecond},
			{Dialer: d3, Delay: 0},
		}, "example.com:443", hello)
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("dialAndRaceTLS: %v", err)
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
		d1 := newTestRaceDialer("d1", makeZeroRTTPeer(600*time.Millisecond, []byte("D1"), nil))
		d2 := newTestRaceDialer("d2", func(context.Context, string, string) (net.Conn, error) {
			d2Calls.Add(1)
			return nil, errors.New("d2 boom")
		})
		d3 := newTestRaceDialer("d3", makeZeroRTTPeer(0, []byte("D3"), nil))

		start := time.Now()
		win, err := dialAndRaceTLS(context.Background(), []outbound.RaceCandidate{
			{Dialer: d1, Delay: 5 * time.Second},
			{Dialer: d2, Delay: 25 * time.Millisecond},
			{Dialer: d3, Delay: 90 * time.Millisecond},
		}, "example.com:443", hello)
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("dialAndRaceTLS: %v", err)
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

	t.Run("primary early failure launches all unlaunched backups immediately", func(t *testing.T) {
		var d2Calls atomic.Int32
		var d2Once sync.Once
		d2Dialed := make(chan struct{})
		d1 := newTestRaceDialer("d1", func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("d1 boom")
		})
		d2 := newTestRaceDialer("d2", func(ctx context.Context, n, a string) (net.Conn, error) {
			d2Calls.Add(1)
			d2Once.Do(func() { close(d2Dialed) })
			return makeZeroRTTPeer(600*time.Millisecond, []byte("D2"), nil)(ctx, n, a)
		})
		d3 := newTestRaceDialer("d3", func(ctx context.Context, n, a string) (net.Conn, error) {
			select {
			case <-d2Dialed:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			return makeZeroRTTPeer(0, []byte("D3"), nil)(ctx, n, a)
		})

		start := time.Now()
		win, err := dialAndRaceTLS(context.Background(), []outbound.RaceCandidate{
			{Dialer: d1},
			{Dialer: d2, Delay: 5 * time.Second},
			{Dialer: d3, Delay: 6 * time.Second},
		}, "example.com:443", hello)
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("dialAndRaceTLS: %v", err)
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
		d1 := newTestRaceDialer("d1", func(ctx context.Context, n, a string) (net.Conn, error) {
			d1Calls.Add(1)
			d1Once.Do(func() { close(d1Dialed) })
			return makeZeroRTTPeer(600*time.Millisecond, []byte("D1"), nil)(ctx, n, a)
		})
		d2 := newTestRaceDialer("d2", func(ctx context.Context, n, a string) (net.Conn, error) {
			d2Calls.Add(1)
			d2Once.Do(func() { close(d2Dialed) })
			return makeZeroRTTPeer(600*time.Millisecond, []byte("D2"), nil)(ctx, n, a)
		})
		d3 := newTestRaceDialer("d3", func(ctx context.Context, n, a string) (net.Conn, error) {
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
			return makeZeroRTTPeer(0, []byte("D3"), nil)(ctx, n, a)
		})

		win, err := dialAndRaceTLS(context.Background(), []outbound.RaceCandidate{
			{Dialer: d1, Delay: 5 * time.Second},
			{Dialer: d2, Delay: 0},
			{Dialer: d3, Delay: 0},
		}, "example.com:443", hello)
		if err != nil {
			t.Fatalf("dialAndRaceTLS: %v", err)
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

type closeWritePipeConn struct {
	net.Conn
	closeWriteCalled atomic.Bool
}

func (c *closeWritePipeConn) CloseWrite() error {
	c.closeWriteCalled.Store(true)
	return nil
}

func TestReadRaceClientHelloAndPrefixFallback(t *testing.T) {
	t.Run("complete TLS ClientHello", func(t *testing.T) {
		want := makeSampleClientHello("race.example.com")
		c, s := net.Pipe()
		defer c.Close()
		defer s.Close()
		go func() {
			// Split across 2 writes to test reassembly.
			_, _ = s.Write(want[:12])
			_, _ = s.Write(want[12:])
		}()
		hello, prefix, isTLS, closed := readRaceClientHello(c, 200*time.Millisecond, false)
		if !isTLS || closed || prefix != nil {
			t.Fatalf("got isTLS=%v closed=%v prefix=%d, want true/false/0", isTLS, closed, len(prefix))
		}
		if !bytes.Equal(hello, want) {
			t.Fatalf("hello mismatch: got %d bytes, want %d", len(hello), len(want))
		}
	})

	t.Run("plain HTTP falls back losslessly with CloseWrite preserved", func(t *testing.T) {
		req := []byte("POST /pay HTTP/1.1\r\nHost: bank.example\r\n\r\nbody")
		c, s := net.Pipe()
		defer c.Close()
		defer s.Close()
		wrapped := &closeWritePipeConn{Conn: c}
		go func() {
			_, _ = s.Write(req[:20])
			_, _ = s.Write(req[20:])
			_ = s.Close()
		}()
		hello, prefix, isTLS, closed := readRaceClientHello(wrapped, 200*time.Millisecond, false)
		if isTLS || closed || hello != nil {
			t.Fatalf("got isTLS=%v closed=%v hello=%d, want false/false/0", isTLS, closed, len(hello))
		}
		replayed := newPrefixConn(wrapped, prefix)
		cw, ok := replayed.(netproxy.CloseWriter)
		if !ok {
			t.Fatal("prefixConn dropped netproxy.CloseWriter capability")
		}
		_ = cw.CloseWrite()
		if !wrapped.closeWriteCalled.Load() {
			t.Fatal("CloseWrite did not forward to underlying conn")
		}
		got, err := io.ReadAll(replayed)
		if err != nil {
			t.Fatalf("ReadAll: %v", err)
		}
		if !bytes.Equal(got, req) {
			t.Fatalf("replayed bytes = %q, want %q", got, req)
		}
	})

	t.Run("alreadyTimedOut skips waiting", func(t *testing.T) {
		c, s := net.Pipe()
		defer c.Close()
		defer s.Close()
		start := time.Now()
		hello, prefix, isTLS, closed := readRaceClientHello(c, 500*time.Millisecond, true)
		if isTLS || closed || hello != nil || prefix != nil {
			t.Fatalf("unexpected non-empty result when alreadyTimedOut=true")
		}
		if time.Since(start) > 50*time.Millisecond {
			t.Fatalf("alreadyTimedOut waited %v", time.Since(start))
		}
	})

	t.Run("client immediate EOF sets clientClosed", func(t *testing.T) {
		c, s := net.Pipe()
		defer c.Close()
		_ = s.Close()
		_, _, isTLS, closed := readRaceClientHello(c, 200*time.Millisecond, false)
		if isTLS || !closed {
			t.Fatalf("got isTLS=%v closed=%v, want false/true", isTLS, closed)
		}
	})
}

func TestTrafficLogConnRecordInitialExchange(t *testing.T) {
	common.InitMetrics()
	c, s := net.Pipe()
	defer c.Close()
	defer s.Close()

	entry := &connectionEntry{ID: 7}
	var upLogged, downLogged int64
	tc := NewTrafficLogConn(c, nil, entry, func(dir string, n int64) {
		if dir == "up" {
			upLogged += n
		} else if dir == "down" {
			downLogged += n
		}
	})
	var gotRTT time.Duration
	tc.EnableRTT([4]string{"out", "sub", "d1", "m1"}, nil)
	tc.onRTT = func(d time.Duration) { gotRTT = d }

	tc.RecordInitialExchange(512, 1200, 35*time.Millisecond)
	if entry.Up.Load() != 512 || entry.Down.Load() != 1200 {
		t.Fatalf("entry up/down = %d/%d, want 512/1200", entry.Up.Load(), entry.Down.Load())
	}
	if upLogged != 512 || downLogged != 1200 {
		t.Fatalf("onTraffic up/down = %d/%d, want 512/1200", upLogged, downLogged)
	}
	if gotRTT != 35*time.Millisecond {
		t.Fatalf("rtt = %v, want 35ms", gotRTT)
	}
	// Calling again must not overwrite one-shot RTT.
	tc.RecordInitialExchange(0, 0, 999*time.Millisecond)
	if gotRTT != 35*time.Millisecond {
		t.Fatalf("one-shot RTT overwritten: got %v, want 35ms", gotRTT)
	}
}

func TestTrafficLogConnRecordsOutboundRTT(t *testing.T) {
	common.InitMetrics()
	defer common.Metrics.ConnRTTMs.Reset()

	opt := &dialer.GlobalOption{CheckOptionsProvider: dialer.NewStaticCheckOptionsProvider(dialer.CheckOptions{CheckInterval: time.Hour})}
	d := newTestRaceDialer("d1", nil)
	grp := outbound.NewDialerGroup(opt, "tcp-rtt-grp", []*dialer.Dialer{d}, []*dialer.Annotation{{}},
		dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed, FixedIndex: 0},
		func(bool, *common.NetworkType) {})
	defer grp.Close()

	// Raced path (RecordInitialExchange).
	c1, s1 := net.Pipe()
	defer c1.Close()
	defer s1.Close()
	e1 := &connectionEntry{ID: 1}
	tc1 := NewTrafficLogConn(c1, nil, e1, nil)
	labels := [4]string{"tcp-rtt-grp", "sub", "d1", d.MetricID()}
	tc1.EnableRTT(labels, grp)
	tc1.RecordInitialExchange(100, 200, 5*time.Second)
	if got := grp.LastConnRTT(time.Minute); got != 5000 {
		t.Fatalf("raced outbound LastConnRTT = %d, want 5000", got)
	}
	if got := e1.rttMS.Load(); got != 5000 {
		t.Fatalf("raced connEntry.rttMS = %d, want 5000", got)
	}
	if got := common.Metrics.ConnRTTMs.With4(labels).Load(); got != 5000 {
		t.Fatalf("raced ConnRTTMs = %d, want 5000", got)
	}

	// Non-raced path (Write -> Read).
	c2, s2 := net.Pipe()
	defer c2.Close()
	defer s2.Close()
	e2 := &connectionEntry{ID: 2}
	tc2 := NewTrafficLogConn(c2, nil, e2, nil)
	tc2.EnableRTT(labels, grp)
	go func() {
		buf := make([]byte, 16)
		if _, err := s2.Read(buf); err != nil {
			return
		}
		time.Sleep(15 * time.Millisecond)
		_, _ = s2.Write([]byte("pong"))
	}()
	if _, err := tc2.Write([]byte("ping")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	buf := make([]byte, 16)
	if _, err := tc2.Read(buf); err != nil {
		t.Fatalf("Read: %v", err)
	}
	got := grp.LastConnRTT(time.Minute)
	want := e2.rttMS.Load()
	if got != want || got < 10 || got >= 5000 {
		t.Fatalf("non-raced outbound LastConnRTT = %d (entry=%d), want updated sample matching entry in [10, 5000)ms", got, want)
	}
}
