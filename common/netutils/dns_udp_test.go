/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package netutils

import (
	"bytes"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

type stubUDPConn struct {
	writeErr  error
	replyOn   int32 // 1-based attempt on which Read succeeds (0 = always timeout)
	replyData []byte
	writes    atomic.Int32
}

func (c *stubUDPConn) Read(p []byte) (int, error) {
	if c.replyOn > 0 && c.writes.Load() >= c.replyOn {
		return copy(p, c.replyData), nil
	}
	return 0, timeoutErr{}
}

func (c *stubUDPConn) Write(p []byte) (int, error) {
	c.writes.Add(1)
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	return len(p), nil
}

func (c *stubUDPConn) Close() error                     { return nil }
func (c *stubUDPConn) LocalAddr() net.Addr              { return &net.UDPAddr{} }
func (c *stubUDPConn) RemoteAddr() net.Addr             { return &net.UDPAddr{} }
func (c *stubUDPConn) SetDeadline(time.Time) error      { return nil }
func (c *stubUDPConn) SetReadDeadline(time.Time) error  { return nil }
func (c *stubUDPConn) SetWriteDeadline(time.Time) error { return nil }

// TestResolveUDPNoRespBufRaceOnWriteErrorAndTimeout verifies that ResolveUDP
// never leaves a background Read touching respBuf after returning on write
// error or timeout, and retries on read timeouts until a reply arrives.
func TestResolveUDPNoRespBufRaceOnWriteErrorAndTimeout(t *testing.T) {
	t.Run("write_error", func(t *testing.T) {
		conn := &stubUDPConn{writeErr: errors.New("boom")}
		respBuf := make([]byte, 64)
		if _, err := resolveUDPWithRetry(conn, []byte("q"), respBuf, 10*time.Millisecond, 3); err == nil {
			t.Fatal("expected write error, got nil")
		}
		// Immediately clobber respBuf; under -race this catches any orphaned reader.
		for i := range respBuf {
			respBuf[i] = 0xAA
		}
		if got := conn.writes.Load(); got != 1 {
			t.Fatalf("writes = %d, want 1", got)
		}
	})

	t.Run("all_attempts_timeout", func(t *testing.T) {
		conn := &stubUDPConn{}
		respBuf := make([]byte, 64)
		if _, err := resolveUDPWithRetry(conn, []byte("q"), respBuf, 10*time.Millisecond, 3); err == nil {
			t.Fatal("expected timeout error, got nil")
		}
		for i := range respBuf {
			respBuf[i] = 0xBB
		}
		if got := conn.writes.Load(); got != 3 {
			t.Fatalf("writes = %d, want 3", got)
		}
	})

	t.Run("succeeds_on_retry", func(t *testing.T) {
		want := []byte("dns-reply-payload")
		conn := &stubUDPConn{replyOn: 2, replyData: want}
		respBuf := make([]byte, 64)
		got, err := resolveUDPWithRetry(conn, []byte("q"), respBuf, 10*time.Millisecond, 3)
		if err != nil {
			t.Fatalf("resolveUDPWithRetry: %v", err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("got %q, want %q", got, want)
		}
		if w := conn.writes.Load(); w != 2 {
			t.Fatalf("writes = %d, want 2", w)
		}
	})
}
