/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package sniffing

import (
	"net"
	"os"
	"testing"
	"time"
)

// timeoutThenDataConn returns one deadline error during the sniff window, then
// delivers the peer's first bytes, the way a real connection behaves when the
// sniff deadline fires before a slow remote-first peer (SSH, SMTP, FTP) speaks.
type timeoutThenDataConn struct {
	fired bool
}

func (c *timeoutThenDataConn) Read(p []byte) (int, error) {
	if !c.fired {
		c.fired = true
		return 0, os.ErrDeadlineExceeded
	}
	return copy(p, "HELLO"), nil
}

// TestSniffTimeoutIsNotReplayedIntoRelay pins the separation of sniff-window
// errors from stream errors (idea from kdae c38bd386). SniffTcp stores the read
// error it ended on, and Sniffer.Read returns that stored error once the
// buffered bytes are drained. When the sniff deadline fires, the stored error
// was the timeout, so the relay's first read got a timeout back and the relay
// treats a timeout as normal termination: the connection closed the moment the
// sniff gave up instead of relaying. Only a real stream error may be stored.
func TestSniffTimeoutIsNotReplayedIntoRelay(t *testing.T) {
	conn := &timeoutThenDataConn{}
	s := NewStreamSniffer(conn, time.Second)
	defer func() { _ = s.Close() }()

	if _, err := s.SniffTcp(); err == nil {
		t.Fatal("SniffTcp succeeded on an empty stream; want the timeout error")
	}

	// Relay phase: the connection is now alive and the peer speaks.
	buf := make([]byte, 16)
	n, err := s.Read(buf)
	if err != nil {
		t.Fatalf("Read after a sniff timeout = (%d, %v), want the peer's data with no error", n, err)
	}
	if got := string(buf[:n]); got != "HELLO" {
		t.Fatalf("payload = %q, want %q", got, "HELLO")
	}
}

// TestSniffRealReadErrorIsStillReplayed keeps the other half: a genuine read
// error (the peer is gone) must still reach the relay's first read, so an EOF
// or a reset is not mistaken for "nothing arrived yet" and the relay blocks on
// a dead connection.
func TestSniffRealReadErrorIsStillReplayed(t *testing.T) {
	s := NewStreamSniffer(&failingConn{}, time.Second)
	defer func() { _ = s.Close() }()
	if _, err := s.SniffTcp(); err == nil {
		t.Fatal("SniffTcp succeeded on a closed stream")
	}
	if _, err := s.Read(make([]byte, 8)); err == nil {
		t.Fatal("the terminal read error was dropped; the relay would block instead of ending")
	}
}

// failingConn fails every read with a terminal error.
type failingConn struct{}

func (failingConn) Read(p []byte) (int, error) { return 0, net.ErrClosed }
