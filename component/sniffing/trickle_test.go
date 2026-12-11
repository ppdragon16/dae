/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package sniffing

import (
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

// segmentedConn hands out one segment per Read, like a socket whose peer
// trickles a few bytes at a time, then reports a clean FIN as (0, nil).
type segmentedConn struct {
	segments [][]byte
	next     int
}

func (c *segmentedConn) Read(p []byte) (int, error) {
	if c.next >= len(c.segments) {
		// A clean FIN: the peer will send nothing more.
		return 0, io.EOF
	}
	n := copy(p, c.segments[c.next])
	c.next++
	return n, nil
}
func (c *segmentedConn) Write(p []byte) (int, error)      { return len(p), nil }
func (c *segmentedConn) Close() error                     { return nil }
func (c *segmentedConn) LocalAddr() net.Addr              { return nil }
func (c *segmentedConn) RemoteAddr() net.Addr             { return nil }
func (c *segmentedConn) SetDeadline(time.Time) error      { return nil }
func (c *segmentedConn) SetReadDeadline(time.Time) error  { return nil }
func (c *segmentedConn) SetWriteDeadline(time.Time) error { return nil }

func sniffSegments(segments ...[]byte) (string, error) {
	sniffer := NewStreamSniffer(&segmentedConn{segments: segments}, 2*time.Second)
	defer func() { _ = sniffer.Close() }()
	d, err := sniffer.SniffTcp()
	return d, err
}

// TestStreamSniffSurvivesTrickledPrefix pins the split-prefix contract (port of
// kdae 3a17fcad): a stream whose first read carries less than a TLS record
// header, or a request line whose space has not arrived, is not a final verdict.
// The sniffer used to answer ErrNotApplicable there and the connection was never
// sniffed again, so a legitimate ClientHello or Host lost the route it would
// have picked.
func TestStreamSniffSurvivesTrickledPrefix(t *testing.T) {
	hello := buildClientHello("odin.game.daum.net", false)
	cases := []struct {
		name     string
		segments [][]byte
		want     string
	}{
		{"tls header split 3+1", [][]byte{hello[:3], hello[3:4], hello[4:]}, "odin.game.daum.net"},
		{"tls header split 1+1+3", [][]byte{hello[:1], hello[1:2], hello[2:5], hello[5:]}, "odin.game.daum.net"},
		{"http method then its space", [][]byte{[]byte("GET"), []byte(" / HTTP/1.1\r\nHost: example.org\r\n\r\n")}, "example.org"},
		{"http method split", [][]byte{[]byte("PO"), []byte("ST / HTTP/1.1\r\nHost: example.org\r\n\r\n")}, "example.org"},
	}
	for _, tc := range cases {
		if d, err := sniffSegments(tc.segments...); err != nil || d != tc.want {
			t.Errorf("%s: sniff = (%q, %v), want (%q, nil)", tc.name, d, err, tc.want)
		}
	}
}

// TestStreamSniffStillRejectsForeignPrefix: a prefix that spells the start of
// neither TLS nor HTTP ends the sniff at once; waiting cannot turn it into
// either.
func TestStreamSniffStillRejectsForeignPrefix(t *testing.T) {
	for _, prefix := range [][]byte{{0x00, 0x01, 0x02}, {0x17, 0x03}, []byte("GE\x00")} {
		if _, err := sniffSegments(prefix); !errors.Is(err, ErrNotApplicable) {
			t.Errorf("prefix %x: err = %v, want ErrNotApplicable", prefix, err)
		}
	}
}

// TestStreamSniffEndsAtFinWhileWaitingForPrefix: a peer that sends the start of
// a record header and closes cannot complete it. The sniff must end at the FIN
// instead of waiting out the deadline, reporting the read error (this fork's
// contract: the caller decides what a clean EOF means; upstream kdae maps it to
// ErrNotFound).
func TestStreamSniffEndsAtFinWhileWaitingForPrefix(t *testing.T) {
	start := time.Now()
	_, err := sniffSegments([]byte{0x16, 0x03})
	if !errors.Is(err, io.EOF) {
		t.Fatalf("err = %v, want io.EOF on a clean FIN behind a record-header prefix", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("sniff took %v; it must end at the FIN", elapsed)
	}
}

// TestPacketSniffKeepsShortPrefixNotApplicable: a datagram cannot grow, so the
// same prefixes stay not applicable there.
func TestPacketSniffKeepsShortPrefixNotApplicable(t *testing.T) {
	if _, err := NewPacketSniffer([]byte{0x16, 0x03}).SniffTls(); !errors.Is(err, ErrNotApplicable) {
		t.Errorf("SniffTls on a two-byte packet: err = %v, want ErrNotApplicable", err)
	}
	if _, err := NewPacketSniffer([]byte("GET")).SniffHttp(); !errors.Is(err, ErrNotApplicable) {
		t.Errorf("SniffHttp on a packet without the method's space: err = %v, want ErrNotApplicable", err)
	}
}
