/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package sniffing

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

// tlsTestRecord wraps payload in one handshake TLS record.
func tlsTestRecord(payload []byte) []byte {
	record := make([]byte, 5+len(payload))
	record[0] = ContentType_HandShake
	record[1] = 0x03
	record[2] = 0x03
	binary.BigEndian.PutUint16(record[3:5], uint16(len(payload)))
	copy(record[5:], payload)
	return record
}

// tlsFirstRecordPayload returns the handshake bytes of a fixture's first TLS
// record.
func tlsFirstRecordPayload(t *testing.T, stream []byte) []byte {
	t.Helper()
	if len(stream) < 5 || stream[0] != ContentType_HandShake || stream[1] != 0x03 {
		t.Fatal("fixture does not start with a TLS handshake record")
	}
	n := int(binary.BigEndian.Uint16(stream[3:5]))
	if len(stream) < 5+n {
		t.Fatalf("fixture first record needs %d payload bytes, have %d", n, len(stream)-5)
	}
	return stream[5 : 5+n]
}

// newSeededStreamSniffer seeds the stream buffer directly so SniffTls can be
// tested without driving SniffTcp's read loop.
func newSeededStreamSniffer(data []byte) *Sniffer {
	s := NewStreamSniffer(bytes.NewReader(data))
	_, _ = s.buf.Write(data)
	return s
}

// sniffSegmentsTcp drives a full stream sniff over the given reads.
func sniffSegmentsTcp(segments ...[]byte) (string, error) {
	sniffer := NewStreamSniffer(&segmentedConn{segments: segments})
	defer func() { _ = sniffer.Close() }()
	return sniffer.SniffTcp()
}

// TestSniffTlsSplitClientHelloEquivalence pins the split-equivalence property
// (port of kdae a45f5a73): the same ClientHello in one record and split at
// every record boundary into consecutive handshake records must yield the same
// SNI. A ClientHello larger than one record -- post-quantum key shares or ECH
// padding do that -- used to be parsed from the first record alone and ended
// as not applicable, losing the SNI route.
func TestSniffTlsSplitClientHelloEquivalence(t *testing.T) {
	const want = "odin.game.daum.net"
	payload := tlsFirstRecordPayload(t, buildClientHello(want, false))

	if got, err := sniffSegmentsTcp(tlsTestRecord(payload)); err != nil || got != want {
		t.Fatalf("single record: SniffTcp() = (%q, %v), want (%q, nil)", got, err, want)
	}
	for cut := 1; cut < len(payload); cut++ {
		segments := [][]byte{tlsTestRecord(payload[:cut]), tlsTestRecord(payload[cut:])}
		if got, err := sniffSegmentsTcp(segments...); err != nil || got != want {
			t.Fatalf("split at %d: SniffTcp() = (%q, %v), want (%q, nil)", cut, got, err, want)
		}
	}
	// One handshake byte per record exercises repeated reassembly rounds.
	segments := make([][]byte, 0, len(payload))
	for i := range payload {
		segments = append(segments, tlsTestRecord(payload[i:i+1]))
	}
	if got, err := sniffSegmentsTcp(segments...); err != nil || got != want {
		t.Fatalf("one byte per record: SniffTcp() = (%q, %v), want (%q, nil)", got, err, want)
	}
}

// TestSniffTlsReassemblesAcrossEmptyHandshakeRecord exercises an empty handshake
// record between two ClientHello fragments. RFC 8446 forbids sending one, but a
// peer that does must not make the reassembly loop stall or forget the
// fragments already parsed.
func TestSniffTlsReassemblesAcrossEmptyHandshakeRecord(t *testing.T) {
	const want = "odin.game.daum.net"
	payload := tlsFirstRecordPayload(t, buildClientHello(want, false))
	got, err := sniffSegmentsTcp(
		tlsTestRecord(payload[:40]),
		tlsTestRecord(nil),
		tlsTestRecord(payload[40:]),
	)
	if err != nil {
		t.Fatalf("SniffTcp() error = %v", err)
	}
	if got != want {
		t.Fatalf("SNI = %q, want %q", got, want)
	}
}

// TestSniffTlsZeroLengthFirstRecordStaysNotApplicable pins the legacy verdict
// for a leading empty handshake record: it is not a ClientHello prefix, and RFC
// 8446 does not allow zero-length Handshake fragments, so the parser must not
// treat the following bytes as a continuation.
func TestSniffTlsZeroLengthFirstRecordStaysNotApplicable(t *testing.T) {
	payload := tlsFirstRecordPayload(t, buildClientHello("odin.game.daum.net", false))
	if _, err := sniffSegmentsTcp(tlsTestRecord(nil), tlsTestRecord(payload)); !errors.Is(err, ErrNotApplicable) {
		t.Fatalf("SniffTcp() error = %v, want ErrNotApplicable", err)
	}
}

// TestSniffTlsRejectsMalformedAndOversized pins the non-applicable and
// need-more verdicts around the reassembly path.
func TestSniffTlsRejectsMalformedAndOversized(t *testing.T) {
	payload := tlsFirstRecordPayload(t, buildClientHello("odin.game.daum.net", false))
	tests := []struct {
		name string
		data []byte
		want error
	}{
		{"non-tls content type", []byte{0x17, 0x03, 0x03, 0x00, 0x01, 0x00}, ErrNotApplicable},
		{"wrong record version", []byte{0x16, 0x02, 0x03, 0x00, 0x01, 0x01}, ErrNotApplicable},
		{"bad handshake type", tlsTestRecord([]byte{0x02, 0x00, 0x00, 0x02, 0x03, 0x03}), ErrNotApplicable},
		{"bad client hello version", tlsTestRecord([]byte{0x01, 0x00, 0x00, 0x02, 0x04, 0x03}), ErrNotApplicable},
		{"oversized handshake", tlsTestRecord([]byte{0x01, 0x01, 0x00, 0x00, 0x03, 0x03}), ErrNotApplicable},
		{"truncated record", append([]byte{0x16, 0x03, 0x03, 0x00, 0xc0}, payload[:10]...), ErrNeedMore},
		{"truncated split client hello", tlsTestRecord(payload[:40]), ErrNeedMore},
	}
	for _, test := range tests {
		sniffer := newSeededStreamSniffer(test.data)
		_, err := sniffer.SniffTls()
		_ = sniffer.Close()
		if !errors.Is(err, test.want) {
			t.Errorf("%s: err = %v, want %v", test.name, err, test.want)
		}
	}
}

// TestSniffTlsStopsReassemblyAtNonHandshakeRecord: a ClientHello cannot
// continue through a non-handshake record, so the parser's not-applicable
// verdict stands.
func TestSniffTlsStopsReassemblyAtNonHandshakeRecord(t *testing.T) {
	payload := tlsFirstRecordPayload(t, buildClientHello("odin.game.daum.net", false))
	data := append(tlsTestRecord(payload[:40]), 0x17, 0x03, 0x03, 0x00, 0x01, 0x00)
	sniffer := newSeededStreamSniffer(data)
	defer func() { _ = sniffer.Close() }()
	if _, err := sniffer.SniffTls(); !errors.Is(err, ErrNotApplicable) {
		t.Fatalf("err = %v, want ErrNotApplicable", err)
	}
}

// TestPacketSniffTlsKeepsIncompleteHandshakeNotApplicable: a packet cannot
// grow, so a complete record holding only part of a ClientHello keeps the old
// not-applicable verdict rather than asking for more.
func TestPacketSniffTlsKeepsIncompleteHandshakeNotApplicable(t *testing.T) {
	payload := tlsFirstRecordPayload(t, buildClientHello("odin.game.daum.net", false))
	sniffer := NewPacketSniffer(tlsTestRecord(payload[:40]))
	if _, err := sniffer.SniffTls(); !errors.Is(err, ErrNotApplicable) {
		t.Fatalf("err = %v, want ErrNotApplicable", err)
	}
}

func TestSniffTlsRejectsExcessiveEmptyHandshakeRecordsAndWireFlood(t *testing.T) {
	payload := tlsFirstRecordPayload(t, buildClientHello("odin.game.daum.net", false))
	segs := [][]byte{tlsTestRecord(payload[:40])}
	for range tlsMaxEmptyHandshakeRecords + 1 {
		segs = append(segs, tlsTestRecord(nil))
	}
	if _, err := sniffSegmentsTcp(segs...); !errors.Is(err, ErrNotApplicable) {
		t.Fatalf("excessive empty handshake records: err = %v, want ErrNotApplicable", err)
	}

	// Build an incomplete split ClientHello whose wire length exceeds
	// tlsMaxBufferedSize using 1-byte records (6 wire bytes per payload byte).
	var flood []byte
	flood = append(flood, tlsTestRecord([]byte{0x01, 0x00, 0xf0, 0x00, 0x03, 0x03})...)
	for len(flood) < tlsMaxBufferedSize {
		flood = append(flood, tlsTestRecord([]byte{0x00})...)
	}
	sniffer := newSeededStreamSniffer(flood)
	defer func() { _ = sniffer.Close() }()
	if _, err := sniffer.SniffTls(); !errors.Is(err, ErrNotApplicable) {
		t.Fatalf("wire flood over tlsMaxBufferedSize: err = %v, want ErrNotApplicable", err)
	}
}
