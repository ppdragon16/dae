/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package sniffing

import (
	"bytes"
	"encoding/binary"
	"errors"
	"strings"

	"github.com/daeuniverse/dae/component/sniffing/internal/quicutils"
)

const (
	ContentType_HandShake                byte   = 22
	HandShakeType_Hello                  byte   = 1
	TlsExtension_ServerName              uint16 = 0
	TlsExtension_ServerNameType_HostName byte   = 0
	// TlsExtension_EncryptedClientHello is the encrypted_client_hello extension
	// (RFC 9849). Its payload is HPKE-encrypted; only its presence is useful.
	TlsExtension_EncryptedClientHello uint16 = 0xfe0d

	AssumedTlsClientHelloMaxLength = 4096
)

// tlsHandshakeMaxSize bounds the handshake bytes reassembled from consecutive
// TLS records. A single record carries at most 65535 bytes; a stream that
// needs more than this is treated as not sniffable instead of being buffered
// without bound. tlsMaxBufferedSize bounds the raw wire bytes (including
// 5-byte record headers) buffered across fragmented records, and
// tlsMaxEmptyHandshakeRecords bounds empty handshake records so a malicious
// peer cannot force unbounded buffering with 5-byte zero-length records.
const (
	tlsHandshakeMaxSize         = 64 << 10
	tlsMaxBufferedSize          = tlsHandshakeMaxSize + 4096
	tlsMaxEmptyHandshakeRecords = 4
)

var (
	Version_Tls1_0 = []byte{0x03, 0x01}
	Version_Tls1_2 = []byte{0x03, 0x03}
)

// SniffTls only supports tls1.2, tls1.3
func (s *Sniffer) SniffTls() (d string, err error) {
	return sniffTlsBuffer(s.buf.Bytes(), s.stream)
}

// sniffTlsBuffer is the buffer-based core of the TLS sniffer, shared by the
// synchronous path (which parses the accumulated buf) and the watch-only path
// (which parses a separate accumulation the relay does not drain), so the two
// cannot drift.
func sniffTlsBuffer(b []byte, stream bool) (d string, err error) {
	// The Transport Layer Security (TLS) Protocol Version 1.3
	// https://www.rfc-editor.org/rfc/rfc8446#page-27
	boundary := 5
	if len(b) < boundary {
		// A record header can arrive split across reads. While what arrived
		// still reads like one, only a stream can complete it; a datagram
		// cannot grow, so a short prefix stays not applicable there.
		if stream && isTlsRecordHeaderPrefix(b) {
			return "", ErrNeedMore
		}
		return "", ErrNotApplicable
	}

	if b[0] != ContentType_HandShake || (!bytes.Equal(b[1:3], Version_Tls1_0) && !bytes.Equal(b[1:3], Version_Tls1_2)) {
		return "", ErrNotApplicable
	}

	length := int(binary.BigEndian.Uint16(b[3:5]))
	search := b[5:]
	if len(search) < length {
		return "", ErrNeedMore
	}
	firstPayload := search[:length]
	d, err = parseTlsClientHello(firstPayload)
	if err == nil || !errors.Is(err, ErrNotApplicable) || !tlsClientHelloNeedsMore(firstPayload) {
		return d, err
	}
	// This record carried only the start of a ClientHello (a large ClientHello
	// such as one with post-quantum key shares or ECH padding does not fit in
	// one record). Reassemble the handshake bytes of the following handshake
	// records and parse the completed message once.
	return reassembleTlsClientHello(b, boundary+length, firstPayload, stream)
}

// parseTlsClientHello extracts the SNI from one complete ClientHello body and
// applies the ECH rule: an outer SNI that is an ECH public name is a decoy, so
// the connection reports "domain unknown" and routing falls back to the IP
// rules instead of trusting the name.
func parseTlsClientHello(payload []byte) (string, error) {
	sni, ech, err := extractSniFromTls(quicutils.BuiltinBytesLocator(payload))
	if err != nil {
		return "", err
	}
	if ech && IsECHPublicName(sni) {
		return "", ErrEncryptedClientHello
	}
	return sni, nil
}

// tlsClientHelloNeedsMore reports whether the handshake bytes parsed so far
// are a strict prefix of a ClientHello that can still fit in the reassembly
// bound. A non-ClientHello type, an invalid legacy version, or an oversized
// declared length stops reassembly so the parser's ErrNotApplicable verdict
// stands instead of waiting for bytes that cannot help.
func tlsClientHelloNeedsMore(data []byte) bool {
	if len(data) == 0 || data[0] != HandShakeType_Hello {
		return false
	}
	if len(data) < 4 {
		return true
	}
	total := tlsHandshakeMessageLength(data)
	if total > tlsHandshakeMaxSize || total <= len(data) {
		return false
	}
	if len(data) >= 6 && !isTlsClientHelloVersion(data[4:6]) {
		return false
	}
	return true
}

// tlsHandshakeMessageLength returns the full length of the first handshake
// message in data: its 4-byte header plus the 3-byte declared body length.
func tlsHandshakeMessageLength(data []byte) int {
	return 4 + (int(data[1]) << 16) + (int(data[2]) << 8) + int(data[3])
}

// isTlsClientHelloVersion reports whether version is a supported ClientHello
// legacy_version (TLS 1.0 through TLS 1.2; TLS 1.3 uses 0x0303 on the wire).
func isTlsClientHelloVersion(version []byte) bool {
	return version[0] == 0x03 && version[1] >= 0x01 && version[1] <= 0x03
}

// reassembleTlsClientHello continues a ClientHello across consecutive
// handshake records. recordStart is the offset just past the first record and
// firstPayload is that record's handshake bytes. The assembled handshake is
// bounded by tlsHandshakeMaxSize. A stream returns ErrNeedMore for an
// incomplete record or ClientHello; a packet, which cannot grow, keeps the
// parser's verdict for the bytes it already has.
func reassembleTlsClientHello(data []byte, recordStart int, firstPayload []byte, stream bool) (string, error) {
	handshake := append([]byte(nil), firstPayload...)
	emptyRecords := 0
	for {
		if len(handshake) >= 4 {
			total := tlsHandshakeMessageLength(handshake)
			if total > tlsHandshakeMaxSize {
				return "", ErrNotApplicable
			}
			if total <= len(handshake) {
				return parseTlsClientHello(handshake)
			}
			if len(handshake) >= 6 && !isTlsClientHelloVersion(handshake[4:6]) {
				return "", ErrNotApplicable
			}
		}

		if recordStart >= len(data) {
			if stream {
				if len(data) >= tlsMaxBufferedSize {
					return "", ErrNotApplicable
				}
				return "", ErrNeedMore
			}
			return parseTlsClientHello(handshake)
		}

		record := data[recordStart:]
		if len(record) < 5 {
			if stream && isTlsRecordHeaderPrefix(record) {
				if len(data) >= tlsMaxBufferedSize {
					return "", ErrNotApplicable
				}
				return "", ErrNeedMore
			}
			return parseTlsClientHello(handshake)
		}
		if record[0] != ContentType_HandShake || record[1] != 0x03 {
			return parseTlsClientHello(handshake)
		}
		length := int(binary.BigEndian.Uint16(record[3:5]))
		if len(record)-5 < length {
			if !stream {
				return parseTlsClientHello(handshake)
			}
			if len(data) >= tlsMaxBufferedSize {
				return "", ErrNotApplicable
			}
			return "", ErrNeedMore
		}
		if length == 0 {
			emptyRecords++
			if emptyRecords > tlsMaxEmptyHandshakeRecords {
				return "", ErrNotApplicable
			}
			recordStart += 5
			continue
		}
		payload := record[5 : 5+length]
		take := len(payload)
		if len(handshake) >= 4 {
			if remaining := tlsHandshakeMessageLength(handshake) - len(handshake); remaining < take {
				take = remaining
			}
		} else if room := tlsHandshakeMaxSize - len(handshake); room < take {
			take = room
		}
		if take > 0 {
			handshake = append(handshake, payload[:take]...)
		}
		recordStart += 5 + length
	}
}

// isTlsRecordHeaderPrefix reports whether data is the start of a TLS record
// header: the handshake content type, followed by major version 3 once that
// byte has arrived.
func isTlsRecordHeaderPrefix(data []byte) bool {
	if len(data) == 0 || data[0] != ContentType_HandShake {
		return false
	}
	return len(data) < 2 || data[1] == 0x03
}

func extractSniFromTls[L quicutils.Locator](search L) (sni string, ech bool, err error) {
	boundary := 39
	if search.Len() < boundary {
		return "", false, ErrNotApplicable
	}
	// Transport Layer Security (TLS) Extensions: Extension Definitions
	// https://www.rfc-editor.org/rfc/rfc6066#page-5
	b, err := search.Range(0, 6)
	if err != nil {
		return "", false, err
	}
	if b[0] != HandShakeType_Hello {
		return "", false, ErrNotApplicable
	}

	// Three bytes length (unused — we rely on the individual field parsing
	// to bound the search; the explicit size check was removed because it
	// incorrectly rejected QUIC CRYPTO frames with trailing data).

	if !bytes.Equal(b[4:], Version_Tls1_2) {
		return "", false, ErrNotApplicable
	}

	// Skip 32 bytes random.

	sessionIdLength, err := search.At(boundary - 1)
	if err != nil {
		return "", false, err
	}
	boundary += int(sessionIdLength) + 2 // +2 because the next field has 2B length
	if search.Len() < boundary {
		return "", false, ErrNotApplicable
	}

	b, err = search.Range(boundary-2, boundary)
	if err != nil {
		return "", false, err
	}
	cipherSuiteLength := int(binary.BigEndian.Uint16(b))
	boundary += int(cipherSuiteLength) + 1 // +1 because the next field has 1B length
	if search.Len() < boundary {
		return "", false, ErrNotApplicable
	}

	compressMethodsLength, err := search.At(boundary - 1)
	if err != nil {
		return "", false, err
	}
	boundary += int(compressMethodsLength) + 2 // +2 because the next field has 2B length
	if search.Len() < boundary {
		return "", false, ErrNotApplicable
	}

	b, err = search.Range(boundary-2, boundary)
	if err != nil {
		return "", false, err
	}
	extensionsLength := int(binary.BigEndian.Uint16(b))
	boundary += extensionsLength + 0 // +0 because our search ends
	if search.Len() < boundary {
		return "", false, ErrNotApplicable
	}
	// Search SNI. Operate over the extensions region with absolute indices
	// (base + length) instead of slicing the locator: the Locator interface's
	// Slice method was removed as dead code. base is the absolute offset where
	// the extensions block starts and length is its size; findSniExtension
	// bounds iteration against length.
	base := boundary - extensionsLength
	return findSniExtension(search, base, extensionsLength)
}

func findSniExtension[L quicutils.Locator](search L, base, length int) (d string, ech bool, err error) {
	i := 0
	var b []byte
	for {
		if i+4 >= length {
			break
		}
		b, err = search.Range(base+i, base+i+4)
		if err != nil {
			return "", ech, err
		}
		typ := binary.BigEndian.Uint16(b)
		extLength := int(binary.BigEndian.Uint16(b[2:]))

		iNextField := i + 4 + extLength
		if iNextField > length {
			return "", ech, ErrNotApplicable
		}
		switch typ {
		case TlsExtension_EncryptedClientHello:
			// Only presence matters: the payload is HPKE-encrypted. Whether it
			// is a real ECH or a GREASE probe is decided from the outer SNI,
			// which is why the scan cannot stop at the first extension.
			ech = true
		case TlsExtension_ServerName:
			if d != "" {
				// Keep the first SNI seen; a duplicate extension is invalid.
				break
			}
			if extLength < 2 {
				// A server_name extension shorter than its own SNI-list
				// length field cannot carry a name. Reject before reading
				// that field: when the extension sits at the end of the
				// buffer, the read would slice past it (BuiltinBytesLocator
				// does raw slicing, so this is a panic, not an error).
				// (Port of kdae 24487b43.)
				return "", ech, ErrNotApplicable
			}
			b, err = search.Range(base+i+4, base+i+6)
			if err != nil {
				return "", ech, err
			}
			sniLen := int(binary.BigEndian.Uint16(b))
			if extLength < sniLen+2 {
				return "", ech, ErrNotApplicable
			}
			sniEnd := i + 6 + sniLen
			// Search HostName type SNI.
			for j := i + 6; j+3 <= sniEnd; {
				b, err = search.Range(base+j, base+j+3)
				if err != nil {
					return "", ech, err
				}
				indicatorLen := int(binary.BigEndian.Uint16(b[1:]))
				if j+3+indicatorLen > sniEnd {
					return "", ech, ErrNotApplicable
				}
				if b[0] == TlsExtension_ServerNameType_HostName {
					b, err = search.Range(base+j+3, base+j+3+indicatorLen)
					if err != nil {
						return "", ech, err
					}
					// An SNI value may not include a trailing dot.
					// https://tools.ietf.org/html/rfc6066#section-3
					// But we accept it here.
					d = strings.TrimSuffix(string(b), ".")
				}
				j += 3 + indicatorLen
			}
		}
		i = iNextField
	}
	if d == "" {
		return "", ech, ErrNotFound
	}
	return d, ech, nil
}
