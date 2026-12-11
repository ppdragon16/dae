/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package sniffing

import (
	"bytes"
	"encoding/binary"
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
	sni, ech, err := extractSniFromTls(quicutils.BuiltinBytesLocator(search[:length]))
	if err != nil {
		return "", err
	}
	if ech && IsECHPublicName(sni) {
		// The outer SNI is an ECH public name: the real destination is inside
		// the encrypted inner ClientHello. Report "domain unknown" so routing
		// falls back to the IP rules instead of trusting the decoy name.
		return "", ErrEncryptedClientHello
	}
	return sni, nil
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

func extractSniFromTls(search quicutils.Locator) (sni string, ech bool, err error) {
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

func findSniExtension(search quicutils.Locator, base, length int) (d string, ech bool, err error) {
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
			// Search HostName type SNI.
			for j, indicatorLen := i+6, 0; j+3 <= iNextField; j += indicatorLen {
				b, err = search.Range(base+j, base+j+3)
				if err != nil {
					return "", ech, err
				}
				indicatorLen = int(binary.BigEndian.Uint16(b[1:]))
				if b[0] != TlsExtension_ServerNameType_HostName {
					continue
				}
				if j+3+indicatorLen > iNextField {
					return "", ech, ErrNotApplicable
				}
				b, err = search.Range(base+j+3, base+j+3+indicatorLen)
				if err != nil {
					return "", ech, err
				}
				// An SNI value may not include a trailing dot.
				// https://tools.ietf.org/html/rfc6066#section-3
				// But we accept it here.
				d = strings.TrimSuffix(string(b), ".")
			}
		}
		i = iNextField
	}
	if d == "" {
		return "", ech, ErrNotFound
	}
	return d, ech, nil
}
