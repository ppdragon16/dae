/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package sniffing

import (
	"encoding/binary"
	"testing"
)

func buildTestTLSClientHelloBody(sni string, padLen int) []byte {
	var exts []byte
	if sni != "" {
		// server_name extension (0x0000)
		sniList := make([]byte, 3+len(sni))
		sniList[0] = 0 // host_name
		binary.BigEndian.PutUint16(sniList[1:3], uint16(len(sni)))
		copy(sniList[3:], sni)

		extData := make([]byte, 2+len(sniList))
		binary.BigEndian.PutUint16(extData[0:2], uint16(len(sniList)))
		copy(extData[2:], sniList)

		ext := make([]byte, 4+len(extData))
		binary.BigEndian.PutUint16(ext[0:2], TlsExtension_ServerName)
		binary.BigEndian.PutUint16(ext[2:4], uint16(len(extData)))
		copy(ext[4:], extData)
		exts = append(exts, ext...)
	}
	if padLen > 0 {
		// padding extension (0x0015)
		ext := make([]byte, 4+padLen)
		binary.BigEndian.PutUint16(ext[0:2], 0x0015)
		binary.BigEndian.PutUint16(ext[2:4], uint16(padLen))
		exts = append(exts, ext...)
	}

	// ClientHello body: legacy_version(2) + random(32) + sid_len(1) +
	// cipher_suites_len(2) + suite(2) + comp_len(1) + comp(1) + exts_len(2) + exts
	body := make([]byte, 0, 43+len(exts))
	body = append(body, 0x03, 0x03)             // TLS 1.2 legacy version
	body = append(body, make([]byte, 32)...)    // random
	body = append(body, 0x00)                   // session id len = 0
	body = append(body, 0x00, 0x02, 0x13, 0x01) // TLS_AES_128_GCM_SHA256
	body = append(body, 0x01, 0x00)             // null compression
	body = binary.BigEndian.AppendUint16(body, uint16(len(exts)))
	body = append(body, exts...)

	// Handshake header: type=1 + uint24 len
	hs := make([]byte, 4+len(body))
	hs[0] = HandShakeType_Hello
	hs[1] = byte(len(body) >> 16)
	hs[2] = byte(len(body) >> 8)
	hs[3] = byte(len(body))
	copy(hs[4:], body)
	return hs
}

func wrapTLSRecord(contentType byte, ver [2]byte, payload []byte) []byte {
	rec := make([]byte, 5+len(payload))
	rec[0] = contentType
	rec[1] = ver[0]
	rec[2] = ver[1]
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(payload)))
	copy(rec[5:], payload)
	return rec
}

func TestIsCompleteTlsClientHello(t *testing.T) {
	hs := buildTestTLSClientHelloBody("example.com", 0)
	full := wrapTLSRecord(ContentType_HandShake, [2]byte{0x03, 0x01}, hs)

	// Empty and short valid prefixes need more.
	if complete, more := IsCompleteTlsClientHello(nil); complete || !more {
		t.Fatalf("empty: got (%v, %v), want (false, true)", complete, more)
	}
	for _, cut := range []int{1, 2, 3, 5, 10, len(full) - 1} {
		if complete, more := IsCompleteTlsClientHello(full[:cut]); complete || !more {
			t.Fatalf("prefix[%d]: got (%v, %v), want (false, true)", cut, complete, more)
		}
	}

	// Complete single-record ClientHello.
	if complete, more := IsCompleteTlsClientHello(full); !complete || more {
		t.Fatalf("complete: got (%v, %v), want (true, false)", complete, more)
	}
	if sni, err := SniffTlsBytes(full); err != nil || sni != "example.com" {
		t.Fatalf("SniffTlsBytes = (%q, %v), want (example.com, nil)", sni, err)
	}

	// Complete ClientHello without SNI (IP-literal HTTPS) is still valid to race.
	noSNI := wrapTLSRecord(ContentType_HandShake, [2]byte{0x03, 0x03}, buildTestTLSClientHelloBody("", 0))
	if complete, more := IsCompleteTlsClientHello(noSNI); !complete || more {
		t.Fatalf("noSNI: got (%v, %v), want (true, false)", complete, more)
	}

	// Fragmented ClientHello across 2 TLS records.
	split := len(hs) / 2
	frag1 := wrapTLSRecord(ContentType_HandShake, [2]byte{0x03, 0x01}, hs[:split])
	frag2 := wrapTLSRecord(ContentType_HandShake, [2]byte{0x03, 0x03}, hs[split:])
	if complete, more := IsCompleteTlsClientHello(frag1); complete || !more {
		t.Fatalf("frag1 only: got (%v, %v), want (false, true)", complete, more)
	}
	combined := append(append([]byte(nil), frag1...), frag2...)
	if complete, more := IsCompleteTlsClientHello(combined); !complete || more {
		t.Fatalf("frag1+frag2: got (%v, %v), want (true, false)", complete, more)
	}

	// TLS 1.3 0-RTT early_data (ClientHello + ApplicationData) MUST be rejected.
	earlyData := append(append([]byte(nil), full...), wrapTLSRecord(23, [2]byte{0x03, 0x03}, []byte("POST /pay"))...)
	if complete, more := IsCompleteTlsClientHello(earlyData); complete || more {
		t.Fatalf("0-RTT early data: got (%v, %v), want (false, false)", complete, more)
	}

	// Non-TLS traffic rejected immediately.
	for _, sample := range [][]byte{
		[]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"),
		[]byte("SSH-2.0-OpenSSH_9.0\r\n"),
		{0x16, 0x03, 0x01, 0x00, 0x05, 0x02, 0x00, 0x00, 0x01, 0x00}, // ServerHello, not ClientHello
		{0x00, 0x01, 0x02, 0x03, 0x04, 0x05},
	} {
		if complete, more := IsCompleteTlsClientHello(sample); complete || more {
			t.Fatalf("non-ClientHello %q: got (%v, %v), want (false, false)", sample, complete, more)
		}
	}

	// TLS 1.1 record version (0x03 0x02) accepted consistently.
	tls11 := wrapTLSRecord(ContentType_HandShake, [2]byte{0x03, 0x02}, hs)
	if complete, more := IsCompleteTlsClientHello(tls11); !complete || more {
		t.Fatalf("TLS 1.1 record: got (%v, %v), want (true, false)", complete, more)
	}

	// Partial record whose recLen exceeds declaredLen fails fast without waiting.
	overRec := make([]byte, 5+len(hs))
	overRec[0] = ContentType_HandShake
	overRec[1] = 0x03
	overRec[2] = 0x03
	binary.BigEndian.PutUint16(overRec[3:5], uint16(len(hs)+20))
	copy(overRec[5:], hs)
	if complete, more := IsCompleteTlsClientHello(overRec[:12]); complete || more {
		t.Fatalf("overflowing partial record: got (%v, %v), want (false, false)", complete, more)
	}

	// Oversized ClientHello (> TlsRaceMaxBufferedSize) rejected.
	huge := wrapTLSRecord(ContentType_HandShake, [2]byte{0x03, 0x03}, buildTestTLSClientHelloBody("big.example", TlsRaceMaxBufferedSize))
	if complete, more := IsCompleteTlsClientHello(huge); complete || more {
		t.Fatalf("oversized: got (%v, %v), want (false, false)", complete, more)
	}
}
