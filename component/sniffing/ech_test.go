/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package sniffing

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
	"time"
)

// buildECHConfigList encodes an ECHConfigList (RFC 9849) carrying a single
// ECHConfig whose public_name is name. Only the fields the parser walks are
// meaningful; the key material is filler.
func buildECHConfigList(name string) []byte {
	contents := []byte{0x2a}                            // config_id
	contents = append(contents, 0x00, 0x20)             // kem_id = X25519
	contents = append(contents, 0x00, 0x20)             // public_key length
	contents = append(contents, make([]byte, 0x20)...)  // public_key
	contents = append(contents, 0x00, 0x04)             // cipher_suites length
	contents = append(contents, 0x00, 0x01, 0x00, 0x01) // kdf_id, aead_id
	contents = append(contents, 0x00)                   // maximum_name_length
	contents = append(contents, byte(len(name)))
	contents = append(contents, name...)
	contents = append(contents, 0x00, 0x00) // extensions length

	config := []byte{0xfe, 0x0d} // version
	config = append(config, byte(len(contents)>>8), byte(len(contents)))
	config = append(config, contents...)

	list := []byte{byte(len(config) >> 8), byte(len(config))}
	return append(list, config...)
}

// buildClientHello builds a minimal TLS 1.2 ClientHello record with the given
// SNI and, when withECH is set, a syntactically plausible encrypted_client_hello
// extension.
func buildClientHello(sni string, withECH bool) []byte {
	var exts []byte
	// server_name (type 0): a 2-byte server_name_list length, then one
	// host_name entry (type 0, 2-byte name length, name).
	body := []byte{0x00, 0x00, 0x00, byte(len(sni) >> 8), byte(len(sni))}
	body = append(body, sni...)
	binary.BigEndian.PutUint16(body[:2], uint16(len(body)-2))
	exts = append(exts, 0x00, 0x00, byte(len(body)>>8), byte(len(body)))
	exts = append(exts, body...)
	if withECH {
		// ECHClientHello: type=outer(0), cipher_suite(4), config_id(1),
		// enc<2+0>, payload<2+3>.
		payload := []byte{0x00, 0x00, 0x01, 0x00, 0x01, 0x2a, 0x00, 0x00, 0x00, 0x03, 0x01, 0x02, 0x03}
		exts = append(exts, 0xfe, 0x0d, byte(len(payload)>>8), byte(len(payload)))
		exts = append(exts, payload...)
	}

	hello := []byte{0x03, 0x03}                   // legacy_version
	hello = append(hello, make([]byte, 32)...)    // random
	hello = append(hello, 0x00)                   // session_id length
	hello = append(hello, 0x00, 0x02, 0x13, 0x01) // cipher_suites
	hello = append(hello, 0x01, 0x00)             // compression methods
	hello = append(hello, byte(len(exts)>>8), byte(len(exts)))
	hello = append(hello, exts...)

	handshake := []byte{0x01, byte(len(hello) >> 16), byte(len(hello) >> 8), byte(len(hello))}
	handshake = append(handshake, hello...)
	record := []byte{0x16, 0x03, 0x01, byte(len(handshake) >> 8), byte(len(handshake))}
	return append(record, handshake...)
}

func TestECHConfigListPublicNames(t *testing.T) {
	raw := buildECHConfigList("public.example.net")
	names := echConfigListPublicNames(raw)
	if len(names) != 1 || names[0] != "public.example.net" {
		t.Fatalf("public names = %v, want [public.example.net]", names)
	}
	// A truncated list must not produce bogus names.
	if names := echConfigListPublicNames(raw[:len(raw)-3]); len(names) != 0 {
		t.Fatalf("truncated list yielded %v", names)
	}
	if names := echConfigListPublicNames(nil); names != nil {
		t.Fatalf("nil list yielded %v", names)
	}
}

func TestIsECHPublicName(t *testing.T) {
	defer resetECHPublicNames()
	if IsECHPublicName("public.example.net") {
		t.Fatal("name known before registration")
	}
	RegisterECHConfigList(buildECHConfigList("Public.Example.NET."))
	if !IsECHPublicName("public.example.net") {
		t.Fatal("registered public name not recognized")
	}
	if IsECHPublicName("www.example.com") {
		t.Fatal("unrelated name recognized as a public name")
	}
}

// TestSniffTlsECH pins the three ClientHello shapes:
//   - real ECH: outer SNI is a known public name -> domain unknown (ErrECH)
//   - GREASE ECH: outer SNI is the real name -> the domain is sniffed
//   - no ECH: unchanged behaviour
func TestSniffTlsECH(t *testing.T) {
	defer resetECHPublicNames()
	RegisterECHConfigList(buildECHConfigList("public.example.net"))

	t.Run("real ECH", func(t *testing.T) {
		s := NewStreamSniffer(bytes.NewReader(buildClientHello("public.example.net", true)), time.Second)
		d, err := s.SniffTcp()
		if !errors.Is(err, ErrEncryptedClientHello) {
			t.Fatalf("SniffTcp() = %q, %v, want ErrEncryptedClientHello", d, err)
		}
	})

	t.Run("GREASE ECH keeps the real SNI", func(t *testing.T) {
		s := NewStreamSniffer(bytes.NewReader(buildClientHello("www.example.com", true)), time.Second)
		d, err := s.SniffTcp()
		if err != nil {
			t.Fatalf("SniffTcp() error = %v", err)
		}
		if d != "www.example.com" {
			t.Fatalf("SniffTcp() = %q, want www.example.com", d)
		}
	})

	t.Run("no ECH", func(t *testing.T) {
		s := NewStreamSniffer(bytes.NewReader(buildClientHello("www.example.com", false)), time.Second)
		d, err := s.SniffTcp()
		if err != nil || d != "www.example.com" {
			t.Fatalf("SniffTcp() = %q, %v", d, err)
		}
	})
}

// TestSniffTlsECHWithoutRegistry pins that an ECH extension alone never hides
// the SNI: without a registered public name the outer name is genuine (this is
// what Chrome's GREASE ECH looks like, e.g. the Telegram sample in tls_test.go).
func TestSniffTlsECHWithoutRegistry(t *testing.T) {
	s := NewStreamSniffer(bytes.NewReader(buildClientHello("web.telegram.org", true)), time.Second)
	d, err := s.SniffTcp()
	if err != nil || d != "web.telegram.org" {
		t.Fatalf("SniffTcp() = %q, %v; want the outer SNI", d, err)
	}
}

// TestBuildClientHelloSanity guards the test helper itself: the SNI must be
// readable without ECH and the ECH extension must be present when asked for.
func TestBuildClientHelloSanity(t *testing.T) {
	plain := buildClientHello("www.example.com", false)
	if !bytes.Contains(plain, []byte("www.example.com")) {
		t.Fatal("helper did not embed the SNI")
	}
	withECH := buildClientHello("www.example.com", true)
	if !bytes.Contains(withECH, []byte{0xfe, 0x0d}) {
		t.Fatal("helper did not embed the ECH extension")
	}
	if binary.BigEndian.Uint16(withECH[3:5]) != uint16(len(withECH)-5) {
		t.Fatal("record length mismatch")
	}
}
