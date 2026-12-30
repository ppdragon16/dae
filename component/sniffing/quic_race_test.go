/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package sniffing

import (
	"crypto"
	"crypto/aes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/component/sniffing/internal/quicutils"
	utls "github.com/refraction-networking/utls"
)

func buildSyntheticQuicPacket(firstByte byte, version uint32, dcid, scid, token, payload []byte) []byte {
	var pkt []byte
	pkt = append(pkt, firstByte)
	var vbuf [4]byte
	binary.BigEndian.PutUint32(vbuf[:], version)
	pkt = append(pkt, vbuf[:]...)
	pkt = append(pkt, byte(len(dcid)))
	pkt = append(pkt, dcid...)
	pkt = append(pkt, byte(len(scid)))
	pkt = append(pkt, scid...)
	if token != nil || ((version == 1 || (version&0xff000000) == 0xff000000) && firstByte&0x30 == 0x00) || (version == 0x6b3343cf && firstByte&0x30 == 0x10) {
		pkt = append(pkt, byte(len(token)))
		pkt = append(pkt, token...)
	}
	// Single-byte varint length (valid for len(payload) < 64) or 2-byte varint.
	if len(payload) < 64 {
		pkt = append(pkt, byte(len(payload)))
	} else {
		pkt = append(pkt, byte(0x40|((len(payload)>>8)&0x3f)), byte(len(payload)&0xff))
	}
	pkt = append(pkt, payload...)
	return pkt
}

func appendQuicVarint(dst []byte, v int) []byte {
	if v < 64 {
		return append(dst, byte(v))
	}
	return append(dst, byte(0x40|((v>>8)&0x3f)), byte(v&0xff))
}

func buildSyntheticQuicInitialEncrypted(t *testing.T, versionRaw uint32, dcid, cryptoStreamData []byte, corruptTag bool) []byte {
	t.Helper()
	return buildSyntheticQuicInitialEncryptedAt(t, versionRaw, dcid, 0, cryptoStreamData, corruptTag)
}

func buildSyntheticQuicInitialEncryptedAt(t *testing.T, versionRaw uint32, dcid []byte, cryptoOffset int, cryptoStreamData []byte, corruptTag bool) []byte {
	t.Helper()
	ver, err := quicutils.ParseVersion(versionRaw)
	if err != nil {
		t.Fatalf("ParseVersion(%#x): %v", versionRaw, err)
	}
	// Derive client Initial keys matching quicutils.NewKeys (RFC 9001).
	initialSecret := utls.HKDFExtract(crypto.SHA256, dcid, ver.InitialSalt())
	clientSecret := utls.HKDFExpandLabel(crypto.SHA256, initialSecret, quicutils.InitialClientLabel, nil, 32)
	key := utls.HKDFExpandLabel(crypto.SHA256, clientSecret, ver.KeyLabel(), nil, 16)
	iv := utls.HKDFExpandLabel(crypto.SHA256, clientSecret, ver.IvLabel(), nil, 12)
	hpKey := utls.HKDFExpandLabel(crypto.SHA256, clientSecret, ver.HpLabel(), nil, 16)

	aead, err := common.NewGcm(key)
	if err != nil {
		t.Fatalf("NewGcm: %v", err)
	}
	hpBlock, err := aes.NewCipher(hpKey)
	if err != nil {
		t.Fatalf("aes.NewCipher: %v", err)
	}

	// Build CRYPTO frame: type=0x06, offset (varint), length (varint), data.
	plaintext := []byte{0x06}
	plaintext = appendQuicVarint(plaintext, cryptoOffset)
	plaintext = appendQuicVarint(plaintext, len(cryptoStreamData))
	plaintext = append(plaintext, cryptoStreamData...)
	// Ensure sample (offset 4 from PN start) has >= 16 bytes of ciphertext.
	for len(plaintext)+aead.Overhead() < quicutils.SampleSize {
		plaintext = append(plaintext, 0x00)
	}

	// Use 4-byte packet number 0x00000001.
	pn := []byte{0x00, 0x00, 0x00, 0x01}
	firstByte := byte(0xc0) | (quicutils.InitialTypeBits(ver) << QuicFlag_LongPacketType) | byte(len(pn)-1)
	pktLen := len(pn) + len(plaintext) + aead.Overhead()

	var hdr []byte
	hdr = append(hdr, firstByte)
	var vbuf [4]byte
	binary.BigEndian.PutUint32(vbuf[:], versionRaw)
	hdr = append(hdr, vbuf[:]...)
	hdr = append(hdr, byte(len(dcid)))
	hdr = append(hdr, dcid...)
	hdr = append(hdr, 0x00) // scid len = 0
	hdr = append(hdr, 0x00) // token len = 0
	hdr = appendQuicVarint(hdr, pktLen)
	pnOffset := len(hdr)
	hdr = append(hdr, pn...)

	nonce := make([]byte, len(iv))
	copy(nonce, iv)
	for i := range pn {
		nonce[len(nonce)-len(pn)+i] ^= pn[i]
	}
	ct := aead.Seal(nil, nonce, plaintext, hdr)
	if corruptTag {
		ct[len(ct)-1] ^= 0xff
	}

	// Apply header protection.
	var mask [16]byte
	hpBlock.Encrypt(mask[:], ct[:quicutils.SampleSize])
	hdr[0] ^= mask[0] & 0x0f
	for i := range pn {
		hdr[pnOffset+i] ^= mask[1+i]
	}
	return append(hdr, ct...)
}

func buildMinimalTLSClientHelloPayload(totalBodyLen int) []byte {
	// ClientHello header (4B) + legacy_version TLS 1.2 (2B) + random (32B) + sid_len(1) + cs_len(2)+cs(2) + cm_len(1)+cm(1) + ext_len(2).
	if totalBodyLen < 43 {
		totalBodyLen = 43
	}
	hello := make([]byte, 4+totalBodyLen)
	hello[0] = HandShakeType_Hello
	hello[1] = byte(totalBodyLen >> 16)
	hello[2] = byte(totalBodyLen >> 8)
	hello[3] = byte(totalBodyLen)
	hello[4] = Version_Tls1_2[0]
	hello[5] = Version_Tls1_2[1]
	// Minimal cipher suite and compression method after 32B random (offset 38).
	hello[38] = 0x00 // session_id len
	hello[39] = 0x00
	hello[40] = 0x02 // cipher_suites len = 2
	hello[41] = 0x13
	hello[42] = 0x01 // TLS_AES_128_GCM_SHA256
	hello[43] = 0x01 // compression_methods len = 1
	hello[44] = 0x00 // null compression
	extLen := len(hello) - 47
	binary.BigEndian.PutUint16(hello[45:47], uint16(extLen))
	if extLen >= 4 {
		// Use TLS padding extension (type 0x0015) so extractSniFromTls sees a
		// well-formed SNI-less extension block rather than a 0-length server_name.
		binary.BigEndian.PutUint16(hello[47:49], 0x0015)
		binary.BigEndian.PutUint16(hello[49:51], uint16(extLen-4))
	}
	return hello
}

func TestIsRaceSafeQuicInitialDatagram(t *testing.T) {
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	validPayload := make([]byte, 24) // >= 4 (PN) + 16 (sample)

	v1Init := buildSyntheticQuicPacket(0xc3, 1, dcid, nil, nil, validPayload)
	v2Init := buildSyntheticQuicPacket(0xd3, 0x6b3343cf, dcid, nil, nil, validPayload)
	v1ZeroRTT := buildSyntheticQuicPacket(0xd3, 1, dcid, nil, nil, validPayload)
	v2ZeroRTT := buildSyntheticQuicPacket(0xe3, 0x6b3343cf, dcid, nil, nil, validPayload)
	v1Handshake := buildSyntheticQuicPacket(0xe3, 1, dcid, nil, nil, validPayload)
	shortHdr := append([]byte{0x40}, make([]byte, 32)...)

	tests := []struct {
		name string
		data []byte
		want bool
	}{
		{"QuicStream3 fixture", QuicStream3, true},
		{"QuicStream2_1 fixture", QuicStream2_1, true},
		{"QuicStream2_2 fixture", QuicStream2_2, true},
		{"synthetic v1 initial", v1Init, true},
		{"synthetic v2 initial", v2Init, true},
		{"synthetic draft initial", buildSyntheticQuicPacket(0xc3, 0xff00001d, dcid, nil, nil, validPayload), true},
		{"v1 initial with token", buildSyntheticQuicPacket(0xc3, 1, dcid, nil, []byte{0xaa, 0xbb, 0xcc, 0xdd}, validPayload), true},
		{"v1 initial with zero padding", append(append([]byte(nil), v1Init...), 0, 0, 0, 0), true},
		{"coalesced v1 initial + 0-RTT", append(append([]byte(nil), v1Init...), v1ZeroRTT...), false},
		{"coalesced v2 initial + 0-RTT", append(append([]byte(nil), v2Init...), v2ZeroRTT...), false},
		{"coalesced v1 initial + Handshake", append(append([]byte(nil), v1Init...), v1Handshake...), false},
		{"coalesced v1 initial + short header", append(append([]byte(nil), v1Init...), shortHdr...), false},
		{"non-zero trailing after zero padding", append(append([]byte(nil), v1Init...), 0, 0, 1, 0), false},
		{"standalone v1 0-RTT", v1ZeroRTT, false},
		{"standalone v2 0-RTT", v2ZeroRTT, false},
		{"standalone v1 Handshake", v1Handshake, false},
		{"standalone v2 Retry", buildSyntheticQuicPacket(0xc0, 0x6b3343cf, dcid, nil, nil, validPayload), false},
		{"short header", shortHdr, false},
		{"wireguard handshake init", []byte{0x01, 0x00, 0x00, 0x00, 0xaa, 0xbb, 0xcc, 0xdd}, false},
		{"tls clienthello", []byte{0x16, 0x03, 0x01, 0x00, 0x40, 0x00, 0x00, 0x00}, false},
		{"dns query", []byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, false},
		{"dcid len > 20", buildSyntheticQuicPacket(0xc3, 1, make([]byte, 21), nil, nil, validPayload), false},
		{"scid len > 20", buildSyntheticQuicPacket(0xc3, 1, dcid, make([]byte, 21), nil, validPayload), false},
		{"pktLen < 20", buildSyntheticQuicPacket(0xc3, 1, dcid, nil, nil, make([]byte, 19)), false},
		{"truncated length", v1Init[:len(v1Init)-1], false},
		{"fixed bit cleared", buildSyntheticQuicPacket(0x83, 1, dcid, nil, nil, validPayload), false},
		{"empty", nil, false},
	}
	for _, tc := range tests {
		if got := IsRaceSafeQuicInitialDatagram(tc.data); got != tc.want {
			t.Errorf("%s: IsRaceSafeQuicInitialDatagram = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestSnifferQuicRaceStatus(t *testing.T) {
	t.Run("QuicStream3 complete via SniffUdp", func(t *testing.T) {
		s := NewPacketSniffer(QuicStream3)
		defer s.Close()
		if _, err := s.SniffUdp(); err != nil {
			t.Fatalf("SniffUdp: %v", err)
		}
		if s.NeedMore() || !s.IsQuicRaceReady() {
			t.Fatalf("got needMore=%v raceReady=%v, want false/true", s.NeedMore(), s.IsQuicRaceReady())
		}
	})

	t.Run("QuicStream2 fragmented in-order", func(t *testing.T) {
		s := NewPacketSniffer(QuicStream2_1)
		defer s.Close()
		_, _ = s.SniffUdp()
		if !s.NeedMore() || s.IsQuicRaceReady() {
			t.Fatal("expected NeedMore and !IsQuicRaceReady after packet 1")
		}
		s.AppendData(QuicStream2_2)
		if d, err := s.SniffUdp(); err != nil || d == "" {
			t.Fatalf("SniffUdp packet 2: domain=%q err=%v", d, err)
		}
		if s.NeedMore() || !s.IsQuicRaceReady() {
			t.Fatal("expected !NeedMore and IsQuicRaceReady() == true after packet 2")
		}
	})

	t.Run("QuicStream2 fragmented out-of-order", func(t *testing.T) {
		s := NewPacketSniffer(QuicStream2_2)
		defer s.Close()
		_, _ = s.SniffUdp()
		if !s.NeedMore() || s.IsQuicRaceReady() {
			t.Fatal("expected NeedMore and !IsQuicRaceReady after out-of-order packet 1")
		}
		s.AppendData(QuicStream2_1)
		if d, err := s.SniffUdp(); err != nil || d == "" {
			t.Fatalf("SniffUdp packet 2: domain=%q err=%v", d, err)
		}
		if s.NeedMore() || !s.IsQuicRaceReady() {
			t.Fatal("expected !NeedMore and IsQuicRaceReady() == true after out-of-order packet 2")
		}
	})

	t.Run("coalesced QuicStream3 + 0-RTT still sniffs SNI but rejects race", func(t *testing.T) {
		block1End, ok := parseQuicInitialBlockEnd(QuicStream3)
		if !ok {
			t.Fatal("parseQuicInitialBlockEnd(QuicStream3) failed")
		}
		v1ZeroRTT := buildSyntheticQuicPacket(0xd3, 1, []byte{1, 2, 3, 4, 5, 6, 7, 8}, nil, nil, make([]byte, 24))
		coalesced := append(append([]byte(nil), QuicStream3[:block1End]...), v1ZeroRTT...)

		s := NewPacketSniffer(coalesced)
		defer s.Close()
		d, err := s.SniffUdp()
		if err != nil || d == "" {
			t.Fatalf("SniffUdp should still extract SNI from coalesced packet, got domain=%q err=%v", d, err)
		}
		if s.IsQuicRaceReady() {
			t.Fatal("coalesced Initial+0-RTT must NOT be race-ready")
		}
	})

	t.Run("multi-packet rejects coalesced 0-RTT in packet 2", func(t *testing.T) {
		v1ZeroRTT := buildSyntheticQuicPacket(0xd3, 1, []byte{1, 2, 3, 4, 5, 6, 7, 8}, nil, nil, make([]byte, 24))
		pkt2 := append(append([]byte(nil), QuicStream2_2...), v1ZeroRTT...)

		s := NewPacketSniffer(QuicStream2_1)
		defer s.Close()
		_, _ = s.SniffUdp()
		if !s.NeedMore() {
			t.Fatal("expected NeedMore after packet 1")
		}
		s.AppendData(pkt2)
		_, _ = s.SniffUdp()
		if s.IsQuicRaceReady() {
			t.Fatal("packet 2 with coalesced 0-RTT must NOT be race-ready")
		}
	})

	t.Run("synthetic QUIC v2 and SNI-less v1 Initial accepted", func(t *testing.T) {
		hello := buildMinimalTLSClientHelloPayload(64)
		dcid := []byte{0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04}

		for _, ver := range []uint32{0x6b3343cf, 1} {
			pkt := buildSyntheticQuicInitialEncrypted(t, ver, dcid, hello, false)
			s := NewPacketSniffer(pkt)
			_, err := s.SniffUdp()
			needMore := s.NeedMore()
			raceReady := s.IsQuicRaceReady()
			s.Close()
			if !IsSniffingError(err) {
				t.Fatalf("version %#x SniffUdp: err = %v, want sniffing error", ver, err)
			}
			if needMore || !raceReady {
				t.Fatalf("version %#x SniffUdp: needMore=%v raceReady=%v, want false/true", ver, needMore, raceReady)
			}
		}
	})

	t.Run("corrupted AEAD tag rejected", func(t *testing.T) {
		hello := buildMinimalTLSClientHelloPayload(64)
		dcid := []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}
		bad := buildSyntheticQuicInitialEncrypted(t, 1, dcid, hello, true)

		s := NewPacketSniffer(bad)
		defer s.Close()
		_, _ = s.SniffUdp()
		if s.IsQuicRaceReady() {
			t.Fatal("corrupted AEAD tag must NOT be race-ready")
		}
	})

	t.Run("coalesced valid Initial + bad-AEAD Initial rejected", func(t *testing.T) {
		// Trim QuicStream3's trailing zero padding to its exact Initial block end
		// so the second Initial packet is coalesced immediately after block 1.
		block1End, ok := parseQuicInitialBlockEnd(QuicStream3)
		if !ok {
			t.Fatal("parseQuicInitialBlockEnd(QuicStream3) failed")
		}
		hello := buildMinimalTLSClientHelloPayload(64)
		bad2 := buildSyntheticQuicInitialEncrypted(t, 1, []byte{9, 8, 7, 6, 5, 4, 3, 2}, hello, true)
		coalesced := append(append([]byte(nil), QuicStream3[:block1End]...), bad2...)

		if !IsRaceSafeQuicInitialDatagram(coalesced) {
			t.Fatal("expected structural datagram check to pass before AEAD validation")
		}

		s := NewPacketSniffer(coalesced)
		defer s.Close()
		d, err := s.SniffUdp()
		if err != nil || d == "" {
			t.Fatalf("SniffUdp should still extract SNI from block 1, got domain=%q err=%v", d, err)
		}
		if s.IsQuicRaceReady() {
			t.Fatal("SniffUdp + IsQuicRaceReady must reject bad trailing Initial block")
		}
	})

	t.Run("3-packet QUIC Initial (2400-3600B) buffers through packet 2 and races on packet 3", func(t *testing.T) {
		hello := buildMinimalTLSClientHelloPayload(2800)
		dcid := []byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}
		pkt1 := buildSyntheticQuicInitialEncryptedAt(t, 1, dcid, 0, hello[:1150], false)
		pkt2 := buildSyntheticQuicInitialEncryptedAt(t, 1, dcid, 1150, hello[1150:2300], false)
		pkt3 := buildSyntheticQuicInitialEncryptedAt(t, 1, dcid, 2300, hello[2300:], false)

		s := NewPacketSniffer(pkt1)
		defer s.Close()
		_, _ = s.SniffUdp()
		if !s.NeedMore() || s.IsQuicRaceReady() {
			t.Fatalf("after pkt1: needMore=%v raceReady=%v, want true/false", s.NeedMore(), s.IsQuicRaceReady())
		}
		s.AppendData(pkt2)
		_, _ = s.SniffUdp()
		if !s.NeedMore() || s.IsQuicRaceReady() {
			t.Fatalf("after pkt2 (>1500B, <3600B): needMore=%v raceReady=%v, want true/false", s.NeedMore(), s.IsQuicRaceReady())
		}
		s.AppendData(pkt3)
		_, _ = s.SniffUdp()
		if s.NeedMore() || !s.IsQuicRaceReady() {
			t.Fatalf("after pkt3: needMore=%v raceReady=%v, want false/true", s.NeedMore(), s.IsQuicRaceReady())
		}
	})

	t.Run("incomplete QUIC Initial exceeding 3600B wire cap stops buffering", func(t *testing.T) {
		hello := buildMinimalTLSClientHelloPayload(4500)
		dcid := []byte{0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28}
		pkt1 := buildSyntheticQuicInitialEncryptedAt(t, 1, dcid, 0, hello[:1250], false)
		pkt2 := buildSyntheticQuicInitialEncryptedAt(t, 1, dcid, 1250, hello[1250:2500], false)
		pkt3 := buildSyntheticQuicInitialEncryptedAt(t, 1, dcid, 2500, hello[2500:3750], false)

		s := NewPacketSniffer(pkt1)
		defer s.Close()
		_, _ = s.SniffUdp()
		s.AppendData(pkt2)
		_, _ = s.SniffUdp()
		s.AppendData(pkt3)
		_, _ = s.SniffUdp()
		if s.NeedMore() || s.IsQuicRaceReady() {
			t.Fatalf("after >3600B incomplete: needMore=%v raceReady=%v, want false/false", s.NeedMore(), s.IsQuicRaceReady())
		}
	})

	t.Run("ECH QUIC Initial returns ErrEncryptedClientHello and is race-ready", func(t *testing.T) {
		defer resetECHPublicNames()
		RegisterECHConfigList(buildECHConfigList("public.example.net"))

		// Strip the 5-byte TLS record header to get the raw ClientHello handshake message.
		hello := buildClientHello("public.example.net", true)[5:]
		dcid := []byte{0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38}
		pkt := buildSyntheticQuicInitialEncrypted(t, 1, dcid, hello, false)

		s := NewPacketSniffer(pkt)
		defer s.Close()
		d, err := s.SniffUdp()
		if d != "" || !errors.Is(err, ErrEncryptedClientHello) {
			t.Fatalf("SniffUdp ECH: domain=%q err=%v, want empty/ErrEncryptedClientHello", d, err)
		}
		if s.NeedMore() || !s.IsQuicRaceReady() {
			t.Fatalf("SniffUdp ECH: needMore=%v raceReady=%v, want false/true", s.NeedMore(), s.IsQuicRaceReady())
		}
	})
}
