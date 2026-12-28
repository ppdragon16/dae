/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package dnswire

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
)

func TestTypeAndRcodeMapsBijective(t *testing.T) {
	if len(StringToType) != len(TypeToString) {
		t.Fatalf("StringToType len %d != TypeToString len %d", len(StringToType), len(TypeToString))
	}
	for code, name := range TypeToString {
		if strings.ToUpper(name) != name {
			t.Fatalf("TypeToString[%d] = %q is not uppercase", code, name)
		}
		if got, ok := StringToType[name]; !ok || got != code {
			t.Fatalf("StringToType[%q] = (%d, %v), want %d", name, got, ok, code)
		}
	}

	if got, ok := StringToRcode["BADSIG"]; !ok || got != RcodeBadSig {
		t.Fatalf("BADSIG = (%d, %v), want %d", got, ok, RcodeBadSig)
	}
	if got, ok := StringToRcode["NOTIMPL"]; !ok || got != RcodeNotImplemented {
		t.Fatalf("NOTIMPL = (%d, %v), want %d", got, ok, RcodeNotImplemented)
	}
	if got, ok := StringToType["NSAP-PTR"]; !ok || got != TypeNSAPPTR {
		t.Fatalf("NSAP-PTR = (%d, %v), want %d", got, ok, TypeNSAPPTR)
	}
	if got, ok := StringToRcode["DSOTYPENI"]; !ok || got != RcodeStatefulTypeNotImplemented {
		t.Fatalf("DSOTYPENI = (%d, %v), want %d", got, ok, RcodeStatefulTypeNotImplemented)
	}
	if got, ok := StringToRcode["BADVERS"]; !ok || got != RcodeBadVers {
		t.Fatalf("BADVERS = (%d, %v), want %d", got, ok, RcodeBadVers)
	}
	for code, name := range RcodeToString {
		if got, ok := StringToRcode[name]; !ok || got != code {
			t.Fatalf("StringToRcode[%q] = (%d, %v), want %d", name, got, ok, code)
		}
	}
}

func TestFqdn(t *testing.T) {
	cases := map[string]string{
		"":             ".",
		".":            ".",
		"example.com":  "example.com.",
		"example.com.": "example.com.",
	}
	for in, want := range cases {
		if got := Fqdn(in); got != want {
			t.Fatalf("Fqdn(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestAppendName(t *testing.T) {
	for _, root := range []string{"", "."} {
		got, err := AppendName(nil, root)
		if err != nil || !bytes.Equal(got, []byte{0}) {
			t.Fatalf("AppendName(%q) = (%v, %v), want ([0], nil)", root, got, err)
		}
	}

	label63 := strings.Repeat("a", 63)
	if _, err := AppendName(nil, label63+".com."); err != nil {
		t.Fatalf("63-byte label failed: %v", err)
	}
	if _, err := AppendName(nil, strings.Repeat("a", 64)+".com."); err == nil {
		t.Fatal("64-byte label must fail")
	}
	if _, err := AppendName(nil, "a..b."); err == nil {
		t.Fatal("empty label must fail")
	}
	if _, err := AppendName(nil, ".example.com."); err == nil {
		t.Fatal("leading dot must fail")
	}
	tooLong := strings.Repeat(strings.Repeat("a", 60)+".", 5) + "com."
	if _, err := AppendName(nil, tooLong); err == nil {
		t.Fatal("name > 255 wire bytes must fail")
	}
}

func TestPackQuery(t *testing.T) {
	buf := make([]byte, 0, 64)
	q, err := PackQuery(buf, 0x1234, "example.com.", TypeAAAA, true)
	if err != nil {
		t.Fatalf("PackQuery: %v", err)
	}
	if len(q) == 0 || &q[0] != &buf[:cap(buf)][0] {
		t.Fatal("expected PackQuery to reuse provided buffer")
	}
	if binary.BigEndian.Uint16(q[0:2]) != 0x1234 {
		t.Fatalf("ID mismatch: %x", q[0:2])
	}
	if q[2] != 0x01 || q[3] != 0x00 {
		t.Fatalf("flags = %x %x, want 01 00", q[2], q[3])
	}
	if binary.BigEndian.Uint16(q[4:6]) != 1 {
		t.Fatalf("QDCOUNT mismatch")
	}
	name, next, err := DecodeName(q, 12)
	if err != nil || name != "example.com." {
		t.Fatalf("DecodeName = (%q, %v), want example.com.", name, err)
	}
	if binary.BigEndian.Uint16(q[next:next+2]) != TypeAAAA || binary.BigEndian.Uint16(q[next+2:next+4]) != ClassINET {
		t.Fatalf("qtype/qclass mismatch: %x", q[next:next+4])
	}

	qNoRD, err := PackQuery(nil, 0, "example.com", TypeA, false)
	if err != nil {
		t.Fatalf("PackQuery RD=false: %v", err)
	}
	if qNoRD[2] != 0x00 {
		t.Fatalf("expected RD=0, got %x", qNoRD[2])
	}
}

func TestEncodeTXTRdata(t *testing.T) {
	if got, err := EncodeTXTRdata(""); err != nil || !bytes.Equal(got, []byte{0}) {
		t.Fatalf("empty TXT = (%v, %v)", got, err)
	}
	if got, err := EncodeTXTRdata("hi"); err != nil || !bytes.Equal(got, []byte{2, 'h', 'i'}) {
		t.Fatalf("short TXT = (%v, %v)", got, err)
	}
	got255, err := EncodeTXTRdata(strings.Repeat("x", 255))
	if err != nil || len(got255) != 256 || got255[0] != 255 {
		t.Fatalf("255B TXT = len %d err %v", len(got255), err)
	}
	got300, err := EncodeTXTRdata(strings.Repeat("y", 300))
	if err != nil || len(got300) != 302 || got300[0] != 255 || got300[256] != 45 {
		t.Fatalf("300B TXT = len %d err %v", len(got300), err)
	}
}

func TestDecodeSkipAndPointerCycle(t *testing.T) {
	// Self-referencing pointer loop at offset 12.
	loop := make([]byte, 14)
	loop[12], loop[13] = 0xc0, 0x0c
	if _, _, err := DecodeName(loop, 12); err == nil {
		t.Fatal("DecodeName must reject pointer cycle")
	}
	if _, err := SkipName(loop, 12); err == nil {
		t.Fatal("SkipName must reject self-referencing pointer")
	}
	// Header pointer (ptr < 12) and forward pointer (ptr > off).
	hdrPtr := make([]byte, 14)
	hdrPtr[12], hdrPtr[13] = 0xc0, 0x00
	if _, err := SkipName(hdrPtr, 12); err == nil {
		t.Fatal("SkipName must reject pointer into header")
	}
	fwdPtr := make([]byte, 16)
	fwdPtr[12], fwdPtr[13] = 0xc0, 0x0e
	fwdPtr[14] = 0x00
	if _, err := SkipName(fwdPtr, 12); err == nil {
		t.Fatal("SkipName must reject forward pointer")
	}
	if _, _, err := DecodeName(fwdPtr, 12); err == nil {
		t.Fatal("DecodeName must reject forward pointer")
	}
	// Reserved label type (0x40).
	reserved := []byte{0x40, 0x01, 0x00}
	if _, err := SkipName(reserved, 0); err == nil {
		t.Fatal("SkipName must reject reserved label bits")
	}
	if _, _, err := DecodeName(reserved, 0); err == nil {
		t.Fatal("DecodeName must reject reserved label bits")
	}
	// Max wire name length: 255 bytes valid (63.63.63.61.), 256 bytes rejected (63.63.63.62.).
	valid255, err := AppendName(nil, strings.Repeat("a", 63)+"."+strings.Repeat("b", 63)+"."+strings.Repeat("c", 63)+"."+strings.Repeat("d", 61)+".")
	if err != nil || len(valid255) != 255 {
		t.Fatalf("expected 255B valid wire name, got len=%d err=%v", len(valid255), err)
	}
	if _, _, err := DecodeName(valid255, 0); err != nil {
		t.Fatalf("DecodeName rejected valid 255B wire name: %v", err)
	}
	invalid256 := append(append([]byte(nil), valid255[:len(valid255)-63]...), 62)
	invalid256 = append(invalid256, bytes.Repeat([]byte{'d'}, 62)...)
	invalid256 = append(invalid256, 0)
	if len(invalid256) != 256 {
		t.Fatalf("test setup: len=%d, want 256", len(invalid256))
	}
	if _, _, err := DecodeName(invalid256, 0); err == nil {
		t.Fatal("DecodeName must reject 256B wire name")
	}
	// Truncated RR.
	if _, err := SkipRR([]byte{0x00, 0x00, 0x01}, 0); err == nil {
		t.Fatal("SkipRR must reject truncated RR")
	}
	// Truncated packet claiming 65535 answers must not panic or over-allocate.
	hugeCount := make([]byte, 12)
	binary.BigEndian.PutUint16(hugeCount[6:8], 65535)
	if got := FormatAnswers(hugeCount); !strings.HasPrefix(got, "FormatDnsRsc: unpack failed:") {
		t.Fatalf("unexpected result for huge ANCOUNT: %q", got)
	}
}

func TestFormatAnswers(t *testing.T) {
	// Build a response with A, AAAA, CNAME (compressed), TXT, and MX answers.
	var msg []byte
	var hdr [12]byte
	binary.BigEndian.PutUint16(hdr[4:6], 1) // QDCOUNT=1
	binary.BigEndian.PutUint16(hdr[6:8], 5) // ANCOUNT=5
	msg = append(msg, hdr[:]...)
	msg, _ = AppendName(msg, "example.com.")
	msg = append(msg, 0, byte(TypeA), 0, byte(ClassINET))

	appendRR := func(owner []byte, rrtype uint16, rdata []byte) {
		msg = append(msg, owner...)
		var meta [10]byte
		binary.BigEndian.PutUint16(meta[0:2], rrtype)
		binary.BigEndian.PutUint16(meta[2:4], ClassINET)
		binary.BigEndian.PutUint32(meta[4:8], 60)
		binary.BigEndian.PutUint16(meta[8:10], uint16(len(rdata)))
		msg = append(msg, meta[:]...)
		msg = append(msg, rdata...)
	}

	ptr := []byte{0xc0, 0x0c}
	appendRR(ptr, TypeA, []byte{203, 0, 113, 1})
	appendRR(ptr, TypeAAAA, []byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1})
	appendRR(ptr, TypeCNAME, []byte{3, 'w', 'w', 'w', 0xc0, 0x0c})
	txt, _ := EncodeTXTRdata("v=spf1")
	appendRR(ptr, TypeTXT, txt)
	mx := []byte{0, 10, 4, 'm', 'a', 'i', 'l', 0xc0, 0x0c}
	appendRR(ptr, TypeMX, mx)

	got := FormatAnswers(msg)
	for _, want := range []string{
		"example.com.(A): 203.0.113.1",
		"example.com.(AAAA): 2001:db8::1",
		"example.com.(CNAME): www.example.com.",
		`example.com.(TXT): "v=spf1"`,
		"example.com.(MX): 10 mail.example.com.",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("FormatAnswers() = %q, missing %q", got, want)
		}
	}

	bad := FormatAnswers([]byte{1, 2, 3})
	if !strings.HasPrefix(bad, "FormatDnsRsc: unpack failed:") {
		t.Fatalf("unexpected error format: %q", bad)
	}
}
