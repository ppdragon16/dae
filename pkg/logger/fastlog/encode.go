/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package fastlog

import (
	"net/netip"
	"strconv"
	"unicode/utf8"
)

// All append functions return the extended slice and perform zero
// heap allocations (the compiler keeps scratch data on the stack).

// ---- header helpers ----

// appendTs appends:  time="Jan 02 15:04:05"
func appendTs(buf, ts []byte) []byte {
	buf = append(buf, `time="`...)
	buf = append(buf, ts...)
	buf = append(buf, '"')
	return buf
}

// appendLvl appends:  level=info
func appendLvl(buf []byte) []byte {
	return append(buf, " level=info"...)
}

// ---- field helpers ----

// appendStr appends:  key=val  (val quoted when it contains special chars,
// matching prefixed.TextFormatter.needsQuoting).
func appendStr(buf []byte, key, val string) []byte {
	buf = append(buf, ' ')
	buf = append(buf, key...)
	buf = append(buf, '=')
	if needsQuote(val) {
		buf = strconv.AppendQuote(buf, val)
	} else {
		buf = append(buf, val...)
	}
	return buf
}

// appendAddrPortField appends:  key="1.2.3.4:5678"  without allocating
// (netip.AddrPort.AppendTo writes straight into the buffer).
func appendAddrPortField(buf []byte, key string, ap netip.AddrPort) []byte {
	buf = append(buf, ' ')
	buf = append(buf, key...)
	buf = append(buf, `="`...)
	buf = ap.AppendTo(buf)
	buf = append(buf, '"')
	return buf
}

// appendHexField appends:  key="16 03 01 02 00"  without allocating.
func appendHexField(buf []byte, key string, b []byte) []byte {
	buf = append(buf, ' ')
	buf = append(buf, key...)
	buf = append(buf, `="`...)
	for i, c := range b {
		if i > 0 {
			buf = append(buf, ' ')
		}
		buf = append(buf, hexDigits[c>>4], hexDigits[c&0xF])
	}
	buf = append(buf, '"')
	return buf
}

// appendUint appends:  key=123  (zero alloc via strconv.AppendUint)
func appendUint(buf []byte, key string, v uint32) []byte {
	buf = append(buf, ' ')
	buf = append(buf, key...)
	buf = append(buf, '=')
	buf = strconv.AppendUint(buf, uint64(v), 10)
	return buf
}

// appendUint16 appends:  key=123  for uint16 values
func appendUint16(buf []byte, key string, v uint16) []byte {
	buf = append(buf, ' ')
	buf = append(buf, key...)
	buf = append(buf, '=')
	buf = strconv.AppendUint(buf, uint64(v), 10)
	return buf
}

// appendBool appends:  key=true  or  key=false
func appendBool(buf []byte, key string, v bool) []byte {
	buf = append(buf, ' ')
	buf = append(buf, key...)
	buf = append(buf, '=')
	if v {
		buf = append(buf, "true"...)
	} else {
		buf = append(buf, "false"...)
	}
	return buf
}

// ---- raw-type formatting helpers (zero alloc) ----

const hexDigits = "0123456789abcdef"

// appendMac appends a MAC address formatted as "aa:bb:cc:dd:ee:ff".
func appendMac(buf []byte, mac [6]uint8) []byte {
	for i, b := range mac {
		buf = append(buf, hexDigits[b>>4], hexDigits[b&0xf])
		if i < 5 {
			buf = append(buf, ':')
		}
	}
	return buf
}

// appendPname appends the process name, trimming trailing null bytes.
func appendPname(buf []byte, pname [16]uint8) []byte {
	end := 16
	for i, b := range pname {
		if b == 0 {
			end = i
			break
		}
	}
	buf = append(buf, pname[:end]...)
	return buf
}

// appendAddrPort appends an address:port using netip.AddrPort.AppendTo
// (IPv4: "1.2.3.4:443", IPv6: "[::1]:443").
func appendAddrPort(buf []byte, ap netip.AddrPort) []byte {
	return ap.AppendTo(buf)
}

// appendSource appends the source address for display. If src.Addr() == dst,
// outputs "localhost:port"; otherwise outputs the full address:port.
// Mirrors control.RefineSourceToShow.
func appendSource(buf []byte, src netip.AddrPort, dst netip.Addr) []byte {
	if src.Addr() == dst {
		buf = append(buf, "localhost:"...)
		buf = strconv.AppendUint(buf, uint64(src.Port()), 10)
	} else {
		buf = src.AppendTo(buf)
	}
	return buf
}

// appendUpper appends an ASCII-uppercased copy of s.
func appendUpper(buf []byte, s string) []byte {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' {
			c -= 32
		}
		buf = append(buf, c)
	}
	return buf
}

// ---- field-level helpers with quoting ----

// appendPnameField appends " pname=..." with quoting if needed.
// Scans once to find the null terminator and check for special chars.
func appendPnameField(buf []byte, pname [16]uint8) []byte {
	end := 16
	needsQ := false
	for i, b := range pname {
		if b == 0 {
			end = i
			break
		}
		if !isSafeByte(b) {
			needsQ = true
		}
	}
	buf = append(buf, " pname="...)
	if !needsQ {
		return append(buf, pname[:end]...)
	}
	return appendQuotedBytes(buf, pname[:end])
}

// appendEscapedASCII escapes quotes, backslashes, and ASCII control chars.
func appendEscapedASCII(buf []byte, c byte) []byte {
	switch c {
	case '"':
		return append(buf, '\\', '"')
	case '\\':
		return append(buf, '\\', '\\')
	case '\n':
		return append(buf, '\\', 'n')
	case '\r':
		return append(buf, '\\', 'r')
	case '\t':
		return append(buf, '\\', 't')
	default:
		if c < 0x20 || c == 0x7f {
			return append(buf, '\\', 'x', hexDigits[c>>4], hexDigits[c&0x0f])
		}
		return append(buf, c)
	}
}

// appendEscapedBytes appends b with quotes, backslashes, control characters,
// and invalid UTF-8 bytes escaped (preventing log injection and ByteValidator
// rejections) without allocating.
func appendEscapedBytes(buf, b []byte) []byte {
	for i := 0; i < len(b); {
		c := b[i]
		if c < utf8.RuneSelf {
			buf = appendEscapedASCII(buf, c)
			i++
			continue
		}
		r, size := utf8.DecodeRune(b[i:])
		if r == utf8.RuneError && size == 1 {
			buf = append(buf, '\\', 'x', hexDigits[c>>4], hexDigits[c&0x0f])
			i++
			continue
		}
		buf = append(buf, b[i:i+size]...)
		i += size
	}
	return buf
}

// appendEscapedString is the string variant of appendEscapedBytes (zero alloc).
func appendEscapedString(buf []byte, s string) []byte {
	for i := 0; i < len(s); {
		c := s[i]
		if c < utf8.RuneSelf {
			buf = appendEscapedASCII(buf, c)
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			buf = append(buf, '\\', 'x', hexDigits[c>>4], hexDigits[c&0x0f])
			i++
			continue
		}
		buf = append(buf, s[i:i+size]...)
		i += size
	}
	return buf
}

// appendQuotedBytes appends b wrapped in double quotes with quotes,
// backslashes, control characters, and invalid UTF-8 bytes escaped without
// allocating.
func appendQuotedBytes(buf, b []byte) []byte {
	buf = append(buf, '"')
	buf = appendEscapedBytes(buf, b)
	return append(buf, '"')
}

// appendMacField appends " mac="aa:bb:cc:dd:ee:ff"" (MAC always quoted
// because it contains colons).
func appendMacField(buf []byte, mac [6]uint8) []byte {
	buf = append(buf, " mac=\""...)
	buf = appendMac(buf, mac)
	buf = append(buf, '"')
	return buf
}

// isSafeByte returns true if b is safe to use unquoted in a log field value.
func isSafeByte(b uint8) bool {
	return (b >= 'a' && b <= 'z') ||
		(b >= 'A' && b <= 'Z') ||
		(b >= '0' && b <= '9') ||
		b == '-' || b == '.' || b == '_' || b == '/'
}

// ---- quoting ----

var safeUnquotedTable = func() (t [256]bool) {
	for c := 'a'; c <= 'z'; c++ {
		t[c] = true
	}
	for c := 'A'; c <= 'Z'; c++ {
		t[c] = true
	}
	for c := '0'; c <= '9'; c++ {
		t[c] = true
	}
	t['-'] = true
	t['.'] = true
	return t
}()

// needsQuote returns true if val contains characters that would break
// the key=value log format (spaces, special characters, non-ASCII, etc.).
// Mirrors prefixed.TextFormatter.needsQuoting (formatter.go:290-303).
func needsQuote(s string) bool {
	if len(s) == 0 {
		return true
	}
	for i := 0; i < len(s); i++ {
		if !safeUnquotedTable[s[i]] {
			return true
		}
	}
	return false
}
