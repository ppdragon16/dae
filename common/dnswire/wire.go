/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package dnswire

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

const (
	maxLabelLen    = 63
	maxNameWireLen = 255
	maxJumpCount   = 16
	headerLen      = 12
)

var (
	errTruncated       = errors.New("dnswire: truncated message")
	errInvalidName     = errors.New("dnswire: invalid domain name")
	errNameTooLong     = errors.New("dnswire: domain name too long")
	errLabelTooLong    = errors.New("dnswire: label too long")
	errInvalidPointer  = errors.New("dnswire: invalid compression pointer")
	errPointerLoop     = errors.New("dnswire: compression pointer loop")
	errReservedLabel   = errors.New("dnswire: reserved label type")
	errTXTRdataTooLong = errors.New("dnswire: TXT RDATA exceeds 65535 bytes")
)

// AppendName encodes name in RFC 1035 wire format and appends it to dst.
// Empty string and "." both encode as the root label (0x00).
func AppendName(dst []byte, name string) ([]byte, error) {
	if name == "" || name == "." {
		return append(dst, 0), nil
	}
	if strings.HasPrefix(name, ".") {
		return nil, errInvalidName
	}
	s := strings.TrimSuffix(name, ".")
	start := len(dst)
	labelStart := 0
	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == '.' {
			labelLen := i - labelStart
			if labelLen == 0 {
				return nil, errInvalidName
			}
			if labelLen > maxLabelLen {
				return nil, errLabelTooLong
			}
			if len(dst)-start+1+labelLen+1 > maxNameWireLen {
				return nil, errNameTooLong
			}
			dst = append(dst, byte(labelLen))
			dst = append(dst, s[labelStart:i]...)
			labelStart = i + 1
		}
	}
	dst = append(dst, 0)
	return dst, nil
}

// PackQuery builds a single-question ClassINET DNS query into dst[:0].
// If dst is nil or too small, it allocates or grows as needed.
func PackQuery(dst []byte, id uint16, qname string, qtype uint16, rd bool) ([]byte, error) {
	out := dst[:0]
	var hdr [headerLen]byte
	binary.BigEndian.PutUint16(hdr[0:2], id)
	if rd {
		hdr[2] = 0x01
	}
	binary.BigEndian.PutUint16(hdr[4:6], 1) // QDCOUNT = 1
	out = append(out, hdr[:]...)

	var err error
	out, err = AppendName(out, qname)
	if err != nil {
		return nil, err
	}
	var tail [4]byte
	binary.BigEndian.PutUint16(tail[0:2], qtype)
	binary.BigEndian.PutUint16(tail[2:4], ClassINET)
	out = append(out, tail[:]...)
	return out, nil
}

// EncodeTXTRdata encodes a single string into RFC 1035 TXT character-strings,
// splitting chunks longer than 255 bytes.
func EncodeTXTRdata(s string) ([]byte, error) {
	if len(s) == 0 {
		return []byte{0}, nil
	}
	chunks := (len(s) + 254) / 255
	total := len(s) + chunks
	if total > 0xffff {
		return nil, errTXTRdataTooLong
	}
	out := make([]byte, 0, total)
	for len(s) > 0 {
		n := min(len(s), 255)
		out = append(out, byte(n))
		out = append(out, s[:n]...)
		s = s[n:]
	}
	return out, nil
}

// SkipName advances offset past a wire-format DNS domain name (including
// backward-only RFC 1035 compression pointers) without allocating.
func SkipName(msg []byte, offset int) (int, error) {
	if offset < 0 || offset >= len(msg) {
		return 0, errTruncated
	}
	off := offset
	for {
		if off >= len(msg) {
			return 0, errTruncated
		}
		b := msg[off]
		switch b & 0xC0 {
		case 0x00:
			if b == 0 {
				return off + 1, nil
			}
			off += 1 + int(b)
			if off > len(msg) {
				return 0, errTruncated
			}
		case 0xC0:
			if off+1 >= len(msg) {
				return 0, errTruncated
			}
			ptr := int(b&0x3F)<<8 | int(msg[off+1])
			if ptr < headerLen || ptr >= off {
				return 0, errInvalidPointer
			}
			// Returning the offset immediately after the first pointer matches
			// RFC 1035 section 4.1.4.
			return off + 2, nil
		default:
			return 0, errReservedLabel
		}
	}
}

// SkipRR advances offset past one full wire-format resource record.
func SkipRR(msg []byte, offset int) (int, error) {
	off, err := SkipName(msg, offset)
	if err != nil {
		return 0, err
	}
	if off+10 > len(msg) {
		return 0, errTruncated
	}
	rdlen := int(binary.BigEndian.Uint16(msg[off+8 : off+10]))
	end := off + 10 + rdlen
	if end > len(msg) {
		return 0, errTruncated
	}
	return end, nil
}

// DecodeName decodes a wire-format DNS domain name starting at offset,
// following RFC 1035 compression pointers. It returns the dot-terminated name
// ("." for root) and the offset immediately after the name in msg.
func DecodeName(msg []byte, offset int) (name string, nextOff int, err error) {
	if offset < 0 || offset >= len(msg) {
		return "", 0, errTruncated
	}
	var buf [maxNameWireLen]byte
	pos := 0
	off := offset
	jumped := false
	jumps := 0

	for {
		if off >= len(msg) {
			return "", 0, errTruncated
		}
		b := msg[off]
		switch b & 0xC0 {
		case 0x00:
			if b == 0 {
				if !jumped {
					nextOff = off + 1
				}
				if pos == 0 {
					return ".", nextOff, nil
				}
				return string(buf[:pos]), nextOff, nil
			}
			labelLen := int(b)
			if off+1+labelLen > len(msg) {
				return "", 0, errTruncated
			}
			if pos+labelLen+1 >= maxNameWireLen {
				return "", 0, errNameTooLong
			}
			copy(buf[pos:], msg[off+1:off+1+labelLen])
			pos += labelLen
			buf[pos] = '.'
			pos++
			off += 1 + labelLen
		case 0xC0:
			if off+1 >= len(msg) {
				return "", 0, errTruncated
			}
			ptr := int(b&0x3F)<<8 | int(msg[off+1])
			if ptr < headerLen || ptr >= off {
				return "", 0, errInvalidPointer
			}
			if !jumped {
				nextOff = off + 2
				jumped = true
			}
			jumps++
			if jumps > maxJumpCount {
				return "", 0, errPointerLoop
			}
			off = ptr
		default:
			return "", 0, errReservedLabel
		}
	}
}

// FormatAnswers decodes the answer section of a raw DNS wire message for logs.
func FormatAnswers(data []byte) string {
	if len(data) < headerLen {
		return fmt.Sprintf("FormatDnsRsc: unpack failed: %v", errTruncated)
	}
	qdcount := int(binary.BigEndian.Uint16(data[4:6]))
	ancount := int(binary.BigEndian.Uint16(data[6:8]))

	off := headerLen
	for range qdcount {
		next, err := SkipName(data, off)
		if err != nil {
			return fmt.Sprintf("FormatDnsRsc: unpack failed: %v", err)
		}
		if next+4 > len(data) {
			return fmt.Sprintf("FormatDnsRsc: unpack failed: %v", errTruncated)
		}
		off = next + 4
	}

	if ancount == 0 {
		return ""
	}
	parts := make([]string, 0, min(ancount, (len(data)-off)/11))
	for range ancount {
		owner, next, err := DecodeName(data, off)
		if err != nil {
			return fmt.Sprintf("FormatDnsRsc: unpack failed: %v", err)
		}
		if next+10 > len(data) {
			return fmt.Sprintf("FormatDnsRsc: unpack failed: %v", errTruncated)
		}
		rrtype := binary.BigEndian.Uint16(data[next : next+2])
		rdlen := int(binary.BigEndian.Uint16(data[next+8 : next+10]))
		rdataStart := next + 10
		rdataEnd := rdataStart + rdlen
		if rdataEnd > len(data) {
			return fmt.Sprintf("FormatDnsRsc: unpack failed: %v", errTruncated)
		}
		body := formatRdata(data, rrtype, rdataStart, rdataEnd)
		parts = append(parts, owner+"("+TypeName(rrtype)+"): "+body)
		off = rdataEnd
	}
	return strings.Join(parts, "; ")
}

func formatRdata(msg []byte, rrtype uint16, start, end int) string {
	rdata := msg[start:end]
	switch rrtype {
	case TypeA:
		if len(rdata) == 4 {
			return netip.AddrFrom4([4]byte(rdata)).String()
		}
	case TypeAAAA:
		if len(rdata) == 16 {
			return netip.AddrFrom16([16]byte(rdata)).String()
		}
	case TypeCNAME, TypeNS, TypePTR:
		if name, _, err := DecodeName(msg, start); err == nil {
			return name
		}
	case TypeTXT:
		var out []string
		for off := 0; off < len(rdata); {
			n := int(rdata[off])
			off++
			if off+n > len(rdata) {
				break
			}
			out = append(out, strconv.Quote(string(rdata[off:off+n])))
			off += n
		}
		if len(out) > 0 {
			return strings.Join(out, " ")
		}
	case TypeMX:
		if len(rdata) >= 3 {
			pref := binary.BigEndian.Uint16(rdata[0:2])
			if exchange, _, err := DecodeName(msg, start+2); err == nil {
				return strconv.Itoa(int(pref)) + " " + exchange
			}
		}
	case TypeSRV:
		if len(rdata) >= 7 {
			prio := binary.BigEndian.Uint16(rdata[0:2])
			weight := binary.BigEndian.Uint16(rdata[2:4])
			port := binary.BigEndian.Uint16(rdata[4:6])
			if target, _, err := DecodeName(msg, start+6); err == nil {
				return fmt.Sprintf("%d %d %d %s", prio, weight, port, target)
			}
		}
	case TypeSOA:
		if mname, next, err := DecodeName(msg, start); err == nil && next < end {
			if rname, next2, err := DecodeName(msg, next); err == nil && next2+20 <= end {
				serial := binary.BigEndian.Uint32(msg[next2 : next2+4])
				refresh := binary.BigEndian.Uint32(msg[next2+4 : next2+8])
				retry := binary.BigEndian.Uint32(msg[next2+8 : next2+12])
				expire := binary.BigEndian.Uint32(msg[next2+12 : next2+16])
				minttl := binary.BigEndian.Uint32(msg[next2+16 : next2+20])
				return fmt.Sprintf("%s %s %d %d %d %d %d", mname, rname, serial, refresh, retry, expire, minttl)
			}
		}
	}
	return fmt.Sprintf("(%d bytes)", len(rdata))
}
