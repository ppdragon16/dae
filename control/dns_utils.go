/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"unsafe"

	"github.com/daeuniverse/dae/common/dnswire"
)

const (
	maxJumpCount = 10 // 限制跳转次数，防止死循环
)

// dnsDefaultUDPSize is the classic DNS-over-UDP response size limit
// (RFC 1035 section 4.2.1) applied when the client does not advertise
// EDNS0. Responses larger than the limit must be truncated with the TC
// bit set so the client retries over TCP instead of silently dropping
// the answers (which manifests as "noerror, 0 answer, tc=0").
const dnsDefaultUDPSize = 512

// dnsUDPPayloadSize reads the EDNS0 advertised UDP payload size directly
// from raw DNS request bytes by scanning the additional section for an
// OPT record (type 41). Returns 0 if no EDNS0 OPT record is found.
func dnsUDPPayloadSize(data []byte) int {
	rrStart, _, _, ok := dnsFindOpt(data)
	if !ok {
		return 0
	}
	// OPT CLASS field (bytes +3..+5 from the root name byte) is the UDP payload size.
	return int(binary.BigEndian.Uint16(data[rrStart+3 : rrStart+5]))
}

// truncateDNSResponse truncates resp to fit within the client's UDP size
// limit (512, or the EDNS0 advertised size from req per RFC 6891). Returns
// resp unchanged if no truncation is needed. The TC bit is set on oversized
// responses so the client retries over TCP (RFC 1035 section 4.2.1).
// Only complete answer RRs are kept; authority and additional sections are
// dropped. All operations are raw-byte to avoid DNS message allocations.
func truncateDNSResponse(req []byte, resp []byte) []byte {
	// Fast path: most responses fit within the classic 512-byte limit.
	if len(resp) <= dnsDefaultUDPSize {
		return resp
	}

	// Determine the client's UDP size limit from its request.
	limit := dnsDefaultUDPSize
	if s := dnsUDPPayloadSize(req); s > limit {
		limit = s
	}

	if len(resp) <= limit {
		return resp
	}
	if len(resp) < 12 {
		return resp
	}

	// Skip 12-byte header + question section to reach the first answer RR.
	off, ok := dnsQuestionSectionEnd(resp)
	if !ok {
		return resp
	}
	anCount := int(binary.BigEndian.Uint16(resp[6:8]))

	// Walk answer RRs; keep only those that fit completely within limit.
	kept := 0
	for range anCount {
		nextOff, err := dnsSkipDomain(resp, off)
		if err != nil || nextOff+10 > len(resp) {
			break
		}
		rdLen := int(binary.BigEndian.Uint16(resp[nextOff+8 : nextOff+10]))
		rrEnd := nextOff + 10 + rdLen
		if rrEnd > limit {
			break
		}
		off = rrEnd
		kept++
	}

	// Set TC bit (RFC 1035) and update counts.
	resp[2] |= 0x02
	binary.BigEndian.PutUint16(resp[6:8], uint16(kept))
	binary.BigEndian.PutUint16(resp[8:10], 0)  // NSCOUNT = 0
	binary.BigEndian.PutUint16(resp[10:12], 0) // ARCOUNT = 0

	return resp[:off]
}

func FormatDnsRsc(data []byte) string {
	return dnswire.FormatAnswers(data)
}

func QtypeToString(qtype uint16) string {
	return dnswire.TypeName(qtype)
}

// dnsDomainInto parses a DNS domain name starting at startOffset, lowercasing
// it into buf, and returns the byte length written and next offset.
func dnsDomainInto(data []byte, startOffset int, buf *[256]byte) (n int, nextOff int, err error) {
	off := startOffset
	jumped := false
	nextOff = 0
	jumpCount := 0
	res := buf[:0]

	for {
		if off >= len(data) {
			return 0, 0, errors.New("offset out of range")
		}

		length := int(data[off])

		// 1. 处理指针压缩 (0xC0)
		if length&0xC0 == 0xC0 {
			if off+1 >= len(data) {
				return 0, 0, errors.New("invalid pointer")
			}
			pointer := int(length&0x3F)<<8 | int(data[off+1])
			if !jumped {
				nextOff = off + 2
				jumped = true
			}
			off = pointer
			jumpCount++
			if jumpCount > maxJumpCount {
				return 0, 0, errors.New("too many DNS compression jumps")
			}
			continue
		}
		if length&0xC0 != 0 {
			return 0, 0, errors.New("invalid DNS label length")
		}

		// 2. 结束符 (0x00)
		if length == 0 {
			off++
			break
		}

		// 3. 标签解析，转小写，加圆点
		off++
		if off+length > len(data) {
			return 0, 0, errors.New("label length exceeds packet size")
		}
		if len(res)+length+1 > cap(res) {
			return 0, 0, errors.New("qname length exceeds buffer size")
		}

		for i := range length {
			char := data[off+i]
			if char >= 'A' && char <= 'Z' {
				char += 'a' - 'A'
			}
			res = append(res, char)
		}
		res = append(res, '.')
		off += length
	}

	if !jumped {
		nextOff = off
	}

	// 处理 Root Domain 情况（直接返回 "."）
	if len(res) == 0 {
		buf[0] = '.'
		return 1, nextOff, nil
	}
	return len(res), nextOff, nil
}

// dnsDomain 解析 DNS 域名，转为小写并写入 stringBuf，返回写入后的切片和下一个字段的偏移量
func dnsDomain(data []byte, startOffset int) (qname string, nextOff int, err error) {
	var stringBuf [256]byte
	n, nextOff, err := dnsDomainInto(data, startOffset, &stringBuf)
	if err != nil {
		return "", 0, err
	}
	if n == 1 && stringBuf[0] == '.' {
		return ".", nextOff, nil
	}
	return string(stringBuf[:n]), nextOff, nil
}

// dnsQuestionInto parses the first DNS question into buf and returns qname
// backed by buf (zero heap allocations). Callers MUST NOT retain qname in maps
// or goroutines past buf's lifetime without strings.Clone.
func dnsQuestionInto(data []byte, buf *[256]byte) (qname string, qtype uint16, ok bool) {
	if len(data) < 12 || binary.BigEndian.Uint16(data[4:6]) < 1 {
		return "", 0, false
	}
	n, off, err := dnsDomainInto(data, 12, buf)
	if err != nil || off+4 > len(data) {
		return "", 0, false
	}
	if binary.BigEndian.Uint16(data[off+2:off+4]) != dnswire.ClassINET {
		return "", 0, false
	}
	qtype = binary.BigEndian.Uint16(data[off : off+2])
	if n == 1 && buf[0] == '.' {
		return ".", qtype, true
	}
	return unsafe.String(&buf[0], n), qtype, true
}

func dnsSkipDomain(data []byte, off int) (int, error) {
	for {
		if off >= len(data) {
			return 0, fmt.Errorf("offset out of range")
		}
		b := data[off]
		if b == 0 { // 结束符
			return off + 1, nil
		}
		if b&0xc0 == 0xc0 { // 压缩指针，占用 2 字节
			if off+2 > len(data) {
				return 0, fmt.Errorf("truncated pointer")
			}
			return off + 2, nil
		}
		if b&0xc0 != 0 {
			return 0, fmt.Errorf("invalid DNS label length")
		}
		// 普通标签：b 是长度，跳过 b 字节再加长度字节本身
		off += int(b) + 1
	}
}

func dnsId(data []byte) uint16 {
	if len(data) < 2 {
		return 0
	}
	return uint16(data[0])<<8 | uint16(data[1])
}

func dnsIdSet(data []byte, id uint16) {
	if len(data) < 2 {
		return
	}
	data[0] = byte(id >> 8)
	data[1] = byte(id & 0xff)
}

// dnsQuestion returns the first question's qname and qtype from a DNS
// message. ok is false if the message is truncated, the question
// section is malformed, or qclass is not INET (dae only handles INET
// queries/responses). RFC 1035 messages almost always carry a single
// question, so the first one is sufficient.
func dnsQuestion(data []byte) (qname string, qtype uint16, ok bool) {
	if len(data) < 12 {
		return "", 0, false
	}
	name, off, err := dnsDomain(data, 12)
	if err != nil {
		return "", 0, false
	}
	if len(data) < off+4 {
		return "", 0, false
	}
	if binary.BigEndian.Uint16(data[off+2:off+4]) != dnswire.ClassINET {
		return "", 0, false
	}
	return name, binary.BigEndian.Uint16(data[off : off+2]), true
}

func dnsRcode(data []byte) uint8 {
	if len(data) < 4 {
		return 0
	}
	return data[3] & 0x0F
}

func dnsRcodeSet(data []byte, rcode uint8) {
	if len(data) >= 4 {
		data[2] |= 0x80
		data[3] = (data[3] & 0xF0) | (rcode & 0x0F)
	}
}

func dnsResponse(data []byte) bool {
	if len(data) < 3 {
		return false
	}
	return data[2]&0x80 != 0 // QR
}

func dnsResponseSet(data []byte, res bool) {
	if len(data) >= 3 {
		if res {
			data[2] |= 0x80
		} else {
			data[2] &= 0x7F
		}
	}
}

func isDnsResponseValid(resp []byte) bool {
	// DNS Header 固定为 12 字节
	if len(resp) < 12 {
		return false
	}

	// 1. 检查是否为响应包 (QR 位)
	// 第 2 字节最高位必须为 1
	if resp[2]&0x80 == 0 {
		return false
	}

	// 2. 检查 Rcode 是否为 Success (0)
	// 第 3 字节低 4 位必须为 0
	if resp[3]&0x0F != 0 {
		return false
	}

	// 3. 检查 Question 数量 (QDCOUNT) 是否 > 0
	// 偏移量 4-5 字节
	qdCount := binary.BigEndian.Uint16(resp[4:6])
	if qdCount == 0 {
		return false
	}

	// 4. 检查 Answer 数量 (ANCOUNT) 是否 > 0
	// 偏移量 6-7 字节
	anCount := binary.BigEndian.Uint16(resp[6:8])
	return anCount != 0
}

// dnsSVCBHints appends the addresses advertised by an SVCB/HTTPS record's
// ipv4hint (key 4) and ipv6hint (key 6) parameters (RFC 9460 section 7.2).
// They are the record's own notion of where the service lives, so response
// rules such as ip(...) and the domain lookup cache should see them just like
// A/AAAA records. A record without hints (the common case, including NODATA)
// contributes no addresses.
// walkSVCBParams calls fn for every SvcParam of an SVCB/HTTPS RDATA.
func walkSVCBParams(rdata []byte, fn func(key uint16, value []byte)) {
	// RDATA layout: SvcPriority(2) TargetName(wire format) SvcParams*.
	if len(rdata) < 2 {
		return
	}
	off := 2
	for off < len(rdata) {
		l := int(rdata[off])
		if l == 0 {
			off++
			break
		}
		if l&0xC0 == 0xC0 { // compression pointer: forbidden here, skip defensively
			off += 2
			break
		}
		off += 1 + l
	}
	// SvcParams: key(2) length(2) value, ordered by key.
	for off+4 <= len(rdata) {
		key := binary.BigEndian.Uint16(rdata[off : off+2])
		vlen := int(binary.BigEndian.Uint16(rdata[off+2 : off+4]))
		off += 4
		if off+vlen > len(rdata) {
			return
		}
		fn(key, rdata[off:off+vlen])
		off += vlen
	}
}

func dnsSVCBHints(rdata []byte, ips []netip.Addr) []netip.Addr {
	walkSVCBParams(rdata, func(key uint16, value []byte) {
		switch key {
		case 4: // ipv4hint
			for i := 0; i+4 <= len(value); i += 4 {
				ips = append(ips, netip.AddrFrom4([4]byte(value[i:i+4])))
			}
		case 6: // ipv6hint
			for i := 0; i+16 <= len(value); i += 16 {
				ips = append(ips, netip.AddrFrom16([16]byte(value[i:i+16])).Unmap())
			}
		}
	})
	return ips
}

// forEachDnsECHConfigList invokes fn for the raw ECHConfigList of every ech
// SvcParam (key 5) carried by the SVCB/HTTPS answers of a response without
// allocating an intermediate slice. The passed slices point into data; fn must
// consume them before the buffer is recycled.
func forEachDnsECHConfigList(data []byte, fn func([]byte)) {
	it, ok := newDNSRRIterator(data)
	if !ok {
		return
	}
	for off, ok := it.Next(); ok; off, ok = it.Next() {
		rtype := binary.BigEndian.Uint16(data[off : off+2])
		if rtype != 64 && rtype != 65 { // SVCB, HTTPS
			continue
		}
		rdataOff := int(off) + 10
		rdLen := int(binary.BigEndian.Uint16(data[off+8 : off+10]))
		if rdLen <= 0 || rdataOff+rdLen > len(data) {
			continue
		}
		walkSVCBParams(data[rdataOff:rdataOff+rdLen], func(key uint16, value []byte) {
			if key == 5 && len(value) > 0 { // ech
				fn(value)
			}
		})
	}
}

func dnsAnswers(data []byte) (ips []netip.Addr, minTTL uint32) {
	return dnsAnswersInto(data, nil)
}

// dnsAnswersInto parses answer IP addresses and minimum TTL from a raw DNS
// response, appending into dst so hot-path callers can pass a stack-backed
// slice and avoid heap allocations.
func dnsAnswersInto(data []byte, dst []netip.Addr) (ips []netip.Addr, minTTL uint32) {
	it, ok := newDNSRRIterator(data)
	if !ok {
		return nil, 0
	}
	lenRRs := it.remain
	if lenRRs == 0 {
		return nil, 0
	}

	minTTL = ^uint32(0)
	parsedAny := false
	if dst != nil {
		ips = dst[:0]
	} else {
		ips = make([]netip.Addr, 0, lenRRs)
	}
	for off, ok := it.Next(); ok; off, ok = it.Next() {
		parsedAny = true
		ttl := binary.BigEndian.Uint32(data[off+4 : off+8])
		if ttl < minTTL {
			minTTL = ttl
		}
		rtype := binary.BigEndian.Uint16(data[off : off+2])
		rdLen := int(binary.BigEndian.Uint16(data[off+8 : off+10]))
		rdataOff := int(off) + 10
		// A 记录：Type=1, RdLen=4
		if rtype == 1 {
			if rdLen == 4 && rdataOff+4 <= len(data) {
				ips = append(ips, netip.AddrFrom4([4]byte(data[rdataOff:rdataOff+4])))
			}
		}
		// AAAA 记录：Type=28, RdLen=16
		if rtype == 28 {
			if rdLen == 16 && rdataOff+16 <= len(data) {
				ips = append(ips, netip.AddrFrom16([16]byte(data[rdataOff:rdataOff+16])).Unmap())
			}
		}
		// SVCB(64)/HTTPS(65) 记录：ipv4hint/ipv6hint 是记录自带的地址信息，
		// 和 A/AAAA 一样参与 ip(...) 响应匹配与域名表注册。
		if rtype == 64 || rtype == 65 {
			if rdLen > 0 && rdataOff+rdLen <= len(data) {
				ips = dnsSVCBHints(data[rdataOff:rdataOff+rdLen], ips)
			}
		}
	}
	if !parsedAny {
		minTTL = 0
	}
	return ips, minTTL
}

type dnsRRIterator struct {
	data   []byte
	off    int
	remain int
}

func newDNSRRIterator(data []byte) (dnsRRIterator, bool) {
	if len(data) < 12 {
		return dnsRRIterator{}, false
	}
	anCount := int(binary.BigEndian.Uint16(data[6:8]))
	if anCount == 0 {
		return dnsRRIterator{}, false
	}
	off, ok := dnsQuestionSectionEnd(data)
	if !ok {
		return dnsRRIterator{}, false
	}
	return dnsRRIterator{
		data:   data,
		off:    off,
		remain: anCount,
	}, true
}

func (it *dnsRRIterator) Next() (uint16, bool) {
	if it.remain <= 0 || it.off >= len(it.data) {
		return 0, false
	}

	// 跳过 Name 字段
	rrDataStart, err := dnsSkipDomain(it.data, it.off)
	if err != nil {
		it.remain = 0
		return 0, false
	}

	// 校验边界: Type(2) + Class(2) + TTL(4) + RDLen(2) = 10 bytes
	if rrDataStart+10 > len(it.data) {
		it.remain = 0
		return 0, false
	}

	rdLen := int(binary.BigEndian.Uint16(it.data[rrDataStart+8 : rrDataStart+10]))
	if rrDataStart+10+rdLen > len(it.data) || rrDataStart > math.MaxUint16 {
		it.remain = 0
		return 0, false
	}

	// 更新 offset 指向下一个 RR，并减少计数
	it.off = rrDataStart + 10 + rdLen
	it.remain--

	return uint16(rrDataStart), true
}

func dnsSwitchQtype(data []byte) bool {
	// DNS Header 固定 12 字节
	if len(data) < 12 {
		return false
	}

	// 1. 定位 QTYPE 的位置
	// 我们需要跳过 Header(12字节) 和 变长的 QNAME
	nextOff, err := dnsSkipDomain(data, 12)
	if err != nil {
		return false
	}

	// 2. 检查长度是否足够读取 QTYPE (2 字节)
	if len(data) < nextOff+2 {
		return false
	}

	// 3. 读取并切换 QTYPE
	// QTYPE 的偏移量就是 nextOff
	qtype := binary.BigEndian.Uint16(data[nextOff : nextOff+2])

	switch qtype {
	case 1: // dnswire.TypeA (1)
		// 改为 TypeAAAA (28)
		binary.BigEndian.PutUint16(data[nextOff:nextOff+2], 28)
		return true
	case 28: // dnswire.TypeAAAA (28)
		// 改为 TypeA (1)
		binary.BigEndian.PutUint16(data[nextOff:nextOff+2], 1)
		return true
	default:
		return false
	}
}
