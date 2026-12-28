/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

// Package dnstest provides lightweight wire-format DNS builders and parsers
// for tests without pulling in github.com/miekg/dns.
package dnstest

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"testing"

	"github.com/daeuniverse/dae/common/dnswire"
)

// Question represents one entry in a DNS question section.
type Question struct {
	Name   string
	Qtype  uint16
	Qclass uint16
}

// EDNS0Option is a raw (code, data) EDNS0 option TLV inside an OPT record.
type EDNS0Option struct {
	Code uint16
	Data []byte
}

// ECS represents a parsed EDNS0 Client Subnet option (RFC 7871).
type ECS struct {
	Family        uint16
	SourceNetmask uint8
	SourceScope   uint8
	Address       net.IP
}

// ECSOption encodes an RFC 7871 EDNS0 Client Subnet option.
func ECSOption(family uint16, netmask uint8, ip net.IP) EDNS0Option {
	addrBytes := (int(netmask) + 7) / 8
	data := make([]byte, 4+addrBytes)
	binary.BigEndian.PutUint16(data[0:2], family)
	data[2] = netmask
	data[3] = 0
	var raw net.IP
	if family == 1 {
		raw = ip.To4()
	} else {
		raw = ip.To16()
	}
	if len(raw) >= addrBytes {
		copy(data[4:], raw[:addrBytes])
		if rem := netmask % 8; rem != 0 && addrBytes > 0 {
			data[4+addrBytes-1] &= ^byte((1 << (8 - rem)) - 1)
		}
	}
	return EDNS0Option{Code: dnswire.EDNS0SUBNET, Data: data}
}

// CookieOption encodes an EDNS0 Cookie option from a hex string.
func CookieOption(hexCookie string) EDNS0Option {
	raw, err := hex.DecodeString(hexCookie)
	if err != nil {
		panic("dnstest.CookieOption: " + err.Error())
	}
	return EDNS0Option{Code: dnswire.EDNS0COOKIE, Data: raw}
}

// LocalOption encodes an arbitrary EDNS0 option TLV.
func LocalOption(code uint16, data []byte) EDNS0Option {
	cp := append([]byte(nil), data...)
	return EDNS0Option{Code: code, Data: cp}
}

// ParseECS decodes an EDNS0_SUBNET option.
func ParseECS(o EDNS0Option) (*ECS, bool) {
	if o.Code != dnswire.EDNS0SUBNET || len(o.Data) < 4 {
		return nil, false
	}
	family := binary.BigEndian.Uint16(o.Data[0:2])
	var addr net.IP
	switch family {
	case 1:
		b := make([]byte, 4)
		copy(b, o.Data[4:])
		addr = net.IP(b)
	case 2:
		b := make([]byte, 16)
		copy(b, o.Data[4:])
		addr = net.IP(b)
	default:
		addr = append(net.IP(nil), o.Data[4:]...)
	}
	return &ECS{
		Family:        family,
		SourceNetmask: o.Data[2],
		SourceScope:   o.Data[3],
		Address:       addr,
	}, true
}

// SVCBParam is one (key, value) SvcParam pair (RFC 9460).
type SVCBParam struct {
	Key  uint16
	Data []byte
}

// SVCBAlpn encodes SvcParam key 1 (alpn).
func SVCBAlpn(alpns ...string) SVCBParam {
	var data []byte
	for _, a := range alpns {
		data = append(data, byte(len(a)))
		data = append(data, a...)
	}
	return SVCBParam{Key: 1, Data: data}
}

// SVCBIPv4Hint encodes SvcParam key 4 (ipv4hint).
func SVCBIPv4Hint(ips ...string) SVCBParam {
	data := make([]byte, 0, len(ips)*4)
	for _, s := range ips {
		addr := netip.MustParseAddr(s).As4()
		data = append(data, addr[:]...)
	}
	return SVCBParam{Key: 4, Data: data}
}

// SVCBECHConfig encodes SvcParam key 5 (ech).
func SVCBECHConfig(raw []byte) SVCBParam {
	return SVCBParam{Key: 5, Data: append([]byte(nil), raw...)}
}

// SVCBIPv6Hint encodes SvcParam key 6 (ipv6hint).
func SVCBIPv6Hint(ips ...string) SVCBParam {
	data := make([]byte, 0, len(ips)*16)
	for _, s := range ips {
		addr := netip.MustParseAddr(s).As16()
		data = append(data, addr[:]...)
	}
	return SVCBParam{Key: 6, Data: data}
}

// RR represents a DNS resource record in wire-ready form.
type RR struct {
	Name  string
	Type  uint16
	Class uint16
	TTL   uint32
	Rdata []byte
}

// A constructs an IN A RR.
func A(name string, ttl uint32, ip string) RR {
	addr := netip.MustParseAddr(ip).As4()
	return RR{
		Name:  dnswire.Fqdn(name),
		Type:  dnswire.TypeA,
		Class: dnswire.ClassINET,
		TTL:   ttl,
		Rdata: addr[:],
	}
}

// AAAA constructs an IN AAAA RR.
func AAAA(name string, ttl uint32, ip string) RR {
	addr := netip.MustParseAddr(ip).As16()
	return RR{
		Name:  dnswire.Fqdn(name),
		Type:  dnswire.TypeAAAA,
		Class: dnswire.ClassINET,
		TTL:   ttl,
		Rdata: addr[:],
	}
}

// CNAME constructs an IN CNAME RR.
func CNAME(name string, ttl uint32, target string) RR {
	rdata, err := dnswire.AppendName(nil, dnswire.Fqdn(target))
	if err != nil {
		panic("dnstest.CNAME: " + err.Error())
	}
	return RR{
		Name:  dnswire.Fqdn(name),
		Type:  dnswire.TypeCNAME,
		Class: dnswire.ClassINET,
		TTL:   ttl,
		Rdata: rdata,
	}
}

// TXT constructs an IN TXT RR.
func TXT(name string, ttl uint32, texts ...string) RR {
	var rdata []byte
	for _, s := range texts {
		enc, err := dnswire.EncodeTXTRdata(s)
		if err != nil {
			panic("dnstest.TXT: " + err.Error())
		}
		rdata = append(rdata, enc...)
	}
	if len(rdata) == 0 {
		rdata = []byte{0}
	}
	return RR{
		Name:  dnswire.Fqdn(name),
		Type:  dnswire.TypeTXT,
		Class: dnswire.ClassINET,
		TTL:   ttl,
		Rdata: rdata,
	}
}

// SVCB constructs an IN SVCB or HTTPS RR with sorted SvcParam keys (RFC 9460).
func SVCB(name string, rrtype uint16, ttl uint32, priority uint16, target string, params ...SVCBParam) RR {
	rdata := make([]byte, 2)
	binary.BigEndian.PutUint16(rdata[0:2], priority)
	var err error
	rdata, err = dnswire.AppendName(rdata, dnswire.Fqdn(target))
	if err != nil {
		panic("dnstest.SVCB: " + err.Error())
	}
	sorted := append([]SVCBParam(nil), params...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Key < sorted[j].Key })
	for _, p := range sorted {
		var hdr [4]byte
		binary.BigEndian.PutUint16(hdr[0:2], p.Key)
		binary.BigEndian.PutUint16(hdr[2:4], uint16(len(p.Data)))
		rdata = append(rdata, hdr[:]...)
		rdata = append(rdata, p.Data...)
	}
	return RR{
		Name:  dnswire.Fqdn(name),
		Type:  rrtype,
		Class: dnswire.ClassINET,
		TTL:   ttl,
		Rdata: rdata,
	}
}

// OPT constructs an EDNS0 OPT RR preserving the exact udpSize (including 0).
func OPT(udpSize uint16, do bool, opts ...EDNS0Option) RR {
	var ttl uint32
	if do {
		ttl = 0x8000
	}
	var rdata []byte
	for _, o := range opts {
		var hdr [4]byte
		binary.BigEndian.PutUint16(hdr[0:2], o.Code)
		binary.BigEndian.PutUint16(hdr[2:4], uint16(len(o.Data)))
		rdata = append(rdata, hdr[:]...)
		rdata = append(rdata, o.Data...)
	}
	return RR{
		Name:  ".",
		Type:  dnswire.TypeOPT,
		Class: udpSize,
		TTL:   ttl,
		Rdata: rdata,
	}
}

// UDPSize returns the UDP payload size advertised in an OPT RR.
func (r *RR) UDPSize() uint16 {
	return r.Class
}

// Do reports whether the DNSSEC OK bit is set on an OPT RR.
func (r *RR) Do() bool {
	return r.TTL&0x8000 != 0
}

// EDNS0Options parses the (code, len, data) TLVs in an OPT RR.
func (r *RR) EDNS0Options() ([]EDNS0Option, error) {
	if r.Type != dnswire.TypeOPT {
		return nil, errors.New("dnstest: not an OPT record")
	}
	var opts []EDNS0Option
	for off := 0; off < len(r.Rdata); {
		if off+4 > len(r.Rdata) {
			return nil, errors.New("dnstest: truncated EDNS0 option header")
		}
		code := binary.BigEndian.Uint16(r.Rdata[off : off+2])
		n := int(binary.BigEndian.Uint16(r.Rdata[off+2 : off+4]))
		off += 4
		if off+n > len(r.Rdata) {
			return nil, errors.New("dnstest: truncated EDNS0 option data")
		}
		data := append([]byte(nil), r.Rdata[off:off+n]...)
		opts = append(opts, EDNS0Option{Code: code, Data: data})
		off += n
	}
	return opts, nil
}

// Msg is a lightweight DNS message representation for tests.
type Msg struct {
	ID                 uint16
	Response           bool
	Opcode             uint8
	Authoritative      bool
	Truncated          bool
	RecursionDesired   bool
	RecursionAvailable bool
	Rcode              uint16
	Question           []Question
	Answer             []RR
	Ns                 []RR
	Extra              []RR
}

// SetQuestion configures m as a single-question RD=1 query.
func (m *Msg) SetQuestion(name string, qtype uint16) *Msg {
	m.RecursionDesired = true
	m.Question = []Question{{
		Name:   dnswire.Fqdn(name),
		Qtype:  qtype,
		Qclass: dnswire.ClassINET,
	}}
	return m
}

// SetEdns0 appends an OPT record advertising udpSize and do to m.Extra.
func (m *Msg) SetEdns0(udpSize uint16, do bool) *Msg {
	m.Extra = append(m.Extra, OPT(udpSize, do))
	return m
}

// IsEdns0 returns the first OPT record in m.Extra, or nil.
func (m *Msg) IsEdns0() *RR {
	for i := range m.Extra {
		if m.Extra[i].Type == dnswire.TypeOPT {
			return &m.Extra[i]
		}
	}
	return nil
}

// Pack encodes m into DNS wire format.
func (m *Msg) Pack() ([]byte, error) {
	var out [12]byte
	binary.BigEndian.PutUint16(out[0:2], m.ID)
	var b2, b3 byte
	if m.Response {
		b2 |= 0x80
	}
	b2 |= (m.Opcode & 0x0f) << 3
	if m.Authoritative {
		b2 |= 0x04
	}
	if m.Truncated {
		b2 |= 0x02
	}
	if m.RecursionDesired {
		b2 |= 0x01
	}
	if m.RecursionAvailable {
		b3 |= 0x80
	}
	b3 |= byte(m.Rcode & 0x0f)
	out[2], out[3] = b2, b3
	binary.BigEndian.PutUint16(out[4:6], uint16(len(m.Question)))
	binary.BigEndian.PutUint16(out[6:8], uint16(len(m.Answer)))
	binary.BigEndian.PutUint16(out[8:10], uint16(len(m.Ns)))
	binary.BigEndian.PutUint16(out[10:12], uint16(len(m.Extra)))

	buf := make([]byte, 12, 128)
	copy(buf, out[:])
	var err error
	for _, q := range m.Question {
		buf, err = dnswire.AppendName(buf, q.Name)
		if err != nil {
			return nil, err
		}
		qclass := q.Qclass
		if qclass == 0 {
			qclass = dnswire.ClassINET
		}
		var tail [4]byte
		binary.BigEndian.PutUint16(tail[0:2], q.Qtype)
		binary.BigEndian.PutUint16(tail[2:4], qclass)
		buf = append(buf, tail[:]...)
	}
	appendRRs := func(rrs []RR) error {
		for _, rr := range rrs {
			buf, err = dnswire.AppendName(buf, rr.Name)
			if err != nil {
				return err
			}
			var meta [10]byte
			binary.BigEndian.PutUint16(meta[0:2], rr.Type)
			binary.BigEndian.PutUint16(meta[2:4], rr.Class)
			binary.BigEndian.PutUint32(meta[4:8], rr.TTL)
			binary.BigEndian.PutUint16(meta[8:10], uint16(len(rr.Rdata)))
			buf = append(buf, meta[:]...)
			buf = append(buf, rr.Rdata...)
		}
		return nil
	}
	if err := appendRRs(m.Answer); err != nil {
		return nil, err
	}
	if err := appendRRs(m.Ns); err != nil {
		return nil, err
	}
	if err := appendRRs(m.Extra); err != nil {
		return nil, err
	}
	return buf, nil
}

// MustPack packs m and fails the test on error.
func (m *Msg) MustPack(t testing.TB) []byte {
	t.Helper()
	b, err := m.Pack()
	if err != nil {
		t.Fatalf("dnstest.Pack: %v", err)
	}
	return b
}

// Unpack strictly parses a DNS wire-format message and rejects trailing bytes
// or malformed OPT option TLVs.
func Unpack(data []byte) (*Msg, error) {
	if len(data) < 12 {
		return nil, errors.New("dnstest: truncated header")
	}
	m := &Msg{
		ID:                 binary.BigEndian.Uint16(data[0:2]),
		Response:           data[2]&0x80 != 0,
		Opcode:             (data[2] >> 3) & 0x0f,
		Authoritative:      data[2]&0x04 != 0,
		Truncated:          data[2]&0x02 != 0,
		RecursionDesired:   data[2]&0x01 != 0,
		RecursionAvailable: data[3]&0x80 != 0,
		Rcode:              uint16(data[3] & 0x0f),
	}
	qdcount := int(binary.BigEndian.Uint16(data[4:6]))
	ancount := int(binary.BigEndian.Uint16(data[6:8]))
	nscount := int(binary.BigEndian.Uint16(data[8:10]))
	arcount := int(binary.BigEndian.Uint16(data[10:12]))

	off := 12
	for range qdcount {
		name, next, err := dnswire.DecodeName(data, off)
		if err != nil {
			return nil, fmt.Errorf("dnstest: question name: %w", err)
		}
		if next+4 > len(data) {
			return nil, errors.New("dnstest: truncated question")
		}
		m.Question = append(m.Question, Question{
			Name:   name,
			Qtype:  binary.BigEndian.Uint16(data[next : next+2]),
			Qclass: binary.BigEndian.Uint16(data[next+2 : next+4]),
		})
		off = next + 4
	}
	readRRs := func(n int) ([]RR, error) {
		if n == 0 {
			return nil, nil
		}
		out := make([]RR, 0, min(n, (len(data)-off)/11))
		for range n {
			name, next, err := dnswire.DecodeName(data, off)
			if err != nil {
				return nil, fmt.Errorf("dnstest: rr name: %w", err)
			}
			if next+10 > len(data) {
				return nil, errors.New("dnstest: truncated rr header")
			}
			rrtype := binary.BigEndian.Uint16(data[next : next+2])
			class := binary.BigEndian.Uint16(data[next+2 : next+4])
			ttl := binary.BigEndian.Uint32(data[next+4 : next+8])
			rdlen := int(binary.BigEndian.Uint16(data[next+8 : next+10]))
			off = next + 10
			if off+rdlen > len(data) {
				return nil, errors.New("dnstest: truncated rr rdata")
			}
			rdata := append([]byte(nil), data[off:off+rdlen]...)
			off += rdlen
			rr := RR{Name: name, Type: rrtype, Class: class, TTL: ttl, Rdata: rdata}
			if rrtype == dnswire.TypeOPT {
				if _, err := rr.EDNS0Options(); err != nil {
					return nil, err
				}
			}
			out = append(out, rr)
		}
		return out, nil
	}
	var err error
	if m.Answer, err = readRRs(ancount); err != nil {
		return nil, err
	}
	if m.Ns, err = readRRs(nscount); err != nil {
		return nil, err
	}
	if m.Extra, err = readRRs(arcount); err != nil {
		return nil, err
	}
	if off != len(data) {
		return nil, fmt.Errorf("dnstest: %d trailing bytes", len(data)-off)
	}
	return m, nil
}

// MustUnpack unpacks data and fails the test on error.
func MustUnpack(t testing.TB, data []byte) *Msg {
	t.Helper()
	m, err := Unpack(data)
	if err != nil {
		t.Fatalf("dnstest.Unpack: %v", err)
	}
	return m
}

// MustPackQuery packs a single-question query with optional extra records.
func MustPackQuery(t testing.TB, qname string, qtype uint16, extra ...RR) []byte {
	t.Helper()
	m := &Msg{}
	m.SetQuestion(qname, qtype)
	m.Extra = extra
	return m.MustPack(t)
}
