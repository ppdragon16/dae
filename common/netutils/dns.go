/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package netutils

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"time"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/pkg/fastrand"
	"github.com/daeuniverse/outbound/pool"
	dnsmessage "github.com/miekg/dns"
)

const (
	resolveTcpTimeout       = 5 * time.Second
	resolveUdpRetryInterval = 2 * time.Second
	resolveUdpRetryCount    = 3
)

var (
	ErrBadDnsAns  = fmt.Errorf("bad dns answer")
	ErrNoIpRecord = fmt.Errorf("no ip record found")
)

// RejectRedirect forbids HTTP redirects for DoH upstreams.
// See https://github.com/daeuniverse/dae/pull/649#issuecomment-2379577896.
func RejectRedirect(req *http.Request, via []*http.Request) error {
	target := req.URL
	if len(via) > 0 && via[0] != nil && via[0].URL != nil {
		target = via[0].URL
	}
	return fmt.Errorf("do not use a server that will redirect, url: %v", target)
}

func ResolveHttp(client *http.Client, serverURL *url.URL, data []byte) ([]byte, error) {
	if len(data) < 2 {
		return nil, fmt.Errorf("dns query too short (%d bytes)", len(data))
	}

	// Never mutate the shared *http.Client: callers share one client across
	// concurrent queries. If the caller has not installed a redirect policy,
	// apply RejectRedirect on a shallow copy (keeping Transport shared).
	if client.CheckRedirect == nil {
		c := *client
		c.CheckRedirect = RejectRedirect
		client = &c
	}

	// According to https://datatracker.ietf.org/doc/html/rfc8484#section-4,
	// msg id should be set to 0 when transported over HTTPS for cacheability.
	// Stack-encode for queries <= 512 bytes (99.99% of DNS queries) so we
	// avoid pool get/put and intermediate string allocations; fall back to
	// pooled buffers for larger queries.
	// Copy the shared *url.URL so concurrent queries cannot overwrite each
	// other's RawQuery and cross-contaminate DNS answers.
	reqURL := *serverURL
	const maxStackQuery = 512
	if len(data) <= maxStackQuery {
		var msgBuf [maxStackQuery]byte
		msg := msgBuf[:len(data)]
		copy(msg, data)
		msg[0], msg[1] = 0, 0
		encLen := base64.RawURLEncoding.EncodedLen(len(msg))
		// 4 bytes for "dns=" + base64.RawURLEncoding.EncodedLen(512) == 683.
		var qBuf [4 + 684]byte
		if reqURL.RawQuery == "" {
			copy(qBuf[:4], "dns=")
			base64.RawURLEncoding.Encode(qBuf[4:], msg)
			reqURL.RawQuery = string(qBuf[:4+encLen])
		} else {
			base64.RawURLEncoding.Encode(qBuf[:encLen], msg)
			q := reqURL.Query()
			q.Set("dns", string(qBuf[:encLen]))
			reqURL.RawQuery = q.Encode()
		}
	} else {
		msg := pool.GetBuffer(len(data))
		copy(msg, data)
		msg[0], msg[1] = 0, 0
		encoded := base64.RawURLEncoding.EncodeToString(msg)
		pool.PutBuffer(msg)
		if reqURL.RawQuery == "" {
			reqURL.RawQuery = "dns=" + encoded
		} else {
			q := reqURL.Query()
			q.Set("dns", encoded)
			reqURL.RawQuery = q.Encode()
		}
	}

	// Build *http.Request directly with &reqURL, avoiding reqURL.String() + url.Parse.
	req := &http.Request{
		Method:     http.MethodGet,
		URL:        &reqURL,
		Proto:      "HTTP/1.1",
		ProtoMajor: 1,
		ProtoMinor: 1,
		Header:     http.Header{"Accept": {"application/dns-message"}},
		Host:       reqURL.Host,
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("unexpected DoH HTTP status: %s", resp.Status)
	}
	buf, err := io.ReadAll(io.LimitReader(resp.Body, consts.DnsMaxMessageSize+1))
	if err != nil {
		return nil, err
	}
	if len(buf) > consts.DnsMaxMessageSize {
		return nil, fmt.Errorf("DoH response exceeds maximum DNS message size (%d bytes)", consts.DnsMaxMessageSize)
	}
	return buf, nil
}

type deadlineStream interface {
	SetReadDeadline(time.Time) error
	SetWriteDeadline(time.Time) error
}

func ResolveStream(stream io.ReadWriter, data []byte, quic bool, respBuf []byte) ([]byte, error) {
	return ResolveStreamWithTimeout(stream, data, quic, respBuf, resolveTcpTimeout)
}

// ResolveStreamWithTimeout is ResolveStream with a caller-chosen I/O deadline,
// used by DNS forwarders to enforce their end-to-end budget.
func ResolveStreamWithTimeout(stream io.ReadWriter, data []byte, quic bool, respBuf []byte, timeout time.Duration) ([]byte, error) {
	if len(data) > math.MaxUint16 {
		return nil, errors.New("dns message exceeds 65535 bytes")
	}
	if quic && len(data) < 2 {
		return nil, errors.New("dns message too short for DoQ")
	}
	if d, ok := stream.(deadlineStream); ok {
		deadline := time.Now().Add(timeout)
		d.SetReadDeadline(deadline)
		d.SetWriteDeadline(deadline)
	} else {
		return nil, errors.New("stream does not support deadlines")
	}

	buf := pool.GetBuffer(len(data) + 2)
	defer pool.PutBuffer(buf)
	// We should write two byte length in the front of stream DNS request.
	binary.BigEndian.PutUint16(buf, uint16(len(data)))
	if quic {
		// According https://datatracker.ietf.org/doc/html/rfc9250#section-4.2.1
		// msg id should set to 0 when transport over QUIC.
		// thanks https://github.com/natesales/q/blob/1cb2639caf69bd0a9b46494a3c689130df8fb24a/transport/quic.go#L97
		buf[2] = 0
		buf[3] = 0
		copy(buf[4:], data[2:])
	} else {
		copy(buf[2:], data)
	}
	_, err := stream.Write(buf)
	if err != nil {
		return nil, err
	}
	if quic {
		// RFC 9250 §4.2: DoQ clients MUST close the send side (STREAM FIN)
		// immediately after sending the query. In quic-go, Stream.Close closes
		// only the SendStream while keeping the ReceiveStream open for reading.
		if c, ok := stream.(io.Closer); ok {
			_ = c.Close()
		}
	}
	return readResolveStream(stream, buf[:2], respBuf)
}

func readResolveStream(stream io.ReadWriter, lenBuf []byte, respBuf []byte) (resp []byte, err error) {
	// Read two byte length.
	if _, err = io.ReadFull(stream, lenBuf[:2]); err != nil {
		return nil, common.Wrap(err, "failed to read DNS resp payload length")
	}
	respLen := int(binary.BigEndian.Uint16(lenBuf[:2]))
	if respBuf == nil {
		if respLen > consts.DnsMaxMessageSize {
			return nil, fmt.Errorf("DNS resp payload is too large")
		}
		respBuf = make([]byte, respLen)
	} else if respLen > len(respBuf) {
		return nil, fmt.Errorf("DNS resp payload is too large")
	}
	n, err := io.ReadFull(stream, respBuf[:respLen])
	if err != nil {
		return nil, common.Wrap(err, "failed to read DNS resp payload")
	}
	return respBuf[:n], nil
}

func ResolveUDP(conn net.Conn, data []byte, respBuf []byte) (resp []byte, err error) {
	return resolveUDPWithRetry(conn, data, respBuf, resolveUdpRetryInterval, resolveUdpRetryCount)
}

func resolveUDPWithRetry(conn net.Conn, data []byte, respBuf []byte, retryInterval time.Duration, retries int) (resp []byte, err error) {
	// Run write and read synchronously per attempt instead of spawning a reader
	// goroutine that borrows respBuf: on write error or timeout ResolveUDP
	// must never return while a background Read still writes into the caller's
	// pooled buffer.
	for range retries {
		deadline := time.Now().Add(retryInterval)
		_ = conn.SetWriteDeadline(deadline)
		if _, err = conn.Write(data); err != nil {
			return nil, common.Wrap(err, "udp write error")
		}
		_ = conn.SetReadDeadline(deadline)
		n, rErr := conn.Read(respBuf)
		if rErr == nil {
			return respBuf[:n], nil
		}
		var netErr net.Error
		if errors.As(rErr, &netErr) && netErr.Timeout() {
			continue
		}
		return nil, rErr
	}

	return nil, errors.New("dns lookup timeout")
}

func ResolveNetip(d netproxy.Dialer, dns netip.AddrPort, host string, typ uint16, network string) (addrs []netip.Addr, err error) {
	resources, err := resolve(d, dns, host, typ, network)
	if err != nil {
		return nil, err
	}
	for _, ans := range resources {
		if ans.Header().Rrtype != typ {
			continue
		}
		var (
			ip  netip.Addr
			okk bool
		)
		switch typ {
		case dnsmessage.TypeA:
			a, ok := ans.(*dnsmessage.A)
			if !ok {
				return nil, ErrBadDnsAns
			}
			ip, okk = netip.AddrFromSlice(a.A)
		case dnsmessage.TypeAAAA:
			a, ok := ans.(*dnsmessage.AAAA)
			if !ok {
				return nil, ErrBadDnsAns
			}
			ip, okk = netip.AddrFromSlice(a.AAAA)
		}
		if !okk {
			continue
		}
		addrs = append(addrs, ip)
	}
	return addrs, nil
}

func ResolveNS(d netproxy.Dialer, dns netip.AddrPort, host string, network string) (records []string, err error) {
	typ := dnsmessage.TypeNS
	resources, err := resolve(d, dns, host, typ, network)
	if err != nil {
		return nil, err
	}
	for _, ans := range resources {
		if ans.Header().Rrtype != typ {
			continue
		}
		ns, ok := ans.(*dnsmessage.NS)
		if !ok {
			return nil, ErrBadDnsAns
		}
		records = append(records, ns.Ns)
	}
	return records, nil
}

func ResolveSOA(d netproxy.Dialer, dns netip.AddrPort, host string, network string) (records []string, err error) {
	typ := dnsmessage.TypeSOA
	resources, err := resolve(d, dns, host, typ, network)
	if err != nil {
		return nil, err
	}
	for _, ans := range resources {
		if ans.Header().Rrtype != typ {
			continue
		}
		ns, ok := ans.(*dnsmessage.SOA)
		if !ok {
			return nil, ErrBadDnsAns
		}
		records = append(records, ns.Ns)
	}
	return records, nil
}

// DnsCheck sends one DNS query through the dialer and validates the reply.
// rtt is the round trip of the exchange measured after the dial: the time from
// writing the query to reading the reply. The dial itself (session checkout,
// stream open, handshake) is excluded, so the caller can use the value as a
// real round-trip estimate rather than a connection-setup latency.
func DnsCheck(dialer netproxy.Dialer, server string, network string, data []byte) (ok bool, rtt time.Duration, err error) {
	// Liveness-probe buffer, deliberately MTU-sized rather than
	// consts.DnsMaxMessageSize: DnsCheck only validates a minimal DNS header
	// (see below), and the query it sends carries no EDNS0 OPT, so a compliant
	// responder stays within 512 bytes — a 2048 bucket is four times that.
	// Keeping it small matters because this runs up to four times per dialer
	// per check round across the whole node fleet. The parsed path (resolve,
	// below) is the one that needs the full-message buffer.
	resp := pool.GetBuffer(consts.EthernetMtu)
	defer pool.PutBuffer(resp)
	resp, rtt, err = resolveMsg(dialer, server, network, data, resp)
	if err != nil {
		return false, 0, err
	}
	// A REALITY/cover-traffic fallback (or any hijacking middlebox) answers a
	// probe with well-formed non-DNS bytes — e.g. an HTTP error page from the
	// fallback site — which a content-blind check counts as "alive", keeping a
	// fully broken node selected. Validate the minimal DNS header instead: a
	// genuine reply carries the query's ID, the QR flag, and at least a full
	// header. An HTTP error page fails all three.
	if len(resp) < 12 {
		return false, 0, fmt.Errorf("dns check: response too short (%d bytes)", len(resp))
	}
	if resp[0] != data[0] || resp[1] != data[1] {
		return false, 0, fmt.Errorf("dns check: response id mismatch: %02x%02x != %02x%02x", resp[0], resp[1], data[0], data[1])
	}
	if resp[2]&0x80 == 0 {
		return false, 0, fmt.Errorf("dns check: response is not a reply (QR unset)")
	}
	return true, rtt, nil
}

// resolveMsg dials the server through the dialer, sends the query and reads the
// reply. rtt covers only the exchange after the dial (write query -> read
// reply); the dial (session checkout, stream open, handshake) is excluded.
func resolveMsg(dialer netproxy.Dialer, server string, network string, data []byte, respBuf []byte) (resp []byte, rtt time.Duration, err error) {
	ctx, cancel := context.WithTimeout(context.TODO(), consts.DefaultDialTimeout)
	defer cancel()
	conn, err := dialer.DialContext(ctx, network, server)
	if err != nil {
		return nil, 0, err
	}
	defer conn.Close()

	start := time.Now()
	if network == "tcp" {
		resp, err = ResolveStream(conn, data, false, respBuf)
	} else {
		resp, err = ResolveUDP(conn, data, respBuf)
	}
	if err != nil {
		return nil, 0, err
	}
	return resp, time.Since(start), nil
}

func resolve(dialer netproxy.Dialer, server netip.AddrPort, host string, typ uint16, network string) (ans []dnsmessage.RR, err error) {
	// Build DNS req.
	msg := dnsmessage.Msg{
		MsgHdr: dnsmessage.MsgHdr{
			Id:               uint16(fastrand.Intn(math.MaxUint16 + 1)),
			Response:         false,
			Opcode:           0,
			Truncated:        false,
			RecursionDesired: true,
			Authoritative:    false,
		},
	}
	msg.SetQuestion(common.CanonicalName(host), typ)

	data := pool.GetBuffer(consts.EthernetMtu)
	defer pool.PutBuffer(data)
	if data, err = msg.PackBuffer(data); err != nil {
		return nil, err
	}

	// Read buffer: see consts.DnsMaxMessageSize. The query buffer above stays
	// MTU-sized because a query is small by construction.
	respBuf := pool.GetBuffer(consts.DnsMaxMessageSize)
	defer pool.PutBuffer(respBuf)
	resp, _, err := resolveMsg(dialer, server.String(), network, data, respBuf)
	if err != nil {
		return nil, err
	}
	msg = dnsmessage.Msg{}
	if err = msg.Unpack(resp); err != nil {
		return nil, err
	}
	return msg.Answer, nil

}
