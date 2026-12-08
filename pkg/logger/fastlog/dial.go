/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package fastlog

import (
	"net/netip"
	"strconv"

	"github.com/daeuniverse/outbound/pool"
)

// LogDial writes a connection-dial log line. All parameters are raw types;
// formatting (MAC, process name, address:port, etc.) is done inline with
// zero heap allocations in the logging framework.
//
// Output format:
//
//	time="..." level=info msg="[TCP] src <-> dst" network=tcp sniffed=example.com ip="1.2.3.4:80" pid=1234 ifindex=2 dscp=0 pname=curl mac="aa:bb:cc:dd:ee:ff" outbound=my-out ...
func LogDial(
	src, dst netip.AddrPort,
	network string, // e.g. "tcp4", "udp6" — from NetworkType.String()
	sniffed string, // sniffed domain, may be empty
	pname [16]uint8,
	mac [6]uint8,
	pid, ifindex uint32,
	dscp uint8,
	controlPlaneRoute bool,
	fallbackIpVersion bool,
	dialTarget string,
	fallback bool,
	outbound, policy, dialerName string,
	originalOutbound, originalPolicy, fallbackDialer string,
) {
	if !Enabled() {
		return
	}

	base := pool.GetBuffer(512)
	buf := base[:0]
	ts := std.getTs()

	// Header: time + level
	buf = appendTs(buf, ts)
	buf = appendLvl(buf)

	// Message: [PROTO] src <-> dst  or  [PROTO] src <-(fallback)-> dst
	buf = append(buf, ` msg="`...)
	buf = append(buf, '[')
	buf = appendUpper(buf, network)
	if fallbackIpVersion {
		buf = append(buf, " (fallback)"...)
	}
	buf = append(buf, "] "...)
	buf = appendSource(buf, src, dst.Addr())
	if fallback {
		buf = append(buf, " <-(fallback)-> "...)
	} else {
		buf = append(buf, " <-> "...)
	}
	if sniffed != "" {
		// Show sniffed domain:port for human readability.
		// The original IP is preserved in the ip="..." field.
		buf = append(buf, sniffed...)
		buf = append(buf, ':')
		buf = strconv.AppendUint(buf, uint64(dst.Port()), 10)
	} else {
		buf = append(buf, dialTarget...)
	}
	buf = append(buf, '"')

	// Fields
	buf = appendStr(buf, "network", network)
	if sniffed != "" {
		buf = appendStr(buf, "sniffed", sniffed)
	}
	buf = append(buf, ` ip="`...)
	buf = appendAddrPort(buf, dst)
	buf = append(buf, '"')
	buf = appendUint(buf, "pid", pid)
	buf = appendUint(buf, "ifindex", ifindex)
	buf = appendUint(buf, "dscp", uint32(dscp))
	buf = appendPnameField(buf, pname)
	buf = appendMacField(buf, mac)

	if controlPlaneRoute {
		buf = appendBool(buf, "controlPlaneRoute", true)
	}

	// A fallback row reports both sides: "outbound" is the group that actually
	// serves, "originalOutbound" the one routing chose. Consumers that key on
	// outbound/dialer (the panel) see the row either way; the original fields
	// stay for readers that want the whole story.
	buf = appendStr(buf, "outbound", outbound)
	buf = appendStr(buf, "policy", policy)
	buf = appendStr(buf, "dialer", dialerName)
	if fallback {
		buf = appendStr(buf, "originalOutbound", originalOutbound)
		buf = appendStr(buf, "originalPolicy", originalPolicy)
		buf = appendStr(buf, "fallbackDialer", fallbackDialer)
	}

	buf = append(buf, '\n')

	std.writeBuf(buf)
	// base, not buf: a line longer than 512 bytes makes append reallocate and
	// buf then points at an unpooled array, which PutBuffer would drop.
	pool.PutBuffer(base)
}
