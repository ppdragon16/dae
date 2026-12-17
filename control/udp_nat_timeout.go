/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"strings"
	"time"

	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/dae/component/sniffing"
)

// udpNatTickInterval is the granularity of the UDP NAT idle timer. The timer
// wakes this often, folds the window's traffic into lastTrafficNano, and
// closes the endpoint once lastTrafficNano is natTimeout in the past. A coarse
// cadence keeps the per-packet path to a single atomic store (no clock read)
// and bounds idle expiry to (natTimeout, natTimeout+udpNatTickInterval].
const udpNatTickInterval = 5 * time.Second

// udpNatBase anchors the monotonic timestamps the tick logic compares.
var udpNatBase = time.Now()

// udpNatNowNano returns a monotonic timestamp in nanoseconds. It is read once
// per tick, never on the per-packet path.
func udpNatNowNano() int64 {
	return time.Since(udpNatBase).Nanoseconds()
}

// DefaultNatTimeoutUDP is the base NAT timeout for a UDP endpoint: the
// RFC 4787 REQ-5 floor of two minutes. It is a variable for the task pool test,
// which shortens it; production never changes it.
var DefaultNatTimeoutUDP = 2 * time.Minute

// QuicNatTimeoutUDP is the idle window for flows whose proxy-side session is
// expensive to rebuild and whose client may legitimately pause: QUIC (its own
// idle timeout is negotiated, and a rebuilt endpoint gets a new forwarding
// source port) and proxy-backed transports (the proxy-side UDP session is lost
// with the endpoint). Five minutes is RFC 4787's recommended default for NAT
// UDP mappings, and upstream dae's QuicNatTimeout.
const QuicNatTimeoutUDP = 5 * time.Minute

// udpNatTimeoutFor returns the NAT window for a new UDP endpoint.
//
// Classification follows the signals that are certain at creation and need no
// configuration:
//
//   - a sniffed domain: UDP sniffing only parses QUIC, so a domain means a QUIC
//     flow;
//   - a QUIC Initial packet shape: covers QUIC on any port (udp_sniff_ports
//     defaults to 443 only) and flows whose SNI could not be parsed;
//   - a proxy-backed dialer: the datagram travels in a proxy-side UDP session
//     (hysteria2, tuic, ...), so rebuilding the endpoint also rebuilds that
//     session. Stateless transports (shadowsocks, SOCKS) forward each datagram
//     on its own and keep no session, so they stay on the base window.
func udpNatTimeoutFor(d *dialer.Dialer, sniffedDomain string, first []byte) time.Duration {
	if sniffedDomain != "" || sniffing.IsLikelyQuicInitialPacket(first) {
		return QuicNatTimeoutUDP
	}
	if isProxyBackedUdpDialer(d) && !isStatelessProxyBackedUdpProtocol(d) {
		return QuicNatTimeoutUDP
	}
	return DefaultNatTimeoutUDP
}

// isProxyBackedUdpDialer reports whether d reaches its destination through a
// proxy rather than dialing it directly. A proxy dialer carries its upstream
// address in the property; the direct and block dialers have none.
func isProxyBackedUdpDialer(d *dialer.Dialer) bool {
	return d != nil && d.Property != nil && d.Property.Address != ""
}

// isStatelessProxyBackedUdpProtocol reports whether the proxy transport
// forwards each datagram on its own. Shadowsocks and SOCKS have no
// session state to keep alive upstream, so a longer window buys nothing there.
func isStatelessProxyBackedUdpProtocol(d *dialer.Dialer) bool {
	if !isProxyBackedUdpDialer(d) {
		return false
	}
	switch strings.ToLower(d.Property.Protocol) {
	case "shadowsocks", "shadowsocksr", "socks4", "socks5":
		return true
	default:
		return false
	}
}
