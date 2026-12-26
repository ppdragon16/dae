/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package dialer

import (
	"fmt"
	"runtime"
	"syscall"

	"golang.org/x/sys/unix"
)

// TproxyTCPMaxSeg defines the maximum segment size clamped on the tproxy
// stream listener. Clamping prevents oversized segments when proxied traffic
// is later encapsulated in tunnel protocols: the client sizes its segments to
// the LAN MTU, but after proxy encapsulation each segment carries extra
// headers and may exceed the egress path MTU. Setting TproxyTCPMaxSeg <= 0
// disables MSS clamping on the listener. Note: on Linux TCP connections with
// timestamp options (12 bytes), setting TCP_MAXSEG to 1380 yields an
// effective payload MSS of ~1368 bytes in data segments.
var TproxyTCPMaxSeg = 1380

func TproxyControl(c syscall.RawConn) error {
	var sockOptErr error
	controlErr := c.Control(func(fd uintptr) {
		// - https://www.kernel.org/doc/Documentation/networking/tproxy.txt
		if err := unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TRANSPARENT, 1); err != nil {
			sockOptErr = fmt.Errorf("error setting IP_TRANSPARENT socket option: %w", err)
			return
		}

		if err := unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); err != nil {
			sockOptErr = fmt.Errorf("error setting SO_REUSEADDR socket option: %w", err)
			return
		}

		e4 := unix.SetsockoptInt(int(fd), syscall.SOL_IP, unix.IP_RECVORIGDSTADDR, 1)
		e6 := unix.SetsockoptInt(int(fd), syscall.SOL_IPV6, unix.IPV6_RECVORIGDSTADDR, 1)
		if e4 != nil && e6 != nil {
			sockOptErr = fmt.Errorf("error setting IP_RECVORIGDSTADDR/IPV6_RECVORIGDSTADDR socket option: %w; %v", e4, e6)
			return
		}

		// Check socket type: apply TCP-specific options only on stream
		// sockets (this control also serves the UDP listeners). Only on
		// Linux: the eBPF datapath was never supported on the BSD targets,
		// and unix.TCP_MAXSEG is not defined on all of their toolchains.
		//
		// Deliberately NO TCP_FASTOPEN here (RFC 7413): this transparent
		// proxy listener receives redirected SYNs whose Fast Open cookies
		// were minted for the real destination, so they would fail
		// validation and risk unconsented duplicate delivery of
		// non-idempotent request data. See kdae fce18b20.
		if runtime.GOOS != "linux" {
			return
		}
		if sockType, err := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_TYPE); err == nil && sockType == unix.SOCK_STREAM {
			// Best-effort: a listener that refuses the clamp still works,
			// it just loses the oversize-segment protection.
			if TproxyTCPMaxSeg > 0 {
				_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_MAXSEG, TproxyTCPMaxSeg)
			}
		}
	})
	if controlErr != nil {
		return fmt.Errorf("error invoking socket control function: %w", controlErr)
	}
	return sockOptErr
}

func TransparentControl(c syscall.RawConn) error {
	var sockOptErr error
	controlErr := c.Control(func(fd uintptr) {
		if err := syscall.SetsockoptInt(int(fd), syscall.SOL_IP, syscall.IP_TRANSPARENT, 1); err != nil {
			sockOptErr = fmt.Errorf("error setting IP_TRANSPARENT socket option: %w", err)
		}
	})
	if controlErr != nil {
		return fmt.Errorf("error invoking socket control function: %w", controlErr)
	}
	return sockOptErr
}
