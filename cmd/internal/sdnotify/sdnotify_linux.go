//go:build linux

/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package sdnotify

import (
	"fmt"
	"net"
	"os"

	"golang.org/x/sys/unix"
)

// SdNotify sends a notification datagram to the systemd NOTIFY_SOCKET.
func SdNotify(state string) error {
	name := os.Getenv("NOTIFY_SOCKET")
	if name == "" {
		return ErrNoSocket
	}
	if len(name) < 2 || (name[0] != '/' && name[0] != '@') {
		return fmt.Errorf("invalid NOTIFY_SOCKET: %q", name)
	}
	conn, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: name, Net: "unixgram"})
	if err != nil {
		return err
	}
	defer conn.Close()
	_, err = conn.Write([]byte(state))
	return err
}

// Reloading notifies systemd that the service is beginning a reload.
func Reloading() error {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return fmt.Errorf("getting monotonic time: %w", err)
	}
	usec := int64(ts.Sec)*1e6 + int64(ts.Nsec)/1000
	return SdNotify(fmt.Sprintf("RELOADING=1\nMONOTONIC_USEC=%d", usec))
}
