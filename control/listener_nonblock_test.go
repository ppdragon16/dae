/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"context"
	"net"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func assertSocketNonblock(t *testing.T, sc syscall.Conn, label string) {
	t.Helper()
	raw, err := sc.SyscallConn()
	if err != nil {
		t.Fatalf("%s SyscallConn: %v", label, err)
	}
	var flags int
	var fcntlErr error
	if err := raw.Control(func(fd uintptr) {
		flags, fcntlErr = unix.FcntlInt(fd, unix.F_GETFL, 0)
	}); err != nil {
		t.Fatalf("%s Control: %v", label, err)
	}
	if fcntlErr != nil {
		t.Fatalf("%s F_GETFL: %v", label, fcntlErr)
	}
	if flags&unix.O_NONBLOCK == 0 {
		t.Fatalf("%s lost O_NONBLOCK (flags=0x%x)", label, flags)
	}
}

func TestWithListenSocketFdPreservesNonblock(t *testing.T) {
	tl, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenTCP: %v", err)
	}
	defer tl.Close()

	uc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer uc.Close()

	for _, tc := range []struct {
		label string
		conn  syscall.Conn
	}{
		{label: "tcp", conn: tl},
		{label: "udp", conn: uc},
	} {
		if err := withListenSocketFd(tc.conn, func(fd uint64) error {
			flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
			if err != nil {
				return err
			}
			if flags&unix.O_NONBLOCK == 0 {
				t.Fatalf("%s callback saw blocking fd (flags=0x%x)", tc.label, flags)
			}
			return nil
		}); err != nil {
			t.Fatalf("%s withListenSocketFd: %v", tc.label, err)
		}
		assertSocketNonblock(t, tc.conn, tc.label+" after withListenSocketFd")
	}
}

func TestControlPlaneCloseUnblocksIdleAcceptLoopsAfterSocketRegistration(t *testing.T) {
	cases := []struct {
		name  string
		close func(*ControlPlane) error
	}{
		{name: "Close", close: (*ControlPlane).Close},
		{name: "CloseUserspaceOnly", close: (*ControlPlane).CloseUserspaceOnly},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tl, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatalf("ListenTCP: %v", err)
			}
			t.Cleanup(func() { _ = tl.Close() })

			uc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatalf("ListenUDP: %v", err)
			}
			t.Cleanup(func() { _ = uc.Close() })

			if err := withListenSocketFd(tl, func(uint64) error { return nil }); err != nil {
				t.Fatalf("withListenSocketFd(tcp): %v", err)
			}
			if err := withListenSocketFd(uc, func(uint64) error { return nil }); err != nil {
				t.Fatalf("withListenSocketFd(udp): %v", err)
			}

			ctx, cancel := context.WithCancel(context.Background())
			cp := &ControlPlane{
				ctx:      ctx,
				cancel:   cancel,
				listener: &Listener{tcpListener: tl, packetConn: uc},
			}
			cp.addDeferFunc(func() error {
				_ = tl.SetDeadline(time.Unix(0, 1))
				return nil
			})
			cp.addDeferFunc(func() error {
				_ = uc.SetDeadline(time.Unix(0, 1))
				return nil
			})

			udpCh := make(chan *udpRoutineParam, 1)
			dnsCh := make(chan *udpRoutineParam, 1)
			cp.startAcceptLoops([]net.Listener{tl}, []*net.UDPConn{uc}, udpCh, dnsCh)

			// Let loopTcp park in Accept and loopUdp park in recvBatch with no traffic.
			time.Sleep(30 * time.Millisecond)

			done := make(chan error, 1)
			go func() {
				done <- tc.close(cp)
			}()

			select {
			case err := <-done:
				if err != nil {
					t.Fatalf("%s returned error: %v", tc.name, err)
				}
			case <-time.After(time.Second):
				_ = tl.Close()
				_ = uc.Close()
				t.Fatalf("%s hung waiting for idle accept/udp loops to exit", tc.name)
			}
		})
	}
}
