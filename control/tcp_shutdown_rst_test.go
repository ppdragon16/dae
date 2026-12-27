/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"context"
	"errors"
	"net"
	"syscall"
	"testing"
	"time"
)

func loopbackTCPPair(t *testing.T) (client, server *net.TCPConn) {
	t.Helper()
	ln, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenTCP: %v", err)
	}
	defer ln.Close()

	srvCh := make(chan *net.TCPConn, 1)
	errCh := make(chan error, 1)
	go func() {
		c, aerr := ln.AcceptTCP()
		if aerr != nil {
			errCh <- aerr
			return
		}
		srvCh <- c
	}()

	cli, err := net.DialTCP("tcp", nil, ln.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatalf("DialTCP: %v", err)
	}
	select {
	case srv := <-srvCh:
		return cli, srv
	case aerr := <-errCh:
		_ = cli.Close()
		t.Fatalf("AcceptTCP: %v", aerr)
	}
	return nil, nil
}

func TestCloseSendsTCPResetToAcceptedClients(t *testing.T) {
	cases := []struct {
		name     string
		sendData bool
	}{
		{name: "idle_socket", sendData: false},
		{name: "with_inflight_data", sendData: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client, server := loopbackTCPPair(t)
			defer client.Close()

			if tc.sendData {
				if _, err := client.Write([]byte("hello")); err != nil {
					_ = server.Close()
					t.Fatalf("client.Write: %v", err)
				}
			}

			ctx, cancel := context.WithCancel(context.Background())
			cp := &ControlPlane{ctx: ctx, cancel: cancel}
			cp.inConnections.add(server)

			if err := cp.Close(); err != nil {
				t.Fatalf("cp.Close: %v", err)
			}

			_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
			var buf [16]byte
			_, err := client.Read(buf[:])
			if !errors.Is(err, syscall.ECONNRESET) {
				t.Fatalf("client.Read err = %v, want syscall.ECONNRESET (not EOF)", err)
			}
		})
	}
}

func TestCloseResetsBacklogListenerOnShutdownAndPreservesOnReload(t *testing.T) {
	origDelay := tcpResetDrainDelay
	tcpResetDrainDelay = 30 * time.Millisecond
	t.Cleanup(func() { tcpResetDrainDelay = origDelay })

	t.Run("shutdown_closes_listener_resets_backlog_and_waits", func(t *testing.T) {
		ln, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatalf("ListenTCP: %v", err)
		}
		defer ln.Close()

		// Queue a connection in the accept backlog without calling Accept().
		client, err := net.DialTCP("tcp", nil, ln.Addr().(*net.TCPAddr))
		if err != nil {
			t.Fatalf("DialTCP: %v", err)
		}
		defer client.Close()

		ctx, cancel := context.WithCancel(context.Background())
		core := newControlPlaneCore(&bpfState{bpfObjects: new(bpfObjects)}, nil, false)
		cp := &ControlPlane{
			ctx:      ctx,
			cancel:   cancel,
			core:     core,
			listener: &Listener{tcpListener: ln},
		}

		start := time.Now()
		if err := cp.Close(); err != nil {
			t.Fatalf("cp.Close: %v", err)
		}
		elapsed := time.Since(start)
		if elapsed < tcpResetDrainDelay-5*time.Millisecond {
			t.Fatalf("cp.Close returned in %v, expected drain delay >= %v", elapsed, tcpResetDrainDelay)
		}

		if _, aerr := ln.Accept(); !errors.Is(aerr, net.ErrClosed) {
			t.Fatalf("expected listener to be closed on shutdown, Accept err = %v", aerr)
		}

		_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
		var buf [16]byte
		_, rerr := client.Read(buf[:])
		if !errors.Is(rerr, syscall.ECONNRESET) {
			t.Fatalf("backlog client.Read err = %v, want syscall.ECONNRESET", rerr)
		}
	})

	t.Run("reload_preserves_listener_and_skips_drain", func(t *testing.T) {
		prev := tcpResetDrainDelay
		tcpResetDrainDelay = 200 * time.Millisecond
		t.Cleanup(func() { tcpResetDrainDelay = prev })

		ln, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatalf("ListenTCP: %v", err)
		}
		defer ln.Close()

		client, err := net.DialTCP("tcp", nil, ln.Addr().(*net.TCPAddr))
		if err != nil {
			t.Fatalf("DialTCP: %v", err)
		}
		defer client.Close()

		preRelayCli, preRelaySrv := loopbackTCPPair(t)
		defer preRelayCli.Close()
		defer preRelaySrv.Close()

		ctx, cancel := context.WithCancel(context.Background())
		core := newControlPlaneCore(&bpfState{bpfObjects: new(bpfObjects)}, nil, false)
		bpf := core.EjectBpf()
		defer bpf.Close()

		cp := &ControlPlane{
			ctx:      ctx,
			cancel:   cancel,
			core:     core,
			listener: &Listener{tcpListener: ln},
		}
		cp.inConnections.add(preRelaySrv)

		start := time.Now()
		if err := cp.Close(); err != nil {
			t.Fatalf("cp.Close: %v", err)
		}
		if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
			t.Fatalf("reload cp.Close took %v, expected drain delay to be skipped", elapsed)
		}

		// Reload without --abort must leave pre-relay connections un-aborted.
		if _, err := preRelayCli.Write([]byte("ping")); err != nil {
			t.Fatalf("pre-relay client write failed after reload close: %v", err)
		}
		_ = preRelaySrv.SetReadDeadline(time.Now().Add(time.Second))
		var rbuf [4]byte
		if n, err := preRelaySrv.Read(rbuf[:]); err != nil || string(rbuf[:n]) != "ping" {
			t.Fatalf("pre-relay server read = (%q, %v), want (\"ping\", nil)", string(rbuf[:n]), err)
		}

		_ = ln.SetDeadline(time.Now().Add(2 * time.Second))
		accepted, aerr := ln.Accept()
		if aerr != nil {
			t.Fatalf("expected listener to stay open on reload, Accept err = %v", aerr)
		}
		_ = accepted.Close()
	})
}

func TestCloseSkipsDrainDelayWhenIdleOrKeepDatapath(t *testing.T) {
	origDelay := tcpResetDrainDelay
	tcpResetDrainDelay = 250 * time.Millisecond
	t.Cleanup(func() { tcpResetDrainDelay = origDelay })

	t.Run("idle_no_conns_no_listener", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		core := newControlPlaneCore(&bpfState{bpfObjects: new(bpfObjects)}, nil, false)
		cp := &ControlPlane{ctx: ctx, cancel: cancel, core: core}

		start := time.Now()
		if err := cp.Close(); err != nil {
			t.Fatalf("cp.Close: %v", err)
		}
		if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
			t.Fatalf("idle cp.Close took %v, expected drain delay to be skipped", elapsed)
		}
	})

	t.Run("keep_datapath_skips_drain", func(t *testing.T) {
		client, server := loopbackTCPPair(t)
		defer client.Close()

		ctx, cancel := context.WithCancel(context.Background())
		core := newControlPlaneCore(&bpfState{bpfObjects: new(bpfObjects)}, nil, false)
		cp := &ControlPlane{ctx: ctx, cancel: cancel, core: core}
		cp.inConnections.add(server)

		start := time.Now()
		if err := cp.CloseUserspaceOnly(); err != nil {
			t.Fatalf("cp.CloseUserspaceOnly: %v", err)
		}
		if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
			t.Fatalf("CloseUserspaceOnly took %v, expected drain delay to be skipped", elapsed)
		}

		_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
		var buf [16]byte
		if _, err := client.Read(buf[:]); !errors.Is(err, syscall.ECONNRESET) {
			t.Fatalf("client.Read err = %v, want syscall.ECONNRESET", err)
		}
		_ = core.Close()
	})
}

func TestAbortConnectionsIdempotentWithClose(t *testing.T) {
	client, server := loopbackTCPPair(t)
	defer client.Close()

	ctx, cancel := context.WithCancel(context.Background())
	cp := &ControlPlane{ctx: ctx, cancel: cancel}
	cp.inConnections.add(server)

	if err := cp.AbortConnections(); err != nil {
		t.Fatalf("cp.AbortConnections: %v", err)
	}
	if err := cp.Close(); err != nil {
		t.Fatalf("cp.Close after AbortConnections: %v", err)
	}

	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	var buf [16]byte
	if _, err := client.Read(buf[:]); !errors.Is(err, syscall.ECONNRESET) {
		t.Fatalf("client.Read err = %v, want syscall.ECONNRESET", err)
	}
}

type errClosingListener struct {
	net.Listener
	closeErr error
}

func (l errClosingListener) Close() error { return l.closeErr }

func TestListenerCloseIgnoreErrClosedPreservesRealError(t *testing.T) {
	realErr := errors.New("boom: close failed")
	ln := &Listener{
		tcpListener:       errClosingListener{closeErr: net.ErrClosed},
		extraTcpListeners: []net.Listener{errClosingListener{closeErr: realErr}},
	}

	if err := ln.closeIgnoreErrClosed(); !errors.Is(err, realErr) || errors.Is(err, net.ErrClosed) {
		t.Fatalf("closeIgnoreErrClosed() = %v, want %v without net.ErrClosed", err, realErr)
	}
	if err := ln.Close(); !errors.Is(err, net.ErrClosed) || !errors.Is(err, realErr) {
		t.Fatalf("Close() = %v, want both net.ErrClosed and %v", err, realErr)
	}
}

type cancelOnAcceptListener struct {
	net.Listener
	cancel context.CancelFunc
}

func (l cancelOnAcceptListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.cancel()
	}
	return c, err
}

func TestLoopTcpResetsAcceptedConnWhenCtxCanceled(t *testing.T) {
	ln, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenTCP: %v", err)
	}
	defer ln.Close()

	client, err := net.DialTCP("tcp", nil, ln.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatalf("DialTCP: %v", err)
	}
	defer client.Close()

	ctx, cancel := context.WithCancel(context.Background())
	cp := &ControlPlane{ctx: ctx, cancel: cancel}

	done := make(chan struct{})
	go func() {
		defer close(done)
		cp.loopTcp(cancelOnAcceptListener{Listener: ln, cancel: cancel})
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("loopTcp did not exit promptly after ctx cancel on Accept")
	}

	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	var buf [16]byte
	if _, err := client.Read(buf[:]); !errors.Is(err, syscall.ECONNRESET) {
		t.Fatalf("client.Read err = %v, want syscall.ECONNRESET", err)
	}
}
