/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	D "github.com/daeuniverse/outbound/dialer"
)

type startupDNSStubProxy struct {
	raceStubProxy
	delay   time.Duration
	allowV4 bool
	allowV6 bool
}

func (s *startupDNSStubProxy) Connect() error    { return nil }
func (s *startupDNSStubProxy) Disconnect() error { return nil }

func (s *startupDNSStubProxy) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, _, _ := net.SplitHostPort(address)
	isV6 := false
	if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
		isV6 = true
	}
	if (isV6 && !s.allowV6) || (!isV6 && !s.allowV4) {
		return nil, errors.New("address family disabled in stub")
	}
	if s.delay > 0 {
		select {
		case <-time.After(s.delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		var q [512]byte
		var txID [2]byte
		if network == "tcp" {
			var lenBuf [2]byte
			if _, err := io.ReadFull(server, lenBuf[:]); err != nil {
				return
			}
			n := int(binary.BigEndian.Uint16(lenBuf[:]))
			if n < 2 || n > len(q) {
				return
			}
			if _, err := io.ReadFull(server, q[:n]); err != nil {
				return
			}
			txID[0], txID[1] = q[0], q[1]
			var resp [14]byte
			binary.BigEndian.PutUint16(resp[:2], 12)
			resp[2], resp[3] = txID[0], txID[1]
			resp[4] = 0x80 // QR=1
			_, _ = server.Write(resp[:])
		} else {
			n, err := server.Read(q[:])
			if err != nil || n < 2 {
				return
			}
			var resp [12]byte
			resp[0], resp[1] = q[0], q[1]
			resp[2] = 0x80 // QR=1
			_, _ = server.Write(resp[:])
		}
	}()
	return client, nil
}

func TestWaitForOutboundsReadyEventDriven(t *testing.T) {
	common.InitMetrics()

	cases := []struct {
		name    string
		dns     []string
		allowV4 bool
		allowV6 bool
	}{
		{name: "tcp4", dns: []string{"1.1.1.1:53"}, allowV4: true, allowV6: false},
		{name: "tcp6_only", dns: []string{"[2606:4700:4700::1111]:53"}, allowV4: false, allowV6: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			option := &dialer.GlobalOption{
				CheckOptionsProvider: dialer.NewStaticCheckOptionsProvider(dialer.CheckOptions{
					UdpCheckDns:   tc.dns,
					CheckInterval: time.Hour,
				}),
			}
			proxy := &startupDNSStubProxy{
				delay:   40 * time.Millisecond,
				allowV4: tc.allowV4,
				allowV6: tc.allowV6,
			}
			d := dialer.NewDialer(proxy, option, &dialer.Property{Property: D.Property{Name: "node-" + tc.name}}, true)
			defer d.Close()

			readyNotify := make(chan struct{}, 1)
			g := outbound.NewDialerGroup(
				option,
				"proxy",
				[]*dialer.Dialer{d},
				[]*dialer.Annotation{{}},
				dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed, FixedIndex: 0},
				func(alive bool, _ *common.NetworkType) {
					if alive {
						select {
						case readyNotify <- struct{}{}:
						default:
						}
					}
				},
			)
			defer g.Close()
			d.ActivateCheck()

			outbounds := []*outbound.DialerGroup{nil, nil, g}
			name2ID := map[string]uint8{"proxy": 2}
			toWait := map[consts.OutboundIndex]bool{2: true}

			start := time.Now()
			pending := waitForOutboundsReady(outbounds, name2ID, toWait, readyNotify, 5*time.Second)
			elapsed := time.Since(start)
			if len(pending) != 0 {
				t.Fatalf("pending = %v, want empty", pending)
			}
			// Must wake via readyNotify well before both the legacy 1s poll
			// sleep and the 200ms safety ticker.
			if elapsed > 180*time.Millisecond {
				t.Fatalf("waitForOutboundsReady took %v, expected immediate wake after ~40ms", elapsed)
			}
		})
	}
}

func TestAttachLoadedBpfEjectAndCloseOrder(t *testing.T) {
	// Case 1: cold start core with nil bpf -> attachLoadedBpf -> EjectBpf
	// must drop bpf.Close (index 0) and leave ifmgr.Close intact.
	core := newControlPlaneCore(nil, nil, false)
	if !core.bpfEjected {
		t.Fatalf("expected bpfEjected=true while bpf is nil")
	}
	if !core.connectivitySuppressed.Load() {
		t.Fatalf("expected connectivitySuppressed=true while bpf is nil")
	}
	if len(core.deferFuncs) != 1 {
		t.Fatalf("len(deferFuncs) before attach = %d, want 1 (ifmgr.Close)", len(core.deferFuncs))
	}

	bpf := &bpfState{bpfObjects: new(bpfObjects)}
	core.attachLoadedBpf(bpf)
	if core.bpfEjected {
		t.Fatalf("expected bpfEjected=false after attachLoadedBpf")
	}
	if len(core.deferFuncs) != 2 {
		t.Fatalf("len(deferFuncs) after attach = %d, want 2 ([bpf.Close, ifmgr.Close])", len(core.deferFuncs))
	}

	ejected := core.EjectBpf()
	if ejected != bpf {
		t.Fatalf("EjectBpf returned %p, want %p", ejected, bpf)
	}
	if !core.bpfEjected {
		t.Fatalf("expected bpfEjected=true after EjectBpf")
	}
	if len(core.deferFuncs) != 1 {
		t.Fatalf("len(deferFuncs) after EjectBpf = %d, want 1 (ifmgr.Close kept)", len(core.deferFuncs))
	}
	if err := core.Close(); err != nil {
		t.Fatalf("core.Close after EjectBpf: %v", err)
	}
	_ = ejected.Close()

	// Case 2: cold start core closed before attachLoadedBpf (early init error)
	// must cleanly close ifmgr without touching nil bpf.
	earlyFailCore := newControlPlaneCore(nil, nil, false)
	if err := earlyFailCore.Close(); err != nil {
		t.Fatalf("earlyFailCore.Close: %v", err)
	}
}
