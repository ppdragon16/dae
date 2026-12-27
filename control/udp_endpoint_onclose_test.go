/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"testing"
	"time"

	"github.com/daeuniverse/dae/component/outbound/dialer"
)

func TestUdpEndpointRunOnCloseAfterDialOptionRecycle(t *testing.T) {
	d := dialer.NewDialer(ttlTestDialer{}, &dialer.GlobalOption{}, &dialer.Property{}, false)
	dialOption := ObtainDialOption()
	dialOption.Dialer = d

	ue := &UdpEndpoint{dialer: dialOption.Dialer}
	entry := &connectionEntry{network: "udp"}
	ue.connID = registerConnection(entry)
	ue.registeredOnDialer = ue.dialer.RegisterUdpEndpointDirect(ue)
	if !ue.registeredOnDialer {
		t.Fatal("RegisterUdpEndpointDirect returned false for open dialer")
	}

	// Simulate createUdpEndpoint returning and zeroing/recycling dialOption.
	RecycleDialOption(dialOption)

	// Retiring the dialer must wait until the endpoint runs teardown.
	d.Retire()
	if d.Closed() {
		t.Fatal("retired dialer closed while UDP endpoint was still registered")
	}

	// Calling runOnClose (twice for idempotence) must not panic, must unregister
	// from the original dialer so it closes, and must remove the registry row.
	ue.runOnClose()
	ue.runOnClose()

	deadline := time.Now().Add(2 * time.Second)
	for !d.Closed() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !d.Closed() {
		t.Fatal("retired dialer did not close after UdpEndpoint.runOnClose")
	}

	for _, e := range appendConnections(nil) {
		if e.ID == ue.connID {
			t.Fatalf("connection entry %d still present after UdpEndpoint.runOnClose", ue.connID)
		}
	}
}

func TestUdpEndpointRunOnCloseZeroValueSafe(t *testing.T) {
	(&UdpEndpoint{}).runOnClose()
	(&UdpEndpoint{registeredOnDialer: true}).runOnClose()
}
