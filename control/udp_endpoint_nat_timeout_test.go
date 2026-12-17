/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"testing"
	"time"

	"github.com/daeuniverse/dae/component/outbound/dialer"
	D "github.com/daeuniverse/outbound/dialer"
)

// TestUdpEndpointNatTick pins the idle rule: each 5-second tick folds whether
// its window saw traffic into the last-traffic instant, and the endpoint closes
// only once that instant is natTimeout in the past. Client writes count toward
// the window just like replies do: counting replies alone let a send-only flow
// expire while its client was still active, and rebuilding it changed the
// proxy-side source port.
func TestUdpEndpointNatTick(t *testing.T) {
	const timeout = 5 * time.Minute
	base := udpNatNowNano()
	at := func(d time.Duration) int64 { return base + int64(d) }

	t.Run("idle closes at natTimeout", func(t *testing.T) {
		ue := newReplyTestEndpoint(t, &scriptedReplyConn{})
		ue.natTimeout = timeout
		ue.lastTrafficNano.Store(base)
		if !ue.natTick(at(timeout - 5*time.Second)) {
			t.Fatal("closed before natTimeout")
		}
		if ue.IsClosed() {
			t.Fatal("an idle tick before natTimeout closed the endpoint")
		}
		if ue.natTick(at(timeout)) {
			t.Fatal("an idle tick at natTimeout did not close the endpoint")
		}
		if !ue.IsClosed() {
			t.Fatal("an idle tick at natTimeout did not close the endpoint")
		}
	})

	t.Run("client write resets the last-traffic instant", func(t *testing.T) {
		ue := newReplyTestEndpoint(t, &scriptedReplyConn{})
		ue.natTimeout = timeout
		ue.lastTrafficNano.Store(base)
		if _, err := ue.WriteTo([]byte("client write"), ue.Src); err != nil {
			t.Fatal(err)
		}
		// This tick is a full timeout after the initial instant, but its
		// window saw a client write, so it moves the instant to itself instead
		// of closing.
		reset := at(timeout + 5*time.Second)
		if !ue.natTick(reset) {
			t.Fatal("closed although the window saw a client write")
		}
		if got := ue.lastTrafficNano.Load(); got != reset {
			t.Fatalf("lastTrafficNano = %d, want the tick's %d", got, reset)
		}
		if !ue.natTick(reset + int64(timeout) - 1) {
			t.Fatal("closed before natTimeout after the reset")
		}
		if ue.natTick(reset + int64(timeout)) {
			t.Fatal("did not close natTimeout after the reset")
		}
	})
}

// TestUdpEndpointNatTickReplyTraffic: a reply read by the loop marks the
// window as well, the same way a client write does.
func TestUdpEndpointNatTickReplyTraffic(t *testing.T) {
	conn := &scriptedReplyConn{steps: []replyStep{{payload: []byte("reply")}}}
	ue := newReplyTestEndpoint(t, conn)
	ue.natTimeout = time.Minute
	ue.lastTrafficNano.Store(udpNatNowNano())
	ue.run()
	if !ue.sawTraffic.Load() {
		t.Fatal("a reply did not count toward the NAT window")
	}
}

// quicInitial is the shortest byte string IsLikelyQuicInitialPacket accepts:
// long header form (bit 7) and the Initial long packet type (bits 4-5 == 0).
var quicInitial = []byte{0xc0, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00}

func testDialer(address, protocol string) *dialer.Dialer {
	return &dialer.Dialer{Property: &dialer.Property{Property: D.Property{
		Name:     "test",
		Address:  address,
		Protocol: protocol,
	}}}
}

// TestUdpNatTimeoutFor pins the window tier: QUIC and proxy-backed flows get
// the long window, a direct stateless flow the RFC 4787 floor.
func TestUdpNatTimeoutFor(t *testing.T) {
	tests := []struct {
		name    string
		dialer  *dialer.Dialer
		sniffed string
		first   []byte
		want    time.Duration
	}{
		{"direct non-quic", testDialer("", ""), "", []byte("hello"), DefaultNatTimeoutUDP},
		{"direct quic initial", testDialer("", ""), "", quicInitial, QuicNatTimeoutUDP},
		{"direct sniffed quic", testDialer("", ""), "video.example.com", nil, QuicNatTimeoutUDP},
		{"proxy-backed hysteria2", testDialer("1.2.3.4:443", "hysteria2"), "", []byte("hello"), QuicNatTimeoutUDP},
		{"proxy-backed tuic", testDialer("1.2.3.4:443", "tuic"), "", []byte("hello"), QuicNatTimeoutUDP},
		{"stateless shadowsocks", testDialer("1.2.3.4:443", "shadowsocks"), "", []byte("hello"), DefaultNatTimeoutUDP},
		{"stateless socks5", testDialer("1.2.3.4:1080", "socks5"), "", []byte("hello"), DefaultNatTimeoutUDP},
		{"nil dialer", nil, "", []byte("hello"), DefaultNatTimeoutUDP},
	}
	for _, test := range tests {
		if got := udpNatTimeoutFor(test.dialer, test.sniffed, test.first); got != test.want {
			t.Errorf("%s: udpNatTimeoutFor = %v, want %v", test.name, got, test.want)
		}
	}
}
