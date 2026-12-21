/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"context"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/outbound/netproxy"
)

// replyConn scripts the reply stream of a fake outbound transport: each entry
// is either a short-buffer drop or a reply payload. It records the buffer size
// of every read.
type replyStep struct {
	shortBuffer bool
	payload     []byte
}

type scriptedReplyConn struct {
	steps           []replyStep
	sizes           []int
	next            int
	shortBufferHits int
}

func (c *scriptedReplyConn) ReadFrom(p []byte) (int, net.Addr, error) {
	c.sizes = append(c.sizes, len(p))
	if c.next >= len(c.steps) {
		return 0, nil, io.EOF
	}
	step := c.steps[c.next]
	c.next++
	if step.shortBuffer || len(step.payload) > len(p) {
		c.shortBufferHits++
		return 0, nil, netproxy.DatagramDropped(io.ErrShortBuffer)
	}
	n := copy(p, step.payload)
	return n, nil, nil
}

func (c *scriptedReplyConn) ReadFromAddrPort(p []byte) (int, netip.AddrPort, error) {
	n, a, err := c.ReadFrom(p)
	return n, ToAddrPort(a), err
}

func (c *scriptedReplyConn) WriteTo(p []byte, addr net.Addr) (int, error) { return len(p), nil }
func (c *scriptedReplyConn) WriteToAddrPort(p []byte, ap netip.AddrPort) (int, error) {
	return len(p), nil
}
func (c *scriptedReplyConn) Close() error                       { return nil }
func (c *scriptedReplyConn) LocalAddr() net.Addr                { return nil }
func (c *scriptedReplyConn) SetDeadline(t time.Time) error      { return nil }
func (c *scriptedReplyConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *scriptedReplyConn) SetWriteDeadline(t time.Time) error { return nil }

// newReplyTestEndpoint builds a UdpEndpoint whose read loop can run without a
// real Anyfrom socket or registry: writes go to a local socket and never hit
// the network path the test cares about.
func newReplyTestEndpoint(t *testing.T, conn net.PacketConn) *UdpEndpoint {
	t.Helper()
	common.InitMetrics()
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	// Replies are written to the "client" address; a local socket keeps that
	// write on loopback so the loop reaches the end of an iteration.
	client, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	// The Anyfrom reference count is 2 so Recycle returns without touching its
	// timer; no real socket is bound into the Anyfrom itself.
	af := &Anyfrom{UDPConn: pc, ttl: time.Minute, refCount: 2}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	return &UdpEndpoint{
		UdpEndpointKey: UdpEndpointKey{
			Src: client.LocalAddr().(*net.UDPAddr).AddrPort(),
			Dst: netip.MustParseAddrPort("10.0.0.1:53"),
		},
		conn:           conn,
		af:             af,
		ctx:            ctx,
		cancel:         cancel,
		natTimeout:     time.Minute,
		counterTraffic: new(common.Series),
	}
}

// TestUdpEndpointReadBufferGrowsAfterShortBufferDrop pins the response to a
// short-buffer drop (idea from kdae 246eb44d): a transport that reports it
// drained a datagram larger than the read buffer makes the flow read with a
// larger buffer from then on, instead of dropping every oversized reply of the
// session. The buffer grows one step per drop, so a single large datagram does
// not pin the largest buffer for the flow's lifetime.
func TestUdpEndpointReadBufferGrowsAfterShortBufferDrop(t *testing.T) {
	conn := &scriptedReplyConn{steps: []replyStep{
		{shortBuffer: true}, {shortBuffer: true}, {shortBuffer: true},
		{shortBuffer: true}, {shortBuffer: true}, {shortBuffer: true},
		{shortBuffer: true},
	}}
	ue := newReplyTestEndpoint(t, conn)
	ue.run()

	want := []int{consts.EthernetMtu, 4096, 8192, 16384, 32768, 65536, 65536, 65536}
	if len(conn.sizes) != len(want) {
		t.Fatalf("reads = %v, want sizes %v", conn.sizes, want)
	}
	for i := range want {
		if conn.sizes[i] != want[i] {
			t.Fatalf("read %d used buffer %d, want %d (all reads: %v)", i+1, conn.sizes[i], want[i], conn.sizes)
		}
	}
}

// TestUdpEndpointReadBufferShrinksAfterSmallReplies pins the other half: once a
// flow is back to replies that use well under half of the buffer, the buffer
// steps back toward udpReadSize instead of keeping the largest size a past
// datagram made it need.
func TestUdpEndpointReadBufferShrinksAfterSmallReplies(t *testing.T) {
	small := []byte("tiny reply")
	steps := []replyStep{{shortBuffer: true}, {shortBuffer: true}, {shortBuffer: true}, {shortBuffer: true}, {shortBuffer: true}, {shortBuffer: true}}
	for i := 0; i < 3*udpReadShrinkAfter; i++ {
		steps = append(steps, replyStep{payload: small})
	}
	conn := &scriptedReplyConn{steps: steps}
	ue := newReplyTestEndpoint(t, conn)
	ue.run()

	// Six drops grow the buffer 1500 -> 65536 (reads 1..6). Then each block of
	// udpReadShrinkAfter small replies shrinks it one step.
	if len(conn.sizes) != len(steps)+1 {
		t.Fatalf("reads = %d, want %d (sizes: %v)", len(conn.sizes), len(steps)+1, conn.sizes)
	}
	got := conn.sizes[len(steps)]
	want := 65536 >> 3 // three shrink steps after 3*udpReadShrinkAfter small replies
	if got != want {
		t.Fatalf("buffer after %d small replies = %d, want %d", 3*udpReadShrinkAfter, got, want)
	}
}

// TestUdpEndpointReadBufferNoShrinkOscillation1501To2047 pins the fix for
// 1501..2047 B replies: after a 1500 B short-buffer drop grows readSize to
// 4096, replies in 1501..2047 B are < 4096/2 (2048) yet larger than the next
// shrink step (1500). They must keep readSize at 4096 instead of shrinking back
// to 1500 and dropping every 9th datagram, while <= 1500 B replies still shrink.
func TestUdpEndpointReadBufferNoShrinkOscillation1501To2047(t *testing.T) {
	reply1700 := make([]byte, 1700)
	steps := make([]replyStep, 0, 21)
	steps = append(steps, replyStep{shortBuffer: true})
	for i := 0; i < 20; i++ {
		steps = append(steps, replyStep{payload: reply1700})
	}
	conn := &scriptedReplyConn{steps: steps}
	ue := newReplyTestEndpoint(t, conn)
	ue.run()

	if conn.shortBufferHits != 1 {
		t.Fatalf("short-buffer drops = %d, want 1 (initial 1500B drop only; sizes=%v)", conn.shortBufferHits, conn.sizes)
	}
	if len(conn.sizes) != len(steps)+1 {
		t.Fatalf("reads = %d, want %d (sizes=%v)", len(conn.sizes), len(steps)+1, conn.sizes)
	}
	if conn.sizes[0] != udpReadSize {
		t.Fatalf("read 1 used buffer %d, want %d", conn.sizes[0], udpReadSize)
	}
	for i := 1; i < len(conn.sizes); i++ {
		if conn.sizes[i] != 4096 {
			t.Fatalf("read %d used buffer %d, want 4096 (all reads: %v)", i+1, conn.sizes[i], conn.sizes)
		}
	}

	// Replies of exactly 1500 B still fit udpReadSize and must shrink 4096 -> 1500.
	reply1500 := make([]byte, udpReadSize)
	shrinkSteps := make([]replyStep, 0, 1+udpReadShrinkAfter)
	shrinkSteps = append(shrinkSteps, replyStep{shortBuffer: true})
	for i := 0; i < udpReadShrinkAfter; i++ {
		shrinkSteps = append(shrinkSteps, replyStep{payload: reply1500})
	}
	shrinkConn := &scriptedReplyConn{steps: shrinkSteps}
	shrinkUe := newReplyTestEndpoint(t, shrinkConn)
	shrinkUe.run()
	if got := shrinkConn.sizes[len(shrinkSteps)]; got != udpReadSize {
		t.Fatalf("buffer after %d replies of %dB = %d, want %d (sizes=%v)",
			udpReadShrinkAfter, udpReadSize, got, udpReadSize, shrinkConn.sizes)
	}
}

// TestUdpReadSizePolicy covers the two size transitions directly.
func TestUdpReadSizePolicy(t *testing.T) {
	for _, tc := range []struct{ in, want int }{
		{udpReadSize, 4096},
		{4096, 8192},
		{32768, udpMaxReadSize},
		{udpMaxReadSize, udpMaxReadSize},
	} {
		if got := udpReadSizeAfterDrop(tc.in); got != tc.want {
			t.Errorf("udpReadSizeAfterDrop(%d) = %d, want %d", tc.in, got, tc.want)
		}
	}
	for _, tc := range []struct{ in, want int }{
		{udpReadSize, udpReadSize},
		{4096, udpReadSize},
		{udpMaxReadSize, udpMaxReadSize >> 1},
	} {
		if got := udpReadSizeAfterShrinkStep(tc.in); got != tc.want {
			t.Errorf("udpReadSizeAfterShrinkStep(%d) = %d, want %d", tc.in, got, tc.want)
		}
	}
}
