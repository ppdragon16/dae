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
	"github.com/daeuniverse/outbound/netproxy"
)

// shortBufferConn reports one typed short-buffer drop (the transport drained a
// datagram larger than the read buffer), then a clean EOF. It records the
// buffer size of every read.
type shortBufferConn struct {
	sizes []int
}

func (c *shortBufferConn) ReadFrom(p []byte) (int, net.Addr, error) {
	c.sizes = append(c.sizes, len(p))
	if len(c.sizes) == 1 {
		return 0, nil, netproxy.DatagramDropped(io.ErrShortBuffer)
	}
	return 0, nil, io.EOF
}

func (c *shortBufferConn) ReadFromAddrPort(p []byte) (int, netip.AddrPort, error) {
	n, a, err := c.ReadFrom(p)
	return n, ToAddrPort(a), err
}

func (c *shortBufferConn) WriteTo(p []byte, addr net.Addr) (int, error) { return len(p), nil }
func (c *shortBufferConn) WriteToAddrPort(p []byte, ap netip.AddrPort) (int, error) {
	return len(p), nil
}
func (c *shortBufferConn) Close() error                       { return nil }
func (c *shortBufferConn) LocalAddr() net.Addr                { return nil }
func (c *shortBufferConn) SetDeadline(t time.Time) error      { return nil }
func (c *shortBufferConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *shortBufferConn) SetWriteDeadline(t time.Time) error { return nil }

// TestUdpEndpointReadBufferGrowsAfterShortBufferDrop pins the response to a
// short-buffer drop (idea from kdae 246eb44d): the endpoint starts with an
// MTU-sized reply buffer, and a transport that reports it drained an oversized
// datagram makes the rest of the session read with a max-size buffer instead of
// dropping every oversized reply. The dropped datagram itself stays dropped.
func TestUdpEndpointReadBufferGrowsAfterShortBufferDrop(t *testing.T) {
	common.InitMetrics()

	conn := &shortBufferConn{}
	key := UdpEndpointKey{
		Src: netip.MustParseAddrPort("10.0.0.2:1234"),
		Dst: netip.MustParseAddrPort("10.0.0.1:53"),
	}
	// A fake Anyfrom with a refcount that Recycle can drop without a socket.
	af := &Anyfrom{UDPConn: nil, ttl: time.Minute, refCount: 2}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ue := &UdpEndpoint{
		UdpEndpointKey:  key,
		conn:            conn,
		af:              af,
		ctx:             ctx,
		cancel:          cancel,
		natTimeout:      time.Minute,
		bonusNatTimeout: time.Minute,
		bonusTraffic:    1 << 20,
	}
	ue.run()

	if len(conn.sizes) < 2 {
		t.Fatalf("reads = %v, want at least the drop and the EOF", conn.sizes)
	}
	if conn.sizes[0] != udpReadSize {
		t.Fatalf("first read buffer = %d, want %d", conn.sizes[0], udpReadSize)
	}
	for i, size := range conn.sizes[1:] {
		if size != udpMaxReadSize {
			t.Fatalf("read %d after the drop used %d, want %d", i+2, size, udpMaxReadSize)
		}
	}
}
