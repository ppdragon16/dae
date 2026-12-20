// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"
)

type deadlineRecordingConn struct {
	net.Conn
	readDeadlines []time.Time
}

func (c *deadlineRecordingConn) SetReadDeadline(t time.Time) error {
	c.readDeadlines = append(c.readDeadlines, t)
	return c.Conn.SetReadDeadline(t)
}

func TestHandleTcpDnsRejectsTruncatedFramesWithoutPanic(t *testing.T) {
	cp := &ControlPlane{}
	src := netip.MustParseAddrPort("127.0.0.1:12345")
	dst := netip.MustParseAddrPort("127.0.0.1:53")

	for _, frameLen := range []uint16{0, 1, 2, 11} {
		client, server := net.Pipe()
		rec := &deadlineRecordingConn{Conn: server}
		go func() {
			defer client.Close()
			var hdr [2]byte
			binary.BigEndian.PutUint16(hdr[:], frameLen)
			_, _ = client.Write(hdr[:])
			if frameLen > 0 {
				_, _ = client.Write(make([]byte, frameLen))
			}
		}()

		err := cp.handleTcpDns(rec, src, dst, &bpfRoutingResult{})
		_ = server.Close()
		if err != nil {
			t.Fatalf("length=%d: unexpected error %v", frameLen, err)
		}
		if len(rec.readDeadlines) == 0 || rec.readDeadlines[0].IsZero() {
			t.Fatalf("length=%d: expected non-zero read deadline before reading request, got %v", frameLen, rec.readDeadlines)
		}
	}
}

func TestDnsIdBoundsSafe(t *testing.T) {
	if got := dnsId(nil); got != 0 {
		t.Fatalf("dnsId(nil) = %d, want 0", got)
	}
	if got := dnsId([]byte{0x12}); got != 0 {
		t.Fatalf("dnsId(1 byte) = %d, want 0", got)
	}
	dnsIdSet(nil, 0x1234)
	one := []byte{0xaa}
	dnsIdSet(one, 0x1234)
	if one[0] != 0xaa {
		t.Fatalf("dnsIdSet mutated 1-byte slice: %x", one)
	}
}
