/*
 * SPDX-License-Identifier: AGPL-3.0-only
 */

package control

import (
	"testing"
	"time"
)

// TestUdpEndpointReportsRTT pins that a UDP flow also gets a round-trip sample:
// the first client datagram sent upstream and the first reply read back are
// timed and stored on the connection entry (the same rtt_ms the TCP relay
// reports), reported once.
func TestUdpEndpointReportsRTT(t *testing.T) {
	conn := &scriptedReplyConn{steps: []replyStep{{payload: []byte("pong")}}}
	ue := newReplyTestEndpoint(t, conn)
	ue.connEntry = &connectionEntry{}
	if _, err := ue.WriteTo([]byte("ping"), ue.Src); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	time.Sleep(20 * time.Millisecond)
	ue.run()
	ms := ue.connEntry.rttMS.Load()
	if ms < 15 {
		t.Fatalf("rtt_ms = %d, want the ~20ms round trip", ms)
	}
	if !ue.rttReported.Load() {
		t.Fatal("rttReported not set after the first reply")
	}
}
