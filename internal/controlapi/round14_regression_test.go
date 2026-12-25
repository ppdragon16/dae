package controlapi

import (
	"bufio"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type rttStreamStubDiffer struct {
	step int
}

func (d *rttStreamStubDiffer) Snapshot() []ConnectionEntry {
	return []ConnectionEntry{{ID: 7, Network: "tcp4", Outbound: "proxy", Dialer: "d1", Up: 10, Down: 20}}
}

func (d *rttStreamStubDiffer) Next(changes []ConnectionUpdate, added []ConnectionEntry, removed []uint64) ([]ConnectionUpdate, []ConnectionEntry, []uint64) {
	d.step++
	if d.step == 1 {
		rtt := int64(42)
		changes = append(changes, ConnectionUpdate{ID: 7, Up: 10, Down: 20, RTTMs: &rtt})
	}
	return changes, added, removed
}

type rttStreamStubPlane struct {
	Plane
}

func (p *rttStreamStubPlane) NewConnectionDiffer() ConnectionDiffer {
	return &rttStreamStubDiffer{}
}

func TestStreamConnectionsEmitsRTTMsInDelta(t *testing.T) {
	srv := &Server{plane: &rttStreamStubPlane{}}
	ts := httptest.NewServer(http.HandlerFunc(srv.streamConnections))
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/api/connections/stream")
	if err != nil {
		t.Fatalf("GET stream: %v", err)
	}
	defer resp.Body.Close()

	sc := bufio.NewScanner(resp.Body)
	if !sc.Scan() {
		t.Fatalf("expected initial snapshot line, err=%v", sc.Err())
	}
	if !sc.Scan() {
		t.Fatalf("expected delta line, err=%v", sc.Err())
	}
	deltaLine := sc.Text()
	if !strings.Contains(deltaLine, `"rtt_ms":42`) {
		t.Fatalf("streamConnections delta missing rtt_ms: %s", deltaLine)
	}
}
