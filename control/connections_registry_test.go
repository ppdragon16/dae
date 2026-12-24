// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/dae/internal/controlapi"
	D "github.com/daeuniverse/outbound/dialer"
)

// connectionsSnapshotOf runs the production reader over one entry without
// touching the global registry (which other tests in this package mutate).
func connectionsSnapshotOf(e *connectionEntry) []controlapi.ConnectionEntry {
	return connectionEntries([]*connectionEntry{e})
}

func newTestEntry(network, src, dst, outbound, dialerName, domain string, mac [6]uint8) *connectionEntry {
	e := &connectionEntry{
		Start:   time.Now().UnixMilli(),
		network: network,
	}
	if ap, err := netip.ParseAddrPort(src); err == nil {
		e.srcAddr = ap
	} else {
		e.srcStr = src
	}
	if ap, err := netip.ParseAddrPort(dst); err == nil {
		e.dstAddr = ap
	} else {
		e.dstStr = dst
	}
	e.setRoute(mac, dst, outbound, dialerName, nil, domain)
	return e
}

// TestConnectionsSnapshotIsNewestFirst pins the ordering the dashboard relies
// on: the registry is a map, so without an explicit sort the row order was
// random and the previous "reverse" was a no-op.
func TestConnectionsSnapshotIsNewestFirst(t *testing.T) {
	var entries []*connectionEntry
	for i := 0; i < 5; i++ {
		e := newTestEntry("tcp", fmt.Sprintf("10.0.0.%d:1", i), "", "", "", "", [6]uint8{})
		id := registerConnection(e)
		entries = append(entries, e)
		defer unregisterConnection(id)
	}

	got := connectionEntries(connectionsSnapshot())
	if len(got) < len(entries) {
		t.Fatalf("snapshot returned %d rows, want >= %d", len(got), len(entries))
	}
	for i := 1; i < len(got); i++ {
		if got[i-1].ID < got[i].ID {
			t.Fatalf("row %d (id %d) precedes id %d: not newest-first", i-1, got[i-1].ID, got[i].ID)
		}
	}
}

// TestConnectionDifferReportsOnlyChanges pins the contract the dashboard relies
// on: the snapshot seeds the baseline, an unchanged tick is empty (so the line
// is a heartbeat), only moved counters are re-sent, and a vanished id is
// reported once.
func TestConnectionDifferReportsOnlyChanges(t *testing.T) {
	entry := newTestEntry("tcp", "192.168.1.10:1234", "example.com:443", "", "", "", [6]uint8{})
	id := registerConnection(entry)
	differ := NewConnectionDiffer()

	snapshot := differ.Snapshot()
	found := false
	for _, e := range snapshot {
		if e.ID == id {
			found = true
		}
	}
	if !found {
		t.Fatalf("snapshot did not include the registered connection")
	}

	if changes, added, removed := differ.Next(nil, nil, nil); len(changes) != 0 || len(added) != 0 || len(removed) != 0 {
		t.Fatalf("tick right after the snapshot changed something: %v %v %v", changes, added, removed)
	}

	// 快照之后新出现的连接要给完整的一行 (客户端只凭 id+计数插不进表格)
	fresh := newTestEntry("tcp", "192.168.1.20:5555", "new.example:443", "", "", "new.example", [6]uint8{})
	freshID := registerConnection(fresh)
	changes, added, removed := differ.Next(nil, nil, nil)
	if len(added) != 1 || added[0].ID != freshID || added[0].Dst != "new.example:443" {
		t.Fatalf("new row not reported in full: %+v", added)
	}
	if len(changes) != 0 || len(removed) != 0 {
		t.Fatalf("new row should not also be a change/removal: %v %v", changes, removed)
	}
	if _, added, _ = differ.Next(nil, nil, nil); len(added) != 0 {
		t.Fatalf("new row reported twice: %+v", added)
	}
	unregisterConnection(freshID)
	if _, _, gone := differ.Next(nil, nil, nil); len(gone) != 1 || gone[0] != freshID {
		t.Fatalf("removal of the new row not reported once: %v", gone)
	}

	entry.Up.Add(10)
	entry.Down.Add(20)
	changes, added, removed = differ.Next(nil, nil, nil)
	if len(removed) != 0 || len(added) != 0 {
		t.Fatalf("unexpected removals/additions: %v %v", removed, added)
	}
	var got *controlapi.ConnectionUpdate
	for i := range changes {
		if changes[i].ID == id {
			got = &changes[i]
		}
	}
	if got == nil || got.Up != 10 || got.Down != 20 {
		t.Fatalf("changed row not reported: %+v (all: %v)", got, changes)
	}

	// An unchanged tick must be empty: the handler turns that into a bare
	// heartbeat line instead of re-sending every row.
	if changes, added, _ := differ.Next(nil, nil, nil); len(changes) != 0 || len(added) != 0 {
		t.Fatalf("unchanged tick reported rows: %v %v", changes, added)
	}

	unregisterConnection(id)
	_, _, removed = differ.Next(nil, nil, nil)
	if len(removed) != 1 || removed[0] != id {
		t.Fatalf("removal not reported: %v", removed)
	}
	if _, _, removed = differ.Next(nil, nil, nil); len(removed) != 0 {
		t.Fatalf("removal reported twice: %v", removed)
	}
}

type fakeCloser struct{ closed atomic.Bool }

func (f *fakeCloser) Close() error {
	f.closed.Store(true)
	return nil
}

// TestCloseConnectionsFilters pins the bulk-delete contract: only matching
// connections close, a match that is not closable yet counts as failed, and the
// other connections keep running.
func TestCloseConnectionsFilters(t *testing.T) {
	specs := []struct{ network, src, outbound string }{
		{"tcp", "10.1.1.1:1000", "bulkA"},
		{"udp", "10.1.1.1:1001", "bulkA"},
		{"tcp", "10.1.1.1:1002", "bulkB"},
		{"tcp", "10.1.1.1:1003", "bulkA"}, // never dialled
	}
	for _, spec := range specs {
		e := newTestEntry(spec.network, spec.src, "", spec.outbound, "", "", [6]uint8{})
		registerConnection(e)
	}
	entries := connectionsSnapshot()
	var target, untouched, notClosable *connectionEntry
	for _, e := range entries {
		row := apiConnectionEntry(e)
		switch {
		case row.Outbound == "bulkA" && row.Network == "tcp" && strings.HasSuffix(row.Src, ":1000"):
			target = e
		case row.Outbound == "bulkA" && row.Network == "tcp" && strings.HasSuffix(row.Src, ":1003"):
			notClosable = e
		case row.Outbound == "bulkB", row.Network == "udp" && row.Outbound == "bulkA":
			untouched = e
		}
	}
	if target == nil || notClosable == nil || untouched == nil {
		t.Fatalf("fixture not registered: target=%v notClosable=%v untouched=%v", target, notClosable, untouched)
	}
	closer := &fakeCloser{}
	target.conn.Store(&ConnRef{Conn: closer})
	defer func() {
		unregisterConnection(target.ID)
		unregisterConnection(notClosable.ID)
		unregisterConnection(untouched.ID)
	}()

	closed, failed := closeConnections(controlapi.ConnectionCloseFilter{
		Network: "tcp", Outbound: "bulkA", Src: "10.1.1.1",
	})
	if closed != 1 || failed != 1 {
		t.Fatalf("closed=%d failed=%d, want 1/1", closed, failed)
	}
	if !closer.closed.Load() {
		t.Fatal("matching connection was not closed")
	}
	for _, e := range connectionsSnapshot() {
		if e.ID == untouched.ID {
			return
		}
	}
	t.Fatal("non-matching connection was closed")
}

// TestConnectionEntryConcurrentReads pins the publish discipline the race
// detector caught: route and domain fields are published atomically,
// so readers may loop forever over a live entry without a torn read.
func TestConnectionEntryConcurrentReads(t *testing.T) {
	entry := &connectionEntry{
		Start:   time.Now().UnixMilli(),
		network: "tcp",
		srcAddr: netip.MustParseAddrPort("10.0.0.1:1"),
		dstAddr: netip.MustParseAddrPort("1.2.3.4:443"),
	}
	entry.conn.Store(&ConnRef{Conn: &fakeCloser{}})

	stop := make(chan struct{})
	done := make(chan struct{})
	// Writer: publish route once and keep updating domain like the watch-only path.
	go func() {
		defer close(done)
		entry.setRoute([6]uint8{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}, "a.example.com:443", "out-1", "dial-1", nil, "")
		i := 0
		for {
			select {
			case <-stop:
				return
			default:
			}
			i++
			entry.setDomain(fmt.Sprintf("dom-%d.example.com", i))
		}
	}()

	// Readers: snapshot and close-filter, exactly what the API serves.
	deadline := time.After(300 * time.Millisecond)
	for {
		select {
		case <-deadline:
			close(stop)
			<-done
			return
		default:
		}
		for _, e := range connectionsSnapshotOf(entry) {
			_ = e.Domain + e.Outbound + e.Dialer
			closeConnections(controlapi.ConnectionCloseFilter{All: true})
		}
	}
}

// fakePacketConn is the minimum a UdpEndpoint's Close touches.
type fakePacketConn struct{ closed atomic.Bool }

func (f *fakePacketConn) ReadFrom([]byte) (int, net.Addr, error) { return 0, nil, io.EOF }
func (f *fakePacketConn) WriteTo(b []byte, _ net.Addr) (int, error) {
	return len(b), nil
}
func (f *fakePacketConn) Close() error                     { f.closed.Store(true); return nil }
func (f *fakePacketConn) LocalAddr() net.Addr              { return nil }
func (f *fakePacketConn) SetDeadline(time.Time) error      { return nil }
func (f *fakePacketConn) SetReadDeadline(time.Time) error  { return nil }
func (f *fakePacketConn) SetWriteDeadline(time.Time) error { return nil }

// TestUDPFlowIsTrackedAndClosable pins the fix for the connection table only
// knowing TCP: a UDP endpoint registers the same row type, the network=udp
// filter selects it, and closing it through the API tears the endpoint down
// (context cancelled + socket closed) instead of reporting a phantom success.
func TestUDPFlowIsTrackedAndClosable(t *testing.T) {
	pc := &fakePacketConn{}
	common.InitMetrics()
	ue := &UdpEndpoint{
		conn:           pc,
		counterTraffic: common.Metrics.TrafficBytes.With5([5]string{"udpout", "sub", "dns", "udp", "test"}),
	}
	ue.connEntry = newTestEntry("udp", "10.7.7.7:5353", "8.8.8.8:53", "udpout", "dns", "", [6]uint8{})
	ue.connEntry.conn.Store(&ConnRef{Conn: ue})
	connID := registerConnection(ue.connEntry)
	defer unregisterConnection(connID)

	if !filterMatches(controlapi.ConnectionCloseFilter{Network: "udp"}, ue.connEntry) {
		t.Fatal("network=udp did not select a UDP row")
	}
	if filterMatches(controlapi.ConnectionCloseFilter{Network: "tcp"}, ue.connEntry) {
		t.Fatal("network=tcp selected a UDP row")
	}

	// Counters flow into the row (Up from WriteTo, Down from the read loop).
	ue.WriteTo([]byte("abc"), netip.MustParseAddrPort("8.8.8.8:53"))
	if got := ue.connEntry.Up.Load(); got != 3 {
		t.Fatalf("up counter = %d, want 3", got)
	}

	status, err := closeConnection(connID)
	if err != nil || status != controlapi.CloseOK {
		t.Fatalf("close udp: status=%v err=%v", status, err)
	}
	if !pc.closed.Load() {
		t.Fatal("endpoint socket was not closed")
	}
	if !ue.IsClosed() {
		t.Fatal("endpoint was not marked closed")
	}
}

// TestSetDomainPublishesLateSniff pins the fix for connection rows missing the
// domain the log already showed: in the watch-only sniff path the entry is
// registered before the peer speaks, so the domain has to be published later.
func TestSetDomainPublishesLateSniff(t *testing.T) {
	entry := newTestEntry("tcp", "10.0.0.1:1", "1.2.3.4:443", "mix", "d1", "", [6]uint8{})

	entry.setDomain("")            // no-op: nothing sniffed yet
	entry.setDomain("example.com") // learned during relay
	got := apiConnectionEntry(entry)
	if got.Domain != "example.com" {
		t.Fatalf("domain = %q, want example.com", got.Domain)
	}
	// The rest of the detail must survive the republish.
	if got.Network != "tcp" || got.Src != "10.0.0.1:1" || got.Outbound != "mix" || got.Dialer != "d1" {
		t.Fatalf("detail lost fields: %+v", got)
	}
}

// TestCloseConnectionsByIDs pins that an explicit id set closes exactly those
// connections and nothing else -- the dashboard's "close what I filtered" path.
func TestCloseConnectionsByIDs(t *testing.T) {
	mk := func(network string) (*connectionEntry, *fakeCloser) {
		e := newTestEntry(network, "10.9.9.9:1", "x:1", "", "", "", [6]uint8{})
		closer := &fakeCloser{}
		e.conn.Store(&ConnRef{Conn: closer})
		registerConnection(e)
		return e, closer
	}
	keep, keepCloser := mk("tcp")
	drop, dropCloser := mk("tcp")
	defer func() {
		unregisterConnection(keep.ID)
		unregisterConnection(drop.ID)
	}()

	closed, failed := closeConnections(controlapi.ConnectionCloseFilter{IDs: []uint64{drop.ID}})
	if closed != 1 || failed != 0 {
		t.Fatalf("closed=%d failed=%d, want 1/0", closed, failed)
	}
	if !dropCloser.closed.Load() {
		t.Fatal("listed id was not closed")
	}
	if keepCloser.closed.Load() {
		t.Fatal("an id outside the set was closed")
	}
}

// TestConnectionEntryCarriesMac pins the client NIC on the API row: the panels
// name a device by it when its address alone cannot (an IPv6 privacy address).
func TestConnectionEntryCarriesMac(t *testing.T) {
	if got := formatClientMac([6]uint8{}); got != "" {
		t.Errorf("zero MAC = %q, want empty", got)
	}
	if got := formatClientMac([6]uint8{0xbc, 0x24, 0x11, 0xb9, 0xed, 0x4e}); got != "bc:24:11:b9:ed:4e" {
		t.Errorf("MAC = %q", got)
	}

	entry := newTestEntry("tcp", "192.168.16.180:1", "x:443", "", "", "", [6]uint8{0xc0, 0x1c, 0x6a, 0x79, 0x06, 0x11})
	entry.Start = 1
	id := registerConnection(entry)
	defer unregisterConnection(id)

	var found bool
	for _, e := range connectionEntries(connectionsSnapshot()) {
		if e.ID == id {
			found = true
			if e.Mac != "c0:1c:6a:79:06:11" {
				t.Errorf("row MAC = %q", e.Mac)
			}
		}
	}
	if !found {
		t.Fatal("entry missing from the snapshot")
	}
}

// TestConnectionDifferReportsDialerRetire pins the stream's dialer_retired
// transition: retiring a wrapper while its connection is idle moves no
// counter, yet the delta must carry the flip so the panel can mark the row.
func TestConnectionDifferReportsDialerRetire(t *testing.T) {
	option := &dialer.GlobalOption{}
	wrapper := dialer.NewDialer(ttlTestDialer{}, option,
		&dialer.Property{Property: D.Property{Name: "n1"}, SubscriptionTag: "sub"}, false)
	// Keep one connection registered so Retire() leaves the wrapper open; the
	// test is about the API flag, not the idle-close path.
	l, r := net.Pipe()
	defer l.Close()
	defer r.Close()
	wrapper.RegisterConn(l, r)
	defer wrapper.UnregisterConn(r)

	entry := newTestEntry("tcp", "10.0.0.1:1", "example.com:443", "proxy", "n1", "", [6]uint8{})
	entry.dialer.Store(wrapper)
	id := registerConnection(entry)
	defer unregisterConnection(id)

	rows := connectionsSnapshotOf(entry)
	if len(rows) != 1 || rows[0].DialerRetired {
		t.Fatalf("row before retire: %+v", rows)
	}

	differ := NewConnectionDiffer()
	var snapRow *controlapi.ConnectionEntry
	for _, row := range differ.Snapshot() {
		if row.ID == id {
			row := row
			snapRow = &row
		}
	}
	if snapRow == nil || snapRow.DialerRetired {
		t.Fatalf("snapshot row = %+v, want live dialer", snapRow)
	}

	wrapper.Retire()
	if !wrapper.Retired() {
		t.Fatal("wrapper did not report retired")
	}
	if rows := connectionsSnapshotOf(entry); len(rows) != 1 || !rows[0].DialerRetired {
		t.Fatalf("row after retire: %+v", rows)
	}

	changes, added, removed := differ.Next(nil, nil, nil)
	var got *controlapi.ConnectionUpdate
	for i := range changes {
		if changes[i].ID == id {
			got = &changes[i]
		}
	}
	if got == nil || got.DialerRetired == nil || !*got.DialerRetired {
		t.Fatalf("retired flip not reported: changes=%+v added=%+v removed=%v", changes, added, removed)
	}
	for _, a := range added {
		if a.ID == id {
			t.Fatalf("retired row unexpectedly reported as added: %+v", a)
		}
	}
	for _, gone := range removed {
		if gone == id {
			t.Fatalf("retired row unexpectedly reported as removed")
		}
	}
	nextChanges, _, _ := differ.Next(nil, nil, nil)
	for _, ch := range nextChanges {
		if ch.ID == id {
			t.Fatalf("retired flip reported twice: %+v", ch)
		}
	}
}

// TestConnectionDifferReportsRTT pins that a connection's post-dial round trip
// travels in the snapshot row and, once observed, in the delta's changes (the
// first write -> first read sample arrives after the row was added).
func TestConnectionDifferReportsRTT(t *testing.T) {
	entry := newTestEntry("tcp", "192.168.1.30:1234", "rtt.example:443", "", "", "", [6]uint8{})
	id := registerConnection(entry)
	defer unregisterConnection(id)
	entry.rttMS.Store(83)
	differ := NewConnectionDiffer()

	snapshot := differ.Snapshot()
	var row *controlapi.ConnectionEntry
	for i := range snapshot {
		if snapshot[i].ID == id {
			row = &snapshot[i]
		}
	}
	if row == nil || row.RTTMs != 83 {
		t.Fatalf("snapshot row rtt = %+v, want 83", row)
	}
	if changes, added, _ := differ.Next(nil, nil, nil); len(changes) != 0 || len(added) != 0 {
		t.Fatalf("unchanged tick reported rows: %v %v", changes, added)
	}

	entry.rttMS.Store(120)
	changes, _, _ := differ.Next(nil, nil, nil)
	var got *controlapi.ConnectionUpdate
	for i := range changes {
		if changes[i].ID == id {
			got = &changes[i]
		}
	}
	if got == nil || got.RTTMs == nil || *got.RTTMs != 120 {
		t.Fatalf("rtt change not reported: %+v (all: %v)", got, changes)
	}
	if changes, _, _ := differ.Next(nil, nil, nil); len(changes) != 0 {
		t.Fatalf("rtt change reported twice: %v", changes)
	}
}
