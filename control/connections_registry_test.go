// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"strings"
	"sync/atomic"
	"testing"

	"github.com/daeuniverse/dae/internal/controlapi"
)

// TestConnectionDifferReportsOnlyChanges pins the contract the dashboard relies
// on: the snapshot seeds the baseline, an unchanged tick is empty (so the line
// is a heartbeat), only moved counters are re-sent, and a vanished id is
// reported once.
func TestConnectionDifferReportsOnlyChanges(t *testing.T) {
	entry := &connectionEntry{Network: "tcp", Src: "192.168.1.10:1234", Dst: "example.com:443"}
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

	if changes, removed := differ.Next(nil, nil); len(changes) != 0 || len(removed) != 0 {
		t.Fatalf("tick right after the snapshot changed something: %v %v", changes, removed)
	}

	entry.Up.Add(10)
	entry.Down.Add(20)
	changes, removed := differ.Next(nil, nil)
	if len(removed) != 0 {
		t.Fatalf("unexpected removals: %v", removed)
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
	if changes, _ := differ.Next(nil, nil); len(changes) != 0 {
		t.Fatalf("unchanged tick reported %d rows", len(changes))
	}

	unregisterConnection(id)
	_, removed = differ.Next(nil, nil)
	if len(removed) != 1 || removed[0] != id {
		t.Fatalf("removal not reported: %v", removed)
	}
	if _, removed = differ.Next(nil, nil); len(removed) != 0 {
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
	for _, e := range []*connectionEntry{
		{Network: "tcp", Src: "10.1.1.1:1000", Outbound: "bulkA"},
		{Network: "udp", Src: "10.1.1.1:1001", Outbound: "bulkA"},
		{Network: "tcp", Src: "10.1.1.1:1002", Outbound: "bulkB"},
		{Network: "tcp", Src: "10.1.1.1:1003", Outbound: "bulkA"}, // never dialled
	} {
		registerConnection(e)
	}
	entries := connectionsSnapshot()
	var target, untouched, notClosable *connectionEntry
	for _, e := range entries {
		switch {
		case e.Outbound == "bulkA" && e.Network == "tcp" && strings.HasSuffix(e.Src, ":1000"):
			target = e
		case e.Outbound == "bulkA" && e.Network == "tcp" && strings.HasSuffix(e.Src, ":1003"):
			notClosable = e
		case e.Outbound == "bulkB", e.Network == "udp" && e.Outbound == "bulkA":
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
