// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/daeuniverse/dae/internal/controlapi"
)

// connectionEntry is the per-connection registry entry for the JSON control
// API's connection table. The registry itself (inConnections) already stores
// and deletes every accepted connection on the hot path, so promoting the
// value from struct{} to this struct costs nothing; the only per-call cost is
// two atomic adds per relay read/write for the byte counters.
type connectionEntry struct {
	conn     atomic.Pointer[ConnRef] // set after dial; Close targets this
	ID       uint64                  `json:"id"`
	Network  string                  `json:"network"` // "tcp" (udp flows are not tracked here yet)
	Src      string                  `json:"src"`     // client side (from the tproxy listener)
	Dst      string                  `json:"dst"`     // dial target (domain if known, else ip:port)
	Outbound string                  `json:"outbound"`
	Dialer   string                  `json:"dialer,omitempty"`
	Domain   string                  `json:"domain,omitempty"` // sniffed, when routing used it
	Up       atomic.Int64            `json:"up"`
	Down     atomic.Int64            `json:"down"`
	Start    int64                   `json:"start_unix_ms"`

	once sync.Once
}

// ConnRef pairs the relay-side remote connection with its dialer name, so the
// API can close a single connection without knowing the registry internals.
type ConnRef struct {
	Conn        interface{ Close() error }
	DialerNamer any
}

// connectionRegistry is the process-wide connection table for the control
// API. It is populated by the control plane's accept path.
var connectionRegistry = struct {
	sync.Mutex
	nextID uint64
	byID   map[uint64]*connectionEntry
}{byID: make(map[uint64]*connectionEntry)}

// registerConnection assigns an API id to an accepted connection.
func registerConnection(entry *connectionEntry) uint64 {
	connectionRegistry.Lock()
	defer connectionRegistry.Unlock()
	connectionRegistry.nextID++
	entry.ID = connectionRegistry.nextID
	connectionRegistry.byID[entry.ID] = entry
	return entry.ID
}

// unregisterConnection removes a finished connection.
func unregisterConnection(id uint64) {
	connectionRegistry.Lock()
	defer connectionRegistry.Unlock()
	delete(connectionRegistry.byID, id)
}

// connectionsSnapshot lists live connections.
func connectionsSnapshot() []*connectionEntry {
	connectionRegistry.Lock()
	defer connectionRegistry.Unlock()
	out := make([]*connectionEntry, 0, len(connectionRegistry.byID))
	for _, e := range connectionRegistry.byID {
		out = append(out, e)
	}
	// Newest first: dashboards show recent activity on top.
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}

// closeConnection closes one connection by API id.
func closeConnection(id uint64) (controlapi.CloseStatus, error) {
	connectionRegistry.Lock()
	entry, ok := connectionRegistry.byID[id]
	connectionRegistry.Unlock()
	if !ok {
		return controlapi.CloseNotFound, nil
	}
	if ref := entry.conn.Load(); ref != nil && ref.Conn != nil {
		return controlapi.CloseOK, ref.Conn.Close()
	}
	// Not dialed yet (still sniffing): the listener side is not reachable from
	// here, so the connection exists but has nothing to close.
	return controlapi.CloseNotEstablished, nil
}

// connectionDiffer streams the connection table as one snapshot followed by
// per-second deltas. It keeps the last reported counters per connection id, so
// a tick only emits rows that actually moved.
//
// One differ belongs to one stream: the state is per client, so two dashboards
// polling at the same time each see every change.
type connectionDiffer struct {
	prev map[uint64][2]int64 // id -> last reported (up, down)
	seen map[uint64]struct{} // ids present in the current scan
}

// NewConnectionDiffer starts a stream view over the live connection table.
func NewConnectionDiffer() controlapi.ConnectionDiffer {
	return &connectionDiffer{
		prev: make(map[uint64][2]int64),
		seen: make(map[uint64]struct{}),
	}
}

// Snapshot returns every live connection and seeds the delta baseline, so the
// first delta after a snapshot never repeats rows the client already has.
func (d *connectionDiffer) Snapshot() []controlapi.ConnectionEntry {
	entries := connectionsSnapshot()
	out := make([]controlapi.ConnectionEntry, 0, len(entries))
	for _, e := range entries {
		up, down := e.Up.Load(), e.Down.Load()
		d.prev[e.ID] = [2]int64{up, down}
		out = append(out, controlapi.ConnectionEntry{
			ID:       e.ID,
			Network:  e.Network,
			Src:      e.Src,
			Dst:      e.Dst,
			Outbound: e.Outbound,
			Dialer:   e.Dialer,
			Domain:   e.Domain,
			Up:       up,
			Down:     down,
			Start:    e.Start,
		})
	}
	return out
}

// Next reports the connections whose counters changed since the previous call,
// plus the ids that disappeared. clear() keeps the maps' capacity, so a tick
// allocates nothing after the first one.
func (d *connectionDiffer) Next(changes []controlapi.ConnectionUpdate, removed []uint64) ([]controlapi.ConnectionUpdate, []uint64) {
	entries := connectionsSnapshot()
	clear(d.seen)
	for _, e := range entries {
		d.seen[e.ID] = struct{}{}
		up, down := e.Up.Load(), e.Down.Load()
		prev, known := d.prev[e.ID]
		if known && prev[0] == up && prev[1] == down {
			continue
		}
		d.prev[e.ID] = [2]int64{up, down}
		changes = append(changes, controlapi.ConnectionUpdate{ID: e.ID, Up: up, Down: down})
	}
	for id := range d.prev {
		if _, ok := d.seen[id]; !ok {
			delete(d.prev, id)
			removed = append(removed, id)
		}
	}
	return changes, removed
}

// closeConnections closes every connection matching the filter. A connection
// that matched but could not be closed yet (accepted but not dialled, so there
// is nothing to close) is reported as failed rather than silently skipped.
func closeConnections(filter controlapi.ConnectionCloseFilter) (closed, failed int) {
	for _, e := range connectionsSnapshot() {
		if !filterMatches(filter, e) {
			continue
		}
		status, err := closeConnection(e.ID)
		if err != nil || status != controlapi.CloseOK {
			failed++
			continue
		}
		closed++
	}
	return closed, failed
}

// filterMatches reports whether one registry entry is selected by the filter.
func filterMatches(filter controlapi.ConnectionCloseFilter, e *connectionEntry) bool {
	if filter.All {
		return true
	}
	if filter.Network != "" && !strings.EqualFold(filter.Network, e.Network) {
		return false
	}
	if filter.Outbound != "" && filter.Outbound != e.Outbound {
		return false
	}
	if filter.Src != "" && !srcMatches(e.Src, filter.Src) {
		return false
	}
	return true
}

// srcMatches compares the host part of "ip:port" (or "[v6]:port") with addr.
func srcMatches(entrySrc, addr string) bool {
	if ap, err := netip.ParseAddrPort(entrySrc); err == nil {
		return ap.Addr().String() == addr
	}
	// Fall back to a prefix check so a malformed registry value still matches
	// its own address rather than never matching at all.
	return strings.HasPrefix(entrySrc, addr+":") || strings.HasPrefix(entrySrc, "["+addr+"]:")
}
