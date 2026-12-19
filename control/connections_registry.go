// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/dae/internal/controlapi"
)

// connectionEntry is the per-connection registry entry for the JSON control
// API's connection table. The registry itself (inConnections) already stores
// and deletes every accepted connection on the hot path, so promoting the
// value from struct{} to this struct costs nothing; the only per-call cost is
// two atomic adds per relay read/write for the byte counters.
type connectionEntry struct {
	conn atomic.Pointer[ConnRef] // set after dial; Close targets this
	// dialer is the wrapper this connection was dialed through, published once
	// RouteDialOption resolves. The API reads its retired flag so a row can be
	// marked while the wrapper is only draining.
	dialer atomic.Pointer[dialer.Dialer]
	// detail groups every string field the API reads. It is published through
	// detailPtr as an immutable value: readers grab the pointer atomically and
	// never touch the struct's string fields directly, which keeps concurrent
	// API reads (differ snapshots, connection lists) race-free even though the
	// accept path fills the fields after registration.
	detailPtr atomic.Pointer[connectionDetail]
	ID        uint64       `json:"id"`
	Up        atomic.Int64 `json:"up"`
	Down      atomic.Int64 `json:"down"`
	Start     int64        `json:"start_unix_ms"`
}

// connectionDetail carries the descriptive fields of one connection. It is
// always published fully constructed (write-then-publish), so a snapshot that
// reads it through the atomic pointer sees a consistent set.
type connectionDetail struct {
	Network  string `json:"network"`       // "tcp" or "udp"
	Src      string `json:"src"`           // client side (from the tproxy listener)
	Mac      string `json:"mac,omitempty"` // client NIC, from the routing result
	Dst      string `json:"dst"`           // dial target (domain if known, else ip:port)
	Outbound string `json:"outbound"`
	Dialer   string `json:"dialer,omitempty"`
	Domain   string `json:"domain,omitempty"` // sniffed, when routing used it
}

// detail returns the published fields; never nil in practice (registered
// entries always have at least the initial detail), with a safe fallback.
func (e *connectionEntry) detail() *connectionDetail {
	if d := e.detailPtr.Load(); d != nil {
		return d
	}
	return &connectionDetail{Network: "tcp"}
}

// setDomain publishes the sniffed domain learned after the entry was created.
// In the common (non-blocking-sniff) path the dial starts before the peer
// speaks, so the entry is registered with an empty domain and the domain only
// arrives later, during the relay -- until this existed the log line carried it
// while the connection table did not.
func (e *connectionEntry) setDomain(domain string) {
	if e == nil || domain == "" {
		return
	}
	prev := e.detail()
	if prev.Domain == domain {
		return
	}
	e.detailPtr.Store(&connectionDetail{
		Network:  prev.Network,
		Src:      prev.Src,
		Mac:      prev.Mac,
		Dst:      prev.Dst,
		Outbound: prev.Outbound,
		Dialer:   prev.Dialer,
		Domain:   domain,
	})
}

// ConnRef pairs the relay-side remote connection with its dialer name, so the
// API can close a single connection without knowing the registry internals.
type ConnRef struct {
	Conn interface{ Close() error }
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
	// Order is map-iteration random; sort newest-first so dashboards show
	// recent activity on top (and get a stable order between fetches).
	sort.Slice(out, func(i, j int) bool { return out[i].ID > out[j].ID })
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
type connectionDifferRow struct {
	up, down      int64
	dialerRetired bool
}

type connectionDiffer struct {
	prev map[uint64]connectionDifferRow // id -> last reported state
	seen map[uint64]struct{}            // ids present in the current scan
}

// NewConnectionDiffer starts a stream view over the live connection table.
func NewConnectionDiffer() controlapi.ConnectionDiffer {
	return &connectionDiffer{
		prev: make(map[uint64]connectionDifferRow),
		seen: make(map[uint64]struct{}),
	}
}

// Snapshot returns every live connection and seeds the delta baseline, so the
// first delta after a snapshot never repeats rows the client already has.
func (d *connectionDiffer) Snapshot() []controlapi.ConnectionEntry {
	entries := connectionsSnapshot()
	out := make([]controlapi.ConnectionEntry, 0, len(entries))
	for _, e := range entries {
		row := apiConnectionEntry(e)
		out = append(out, row)
		d.prev[e.ID] = connectionDifferRow{
			up:            row.Up,
			down:          row.Down,
			dialerRetired: row.DialerRetired,
		}
	}
	return out
}

// apiConnectionEntry converts one registry entry to the API's row shape.
func apiConnectionEntry(e *connectionEntry) controlapi.ConnectionEntry {
	d := e.detail()
	dialerRetired := false
	if w := e.dialer.Load(); w != nil && w.Retired() {
		dialerRetired = true
	}
	return controlapi.ConnectionEntry{
		ID:            e.ID,
		Network:       d.Network,
		Src:           d.Src,
		Mac:           d.Mac,
		Dst:           d.Dst,
		Outbound:      d.Outbound,
		Dialer:        d.Dialer,
		Domain:        d.Domain,
		DialerRetired: dialerRetired,
		Up:            e.Up.Load(),
		Down:          e.Down.Load(),
		Start:         e.Start,
	}
}

// connectionEntries converts registry entries to the API's row shape. The plain
// listing, the streaming snapshot and the delta's new rows all go through it, so
// the paths cannot drift apart.
func connectionEntries(entries []*connectionEntry) []controlapi.ConnectionEntry {
	out := make([]controlapi.ConnectionEntry, 0, len(entries))
	for _, e := range entries {
		out = append(out, apiConnectionEntry(e))
	}
	return out
}

// Next reports the connections that are new since the previous call (as full
// rows), the rows whose counters or dialer_retired state changed, and the ids
// that disappeared (ids only: the client already holds their last counters and
// a closed row is shown with those). clear() keeps the maps' capacity, so a
// tick allocates nothing after the first one.
func (d *connectionDiffer) Next(changes []controlapi.ConnectionUpdate, added []controlapi.ConnectionEntry, removed []uint64) ([]controlapi.ConnectionUpdate, []controlapi.ConnectionEntry, []uint64) {
	entries := connectionsSnapshot()
	clear(d.seen)
	for _, e := range entries {
		d.seen[e.ID] = struct{}{}
		row := apiConnectionEntry(e)
		prev, known := d.prev[e.ID]
		if !known {
			// 新连接: 客户端只凭 id 和计数没法把它插进表格, 给完整的一行
			d.prev[e.ID] = connectionDifferRow{up: row.Up, down: row.Down, dialerRetired: row.DialerRetired}
			added = append(added, row)
			continue
		}
		countersChanged := prev.up != row.Up || prev.down != row.Down
		retiredChanged := prev.dialerRetired != row.DialerRetired
		if !countersChanged && !retiredChanged {
			continue
		}
		d.prev[e.ID] = connectionDifferRow{up: row.Up, down: row.Down, dialerRetired: row.DialerRetired}
		change := controlapi.ConnectionUpdate{ID: e.ID, Up: row.Up, Down: row.Down}
		if retiredChanged {
			// Carry the flip explicitly: a wrapper can be retired while its
			// connection is idle, so the counters never move on their own.
			v := row.DialerRetired
			change.DialerRetired = &v
		}
		changes = append(changes, change)
	}
	for id := range d.prev {
		if _, ok := d.seen[id]; !ok {
			delete(d.prev, id)
			removed = append(removed, id)
		}
	}
	return changes, added, removed
}

// closeConnections closes every connection matching the filter. A connection
// that matched but could not be closed yet (accepted but not dialled, so there
// is nothing to close) is reported as failed rather than silently skipped.
func closeConnections(filter controlapi.ConnectionCloseFilter) (closed, failed int) {
	var ids map[uint64]struct{}
	if len(filter.IDs) > 0 {
		ids = make(map[uint64]struct{}, len(filter.IDs))
		for _, id := range filter.IDs {
			ids[id] = struct{}{}
		}
	}
	for _, e := range connectionsSnapshot() {
		if ids != nil {
			if _, ok := ids[e.ID]; !ok {
				continue
			}
		}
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
	d := e.detail()
	if filter.Network != "" && !strings.EqualFold(filter.Network, d.Network) {
		return false
	}
	if filter.Outbound != "" && filter.Outbound != d.Outbound {
		return false
	}
	if filter.Src != "" && !srcMatches(d.Src, filter.Src) {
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

// formatClientMac renders the routing result's source MAC for the connection
// table. All-zero means the routing result never carried one (a locally
// generated flow), which is not worth showing.
func formatClientMac(mac [6]uint8) string {
	if mac == [6]uint8{} {
		return ""
	}
	return net.HardwareAddr(mac[:]).String()
}
