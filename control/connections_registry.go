// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"cmp"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/dae/internal/controlapi"
)

// connectionEntry is the per-connection registry entry for the JSON control
// API's connection table. Raw addresses and MACs are stored directly so the
// accept/routing hot path performs zero string formatting or intermediate
// detail struct allocations; formatting happens lazily only when the API polls.
type connectionEntry struct {
	// dialer is the wrapper this connection was dialed through, published once
	// RouteDialOption resolves. The API reads its retired flag so a row can be
	// marked while the wrapper is only draining.
	dialer atomic.Pointer[dialer.Dialer]

	// mu guards domain and closeA/closeB (cold control-API / sniff-completion
	// paths). Embedding both closers directly eliminates ConnRef and
	// tcpRelayConn heap allocations, and storing domain by value avoids a
	// per-sniff *string heap box.
	mu       sync.Mutex
	domain   string
	closeA   io.Closer
	closeB   io.Closer
	closable atomic.Bool

	// Immutable accept-time fields (written before registerConnection).
	ID      uint64 `json:"id"`
	Start   int64  `json:"start_unix_ms"`
	network string // "tcp" or "udp"
	srcAddr netip.AddrPort
	dstAddr netip.AddrPort
	srcStr  string // optional fallback when srcAddr is invalid (tests)
	dstStr  string // optional fallback when dstAddr is invalid (tests)

	// Write-once routing metadata, published via routed.Store(true) (acquire/
	// release edge) or written before registerConnection for UDP.
	routed     atomic.Bool
	mac        [6]uint8
	dstTarget  string // dial target (domain:port if overridden, else empty/ip:port)
	outbound   string
	dialerName string

	Up   atomic.Int64 `json:"up"`
	Down atomic.Int64 `json:"down"`
	// rttMS is the post-dial round trip measured by the TCP relay (first client
	// write -> first upstream read); 0 until it has been observed.
	rttMS atomic.Int64
}

// setRoute publishes the routing metadata once RouteDialOption resolves.
// Must only be called once by the connection's owner goroutine.
func (e *connectionEntry) setRoute(mac [6]uint8, dstTarget, outbound, dialerName string, d *dialer.Dialer, domain string) {
	if e == nil {
		return
	}
	if d != nil {
		e.dialer.Store(d)
	}
	if !e.routed.Load() {
		e.mac = mac
		e.dstTarget = dstTarget
		e.outbound = outbound
		e.dialerName = dialerName
		e.routed.Store(true)
	}
	if domain != "" {
		e.setDomain(domain)
	}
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
	e.mu.Lock()
	e.domain = domain
	e.mu.Unlock()
}

func (e *connectionEntry) domainString() string {
	e.mu.Lock()
	d := e.domain
	e.mu.Unlock()
	return d
}

// setCloser registers the one or two halves (e.g. UdpEndpoint, or TCP client
// and remote sockets) that DELETE /api/connections/<id> should close.
func (e *connectionEntry) setCloser(a, b io.Closer) {
	if e == nil {
		return
	}
	e.mu.Lock()
	e.closeA = a
	e.closeB = b
	e.closable.Store(a != nil || b != nil)
	e.mu.Unlock()
}

func (e *connectionEntry) closeConn() (bool, error) {
	if !e.closable.Load() {
		return false, nil
	}
	e.mu.Lock()
	a, b := e.closeA, e.closeB
	e.mu.Unlock()
	if a == nil && b == nil {
		return false, nil
	}
	var errA, errB error
	if a != nil {
		errA = a.Close()
	}
	if b != nil {
		errB = b.Close()
	}
	if !closeErrIgnorable(errA) {
		return true, errA
	}
	if !closeErrIgnorable(errB) {
		return true, errB
	}
	return true, nil
}

func (e *connectionEntry) networkString() string {
	if e.network != "" {
		return e.network
	}
	return "tcp"
}

func (e *connectionEntry) srcString() string {
	if e.srcAddr.IsValid() {
		return e.srcAddr.String()
	}
	return e.srcStr
}

func (e *connectionEntry) dstString(routed bool) string {
	if routed && e.dstTarget != "" {
		return e.dstTarget
	}
	if e.dstAddr.IsValid() {
		return e.dstAddr.String()
	}
	return e.dstStr
}

const (
	connectionRegistryShards    = 32
	connectionRegistryCacheLine = 64
)

type connectionRegistryShard struct {
	mu   sync.Mutex
	byID map[uint64]*connectionEntry
	_    [connectionRegistryCacheLine - (unsafe.Sizeof(sync.Mutex{}) + unsafe.Sizeof((map[uint64]*connectionEntry)(nil)))]byte
}

// connectionRegistry is the process-wide sharded connection table for the
// control API. It is populated by the control plane's accept/UDP paths.
var connectionRegistry = struct {
	nextID atomic.Uint64
	_      [connectionRegistryCacheLine - unsafe.Sizeof(atomic.Uint64{})]byte
	shards [connectionRegistryShards]connectionRegistryShard
}{}

// registerConnection assigns an API id to an accepted connection.
func registerConnection(entry *connectionEntry) uint64 {
	id := connectionRegistry.nextID.Add(1)
	entry.ID = id
	s := &connectionRegistry.shards[id&(connectionRegistryShards-1)]
	s.mu.Lock()
	if s.byID == nil {
		s.byID = make(map[uint64]*connectionEntry)
	}
	s.byID[id] = entry
	s.mu.Unlock()
	return id
}

// unregisterConnection removes a finished connection.
func unregisterConnection(id uint64) {
	s := &connectionRegistry.shards[id&(connectionRegistryShards-1)]
	s.mu.Lock()
	delete(s.byID, id)
	s.mu.Unlock()
}

// appendConnections appends all live connections to dst without sorting.
func appendConnections(dst []*connectionEntry) []*connectionEntry {
	for i := range connectionRegistryShards {
		s := &connectionRegistry.shards[i]
		s.mu.Lock()
		for _, e := range s.byID {
			dst = append(dst, e)
		}
		s.mu.Unlock()
	}
	return dst
}

// connectionsSnapshot lists live connections sorted newest-first.
func connectionsSnapshot() []*connectionEntry {
	out := appendConnections(nil)
	// Order is map-iteration random; sort newest-first so dashboards show
	// recent activity on top (and get a stable order between fetches).
	slices.SortFunc(out, func(a, b *connectionEntry) int { return cmp.Compare(b.ID, a.ID) })
	return out
}

// closeConnection closes one connection by API id.
func closeConnection(id uint64) (controlapi.CloseStatus, error) {
	s := &connectionRegistry.shards[id&(connectionRegistryShards-1)]
	s.mu.Lock()
	entry, ok := s.byID[id]
	s.mu.Unlock()
	if !ok {
		return controlapi.CloseNotFound, nil
	}
	if ok, err := entry.closeConn(); ok {
		return controlapi.CloseOK, err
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
	rtt           int64
	routed        bool
	domain        string
}

type connectionDiffer struct {
	prev    map[uint64]connectionDifferRow // id -> last reported state
	seen    map[uint64]struct{}            // ids present in the current scan
	scratch []*connectionEntry             // reused across Next() ticks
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
		row, routed, domain := apiConnectionEntryState(e)
		out = append(out, row)
		d.prev[e.ID] = connectionDifferRow{
			up:            row.Up,
			down:          row.Down,
			dialerRetired: row.DialerRetired,
			rtt:           row.RTTMs,
			routed:        routed,
			domain:        domain,
		}
	}
	return out
}

// apiConnectionEntry converts one registry entry to the API's row shape,
// formatting raw addresses and MACs lazily on demand.
func apiConnectionEntry(e *connectionEntry) controlapi.ConnectionEntry {
	row, _, _ := apiConnectionEntryState(e)
	return row
}

// apiConnectionEntryState converts e to a ConnectionEntry while also returning
// the exact routed flag and domain pointer snapshot it observed, so
// connectionDiffer cannot miss a concurrent post-accept metadata update.
func apiConnectionEntryState(e *connectionEntry) (row controlapi.ConnectionEntry, routed bool, domain string) {
	routed = e.routed.Load()
	domain = e.domainString()
	dialerRetired := false
	if w := e.dialer.Load(); w != nil && w.Retired() {
		dialerRetired = true
	}
	var mac, outbound, dialerName string
	if routed {
		mac = formatClientMac(e.mac)
		outbound = e.outbound
		dialerName = e.dialerName
	}
	row = controlapi.ConnectionEntry{
		ID:            e.ID,
		Network:       e.networkString(),
		Src:           e.srcString(),
		Mac:           mac,
		Dst:           e.dstString(routed),
		Outbound:      outbound,
		Dialer:        dialerName,
		Domain:        domain,
		DialerRetired: dialerRetired,
		RTTMs:         e.rttMS.Load(),
		Up:            e.Up.Load(),
		Down:          e.Down.Load(),
		Start:         e.Start,
	}
	return row, routed, domain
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
	d.scratch = appendConnections(d.scratch[:0])
	defer clear(d.scratch)
	clear(d.seen)
	for _, e := range d.scratch {
		d.seen[e.ID] = struct{}{}
		prev, known := d.prev[e.ID]
		routed := e.routed.Load()
		domain := e.domainString()
		if !known || prev.routed != routed || prev.domain != domain {
			// 新连接，或后置元数据（routed/outbound/dialer/mac/dst 或 sniffed domain）已就绪：
			// 下发完整的一行，客户端按 id 插入或原地覆盖更新。
			row, rowRouted, rowDomain := apiConnectionEntryState(e)
			d.prev[e.ID] = connectionDifferRow{
				up:            row.Up,
				down:          row.Down,
				dialerRetired: row.DialerRetired,
				rtt:           row.RTTMs,
				routed:        rowRouted,
				domain:        rowDomain,
			}
			added = append(added, row)
			continue
		}
		up := e.Up.Load()
		down := e.Down.Load()
		dialerRetired := false
		if w := e.dialer.Load(); w != nil && w.Retired() {
			dialerRetired = true
		}
		rtt := e.rttMS.Load()
		countersChanged := prev.up != up || prev.down != down
		retiredChanged := prev.dialerRetired != dialerRetired
		rttChanged := prev.rtt != rtt
		if !countersChanged && !retiredChanged && !rttChanged {
			continue
		}
		d.prev[e.ID] = connectionDifferRow{
			up:            up,
			down:          down,
			dialerRetired: dialerRetired,
			rtt:           rtt,
			routed:        prev.routed,
			domain:        prev.domain,
		}
		change := controlapi.ConnectionUpdate{ID: e.ID, Up: up, Down: down}
		if retiredChanged {
			// Carry the flip explicitly: a wrapper can be retired while its
			// connection is idle, so the counters never move on their own.
			v := dialerRetired
			change.DialerRetired = &v
		}
		if rttChanged {
			// The first round trip is observed after the row was added, so the
			// value travels in changes.
			v := rtt
			change.RTTMs = &v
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
	for _, e := range appendConnections(nil) {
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
	if filter.Network != "" && !strings.EqualFold(filter.Network, e.networkString()) {
		return false
	}
	if filter.Outbound != "" {
		if !e.routed.Load() || filter.Outbound != e.outbound {
			return false
		}
	}
	if filter.Src != "" {
		if e.srcAddr.IsValid() {
			if want, err := netip.ParseAddr(filter.Src); err == nil {
				if e.srcAddr.Addr().Unmap() != want.Unmap() {
					return false
				}
			} else if !srcMatches(e.srcAddr.String(), filter.Src) {
				return false
			}
		} else if !srcMatches(e.srcStr, filter.Src) {
			return false
		}
	}
	return true
}

// srcMatches compares the host part of "ip:port" (or "[v6]:port") with addr.
func srcMatches(entrySrc, addr string) bool {
	if ap, err := netip.ParseAddrPort(entrySrc); err == nil {
		if want, err := netip.ParseAddr(addr); err == nil {
			return ap.Addr().Unmap() == want.Unmap()
		}
		return ap.Addr().Unmap().String() == addr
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
