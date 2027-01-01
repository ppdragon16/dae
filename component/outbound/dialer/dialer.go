/*
*  SPDX-License-Identifier: AGPL-3.0-only
*  Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package dialer

import (
	"context"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/config"
	log "github.com/daeuniverse/dae/pkg/logger"
	"github.com/daeuniverse/outbound/common/tlscert"
	D "github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol"
)

// handshakeDialers maps a proxy address to the Dialer wrappers behind it. The
// protocol implementations report each new proxy session's handshake time by
// proxy address (protocol.SetHandshakeObserver below), because a netproxy.Dialer
// carries no dialer identity; this map turns the address back into the dialer
// name for the dae_dialer_handshake_ms metric.
var (
	handshakeDialersMu sync.Mutex
	handshakeDialers   atomic.Pointer[map[string][]*Dialer]
	nextMetricID       atomic.Uint64
)

func init() {
	protocol.SetHandshakeObserver(func(addr string, d time.Duration) {
		if common.Metrics.DialerHandshakeMs == nil {
			return
		}
		snap := handshakeDialers.Load()
		if snap == nil {
			return
		}
		list := (*snap)[addr]
		if len(list) == 0 {
			return
		}
		ms := max(d.Milliseconds(), 1)
		for _, dl := range list {
			s := dl.handshakeSeries.Load()
			if s == nil {
				s = common.Metrics.DialerHandshakeMs.With2([2]string{dl.Name, dl.metricID})
				dl.handshakeSeries.Store(s)
			}
			s.Set(ms)
		}
	})
}

func cloneHandshakeDialers(cur *map[string][]*Dialer) map[string][]*Dialer {
	n := 1
	if cur != nil {
		n = len(*cur) + 1
	}
	next := make(map[string][]*Dialer, n)
	if cur != nil {
		for k, v := range *cur {
			next[k] = v
		}
	}
	return next
}

func registerHandshakeDialer(d *Dialer) {
	if d.Property == nil || d.Property.Address == "" {
		return
	}
	addr := d.Property.Address
	handshakeDialersMu.Lock()
	next := cloneHandshakeDialers(handshakeDialers.Load())
	old := next[addr]
	cp := make([]*Dialer, len(old)+1)
	copy(cp, old)
	cp[len(old)] = d
	next[addr] = cp
	handshakeDialers.Store(&next)
	handshakeDialersMu.Unlock()
}

func unregisterHandshakeDialer(d *Dialer) {
	if d.Property == nil || d.Property.Address == "" {
		return
	}
	addr := d.Property.Address
	handshakeDialersMu.Lock()
	cur := handshakeDialers.Load()
	if cur == nil {
		handshakeDialersMu.Unlock()
		return
	}
	old := (*cur)[addr]
	idx := -1
	for i, x := range old {
		if x == d {
			idx = i
			break
		}
	}
	if idx < 0 {
		handshakeDialersMu.Unlock()
		return
	}
	next := cloneHandshakeDialers(cur)
	if len(old) == 1 {
		delete(next, addr)
	} else {
		cp := make([]*Dialer, len(old)-1)
		copy(cp, old[:idx])
		copy(cp[idx:], old[idx+1:])
		next[addr] = cp
	}
	if len(next) == 0 {
		handshakeDialers.Store(nil)
	} else {
		handshakeDialers.Store(&next)
	}
	handshakeDialersMu.Unlock()
}

// underlyingRefs counts Dialer wrappers that share one underlying
// netproxy.Dialer. Clones (created for group-level option overrides) wrap the
// SAME underlying dialer as the original: Disconnecting the shared pool when
// only one wrapper is being closed would kill every connection other groups
// still hold through that node. The underlying is disconnected only when the
// last wrapper closes. Construction and Close are rare (init / update-sub),
// so a plain mutex is fine.
var (
	underlyingRefsMu sync.Mutex
	underlyingRefs   = make(map[netproxy.Dialer]int)
)

func refUnderlying(u netproxy.Dialer) {
	underlyingRefsMu.Lock()
	underlyingRefs[u]++
	underlyingRefsMu.Unlock()
}

// unrefUnderlying reports whether the caller holds the last reference and
// must disconnect the underlying dialer.
func unrefUnderlying(u netproxy.Dialer) bool {
	underlyingRefsMu.Lock()
	defer underlyingRefsMu.Unlock()
	underlyingRefs[u]--
	if underlyingRefs[u] <= 0 {
		delete(underlyingRefs, u)
		return true
	}
	return false
}

type DialerGroup interface {
	NotifyStatusChange(*Dialer)
	GetEmaAlpha() float64
	GetTimeoutPenalty() time.Duration
}

type Dialer struct {
	*GlobalOption
	netproxy.Dialer
	*Property

	// metricID is unique per wrapper instance, not per dialer name. update-sub
	// can reuse a name for a replacement node; keeping the ID in dialer-scoped
	// metrics prevents the retired wrapper's cumulative traffic/error counters
	// from being mixed into the replacement.
	metricID        string
	handshakeSeries atomic.Pointer[common.Series]

	needAliveState bool
	alive          atomic.Bool
	supported      atomic.Uint32
	// checkRTT is the last successful connectivity check's DNS exchange round
	// trip (measured after the dial), reported to the dashboard's realtime
	// latency metric; the dial/session setup is excluded.
	checkRTT atomic.Int64
	// noIpv6 is set by the initial connectivity check and marks a dialer
	// that cannot proxy IPv6 traffic (neither tcp6 nor udp6 supported).
	// DNS AAAA requests are rejected before being forwarded through it.
	noIpv6        atomic.Bool
	Latencies10   map[DialerGroup]*LatenciesN
	MovingAverage map[DialerGroup]time.Duration

	mu                     sync.Mutex
	registeredDialerGroups map[DialerGroup]struct{}

	checkCh         chan time.Time
	discoveryWakeCh chan struct{}
	checkCtx        context.Context
	checkCancel     context.CancelFunc

	// Cached parsed udp_check_dns servers. Invalidated when the provider's raw
	// list changes; the raw list is read from the provider for every check.
	checkDNSCacheMu    sync.Mutex
	checkDNSCacheRaw   []string
	checkDNSCacheValid bool
	checkDNSServer4    string
	checkDNSServer6    string

	checkActivated bool
	// activeConns maps rConn -> lConn for every connection pair created
	// by this dialer. AbortConns uses this to close BOTH ends of the relay
	// when the dialer transitions alive -> not alive, so a relay goroutine
	// stuck in Write(lConn) or Read(lConn) actually gets unblocked.
	// Every access happens under activeConnsMu, so a plain map suffices;
	// sync.Map would only add per-entry allocation overhead (HashTrieMap
	// nodes) with no lock-free reader to justify it.
	activeConns   map[net.Conn]net.Conn
	activeConnsMu sync.Mutex
	_             [64]byte // keep activeConnsMu and udpEndpointsMu on separate cache lines

	// udpEndpoints holds every live UDP endpoint (UdpEndpoint) created
	// through this dialer. AbortConns closes them alongside the TCP pairs:
	// UDP endpoints are NOT covered by activeConns, so without this a
	// dialer flipping alive -> not alive used to leave QUIC/HTTP-3 flows
	// blackholing on a dead anytls session until their own NAT timeout.
	udpEndpoints   map[io.Closer]struct{}
	udpEndpointsMu sync.Mutex
	_              [64]byte

	// abortConnsTimer is armed when the dialer transitions alive -> not
	// alive and fires AbortConns one CheckInterval later unless a recovery
	// disarms it first: two consecutive failed check rounds are treated as
	// a real death, a single flapped round is not. Guarded by mu.
	abortConnsTimer *time.Timer

	// closed marks that Close started. closeListeners are one-shot callbacks
	// run once, outside d.mu, after that mark: long-lived per-dialer caches
	// (the DNS forwarder cache) register here so a dialer removed by
	// `dae update sub` cannot be pinned alive by those caches. Writes to
	// closed and all closeListeners mutations are serialized by mu; Closed()
	// reads closed lock-free via atomic.Bool.
	closed            atomic.Bool
	closeListeners    map[uint64]func()
	nextCloseListener uint64

	// retired marks a wrapper that a group no longer uses but whose existing
	// connections are still being served (the group moved to a clone with
	// different check options). It closes itself once its last connection or
	// UDP endpoint is gone. retireCloseScheduled dedupes that close.
	retired              atomic.Bool
	retireCloseScheduled atomic.Bool
}

// CheckOptions are the dialer's live connectivity-check settings. They are
// read from a provider whenever needed instead of being stored on the dialer,
// so a runtime configuration update applies without recreating wrappers.
type CheckOptions struct {
	UdpCheckDns    []string
	CheckInterval  time.Duration
	CheckTolerance time.Duration
}

// CheckOptionsProvider supplies live check settings. Implementations must be
// safe for concurrent use. CheckOptionsKey identifies the provider's
// check-loop semantics (DNS and interval) for wrapper reuse; check_tolerance
// is consumed by the group selector and does not force a wrapper split.
type CheckOptionsProvider interface {
	CheckOptions() CheckOptions
	CheckOptionsKey() string
}

// staticCheckOptionsProvider is a fixed-value provider, useful for tests and
// standalone dialers. Production uses the ControlPlane's runtime store provider.
type staticCheckOptionsProvider struct {
	opts CheckOptions
	key  string
}

func (p *staticCheckOptionsProvider) CheckOptions() CheckOptions { return p.opts }
func (p *staticCheckOptionsProvider) CheckOptionsKey() string    { return p.key }

// NewStaticCheckOptionsProvider returns a provider that always reports opts.
func NewStaticCheckOptionsProvider(opts CheckOptions) CheckOptionsProvider {
	return &staticCheckOptionsProvider{
		opts: opts,
		key:  fmt.Sprintf("static:%#v|%d|%d", opts.UdpCheckDns, opts.CheckInterval, opts.CheckTolerance),
	}
}

type GlobalOption struct {
	D.ExtraOption
	CheckOptionsProvider CheckOptionsProvider
}

type Property struct {
	D.Property
	SubscriptionTag string
	Via             string
}

func NewGlobalOption(global *config.GlobalTrimmed) *GlobalOption {
	var tlsOpts tlscert.Options
	if global.CaPath != "" {
		tlsOpts = tlscert.Options{
			CAPath:            global.CaPath,
			AppendSystemRoots: true,
		}
	}
	return &GlobalOption{
		ExtraOption: D.ExtraOption{
			AllowInsecure:       global.AllowInsecure,
			TlsImplementation:   global.TlsImplementation,
			UtlsImitate:         global.UtlsImitate,
			BandwidthMaxTx:      global.BandwidthMaxTx,
			BandwidthMaxRx:      global.BandwidthMaxRx,
			BandwidthRTT:        global.BandwidthRTT,
			TlsFragment:         global.TlsFragment,
			TlsFragmentLength:   global.TlsFragmentLength,
			TlsFragmentInterval: global.TlsFragmentInterval,
			ECHDNS:              global.EchDns,
			UDPHopInterval:      global.UDPHopInterval,
			TLS:                 tlsOpts,
		},
	}
}

// NewDialer is for register in general.
func NewDialer(dialer netproxy.Dialer, option *GlobalOption, property *Property, needAliveState bool) *Dialer {
	checkCtx, checkCancel := context.WithCancel(context.Background())
	var discoveryWakeCh chan struct{}
	if property != nil && property.Via != "" {
		discoveryWakeCh = make(chan struct{}, 1)
	}
	d := &Dialer{
		GlobalOption:           option,
		Dialer:                 dialer,
		Property:               property,
		metricID:               strconv.FormatUint(nextMetricID.Add(1), 10),
		needAliveState:         needAliveState,
		Latencies10:            make(map[DialerGroup]*LatenciesN),
		MovingAverage:          make(map[DialerGroup]time.Duration),
		registeredDialerGroups: make(map[DialerGroup]struct{}),
		activeConns:            make(map[net.Conn]net.Conn),
		udpEndpoints:           make(map[io.Closer]struct{}),
		checkCh:                make(chan time.Time, 1),
		discoveryWakeCh:        discoveryWakeCh,
		checkCtx:               checkCtx,
		checkCancel:            checkCancel,
	}
	d.alive.Store(!needAliveState)
	refUnderlying(dialer)
	registerHandshakeDialer(d)
	log.WithField("dialer", d.Name).
		WithField("p", unsafe.Pointer(d)).
		Traceln("NewDialer")
	return d
}

func (d *Dialer) NeedAliveState() bool {
	return d.needAliveState
}

// MetricID returns the unique identity used by dialer-scoped metrics.
func (d *Dialer) MetricID() string {
	return d.metricID
}

// CheckRTT returns the last successful connectivity check's DNS exchange round
// trip (after the dial), or 0 when no check has succeeded yet.
func (d *Dialer) CheckRTT() time.Duration {
	return time.Duration(d.checkRTT.Load())
}

// NoIpv6 reports whether this dialer is known to be unable to proxy IPv6
// traffic, as determined by the initial connectivity check.
func (d *Dialer) NoIpv6() bool {
	return d.noIpv6.Load()
}

func (d *Dialer) Clone() *Dialer {
	return NewDialer(d.Dialer, d.GlobalOption, d.Property, d.needAliveState)
}

// CloneWithOption clones the wrapper with a different GlobalOption while
// carrying over the current alive/supported snapshot. Used when a group's
// check options change: the clone starts usable immediately instead of
// appearing unsupported until its first new check completes.
func (d *Dialer) CloneWithOption(option *GlobalOption) *Dialer {
	cl := d.Clone()
	cl.GlobalOption = option
	cl.alive.Store(d.alive.Load())
	cl.supported.Store(d.supported.Load())
	cl.noIpv6.Store(d.noIpv6.Load())
	return cl
}

// CheckOptions returns the current check settings from the provider. A dialer
// without a provider gets the zero value (checks without a DNS server).
func (d *Dialer) CheckOptions() CheckOptions {
	if d == nil || d.GlobalOption == nil || d.GlobalOption.CheckOptionsProvider == nil {
		return CheckOptions{}
	}
	return d.GlobalOption.CheckOptionsProvider.CheckOptions()
}

func (d *Dialer) checkInterval() time.Duration {
	return d.CheckOptions().CheckInterval
}

// CheckOptionsKey returns the provider semantics key, or "" when no provider
// is installed.
func (o *GlobalOption) CheckOptionsKey() string {
	if o == nil || o.CheckOptionsProvider == nil {
		return ""
	}
	return o.CheckOptionsProvider.CheckOptionsKey()
}

func (d *Dialer) stopCheck() {
	d.mu.Lock()
	cancel := d.checkCancel
	d.checkActivated = false
	d.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// AddCloseListener registers fn to run exactly once when the dialer is
// closed. It reports closed=true (and does not register fn) if the dialer was
// already closed, so callers can avoid caching a resource that is already
// dead. The returned unregister function is idempotent and safe to call
// concurrently; it must be called when the resource is evicted for another
// reason, or the listener list will outlive it.
//
// The callback runs outside d.mu: it may not call back into this dialer (in
// particular not Dialer.Close), but it may take other locks, e.g. it is safe
// to evict a cache entry and close connections from it.
// Closed reports whether Close has started. Cached per-dialer resources should
// re-check this after registering a close listener to close the
// register-just-before-close window.
func (d *Dialer) Closed() bool {
	return d.closed.Load()
}

// IsLocallyAlive reports whether this wrapper is neither closed nor marked
// dead locally, without recursing into d.Dialer.Alive().
func (d *Dialer) IsLocallyAlive() bool {
	return d != nil && !d.closed.Load() && d.alive.Load()
}

// WakeDiscovery nudges a chained dialer waiting in discovery backoff (for
// example when its upstream via group transitions to alive or its
// redirect target changes). Non-chained dialers have no discoveryWakeCh and
// ignore this call.
func (d *Dialer) WakeDiscovery() {
	if d == nil || d.discoveryWakeCh == nil {
		return
	}
	select {
	case d.discoveryWakeCh <- struct{}{}:
	default:
	}
}

func (d *Dialer) AddCloseListener(fn func()) (unregister func(), closed bool) {
	if fn == nil {
		return func() {}, false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed.Load() {
		return func() {}, true
	}
	if d.closeListeners == nil {
		d.closeListeners = make(map[uint64]func())
	}
	id := d.nextCloseListener
	d.nextCloseListener++
	d.closeListeners[id] = fn
	return func() {
		d.mu.Lock()
		delete(d.closeListeners, id)
		d.mu.Unlock()
	}, false
}

func (d *Dialer) Close() error {
	d.mu.Lock()
	if d.closed.Load() {
		d.mu.Unlock()
		return nil
	}
	d.closed.Store(true)
	d.alive.Store(false)
	listeners := make([]func(), 0, len(d.closeListeners))
	for _, fn := range d.closeListeners {
		listeners = append(listeners, fn)
	}
	d.closeListeners = nil
	d.mu.Unlock()
	// Run listeners before the teardown so per-dialer caches (DNS forwarders)
	// drop their references and close their pooled connections while the
	// dialer is still marked closed; they must not hold d.mu.
	for _, fn := range listeners {
		fn()
	}

	unregisterHandshakeDialer(d)
	d.stopCheck()
	d.cancelAbortConns()
	// AbortConns first: this dialer is going away (e.g. dialer removed from
	// config via update-sub, or the daemon is shutting down), so every
	// relay using it must exit.
	d.AbortConns()
	// AbortConns closes the remaining relays even on a forced close; drop this
	// wrapper's series now so shutdown/reload does not leave a stale generation.
	common.DeleteDialerMetrics(d.metricID)
	// Per-wrapper teardown is done; the underlying pool goes away only with
	// the LAST wrapper. Clones share one underlying dialer: closing a
	// discarded clone must not Disconnect the shared pool out from under
	// groups that still reference the node.
	if !unrefUnderlying(d.Dialer) {
		return nil
	}
	return d.Dialer.Disconnect()
}

// RegisterConn registers a connection created by this dialer. lConn is the
// local-side conn that the relay in control/tcp.go will use to push data to
// the client; rConn is the upstream-side conn returned by DialContext. We
// keep the lConn alongside the rConn so AbortConns can close BOTH sides of
// the relay, which is required to break out of a relay goroutine stuck in a
// blocking Write(lConn) or Read(lConn) that rConn close alone cannot reach
// (and which would otherwise leave dae_active_connections pinned for the
// duration of DefaultTCPIdleTimeout, or until the client happens to close).
func (d *Dialer) RegisterConn(lConn, rConn net.Conn) {
	_ = d.RegisterConnDirect(lConn, rConn)
}

// RegisterConnDirect registers a connection pair and reports whether it was
// accepted. If the dialer is already closed, both non-nil conns are closed and
// false is returned.
func (d *Dialer) RegisterConnDirect(lConn, rConn net.Conn) bool {
	d.activeConnsMu.Lock()
	if d.closed.Load() {
		d.activeConnsMu.Unlock()
		if lConn != nil {
			_ = lConn.Close()
		}
		if rConn != nil {
			_ = rConn.Close()
		}
		return false
	}
	d.activeConns[rConn] = lConn
	d.activeConnsMu.Unlock()
	return true
}

// UnregisterConn unregisters a connection from this dialer.
func (d *Dialer) UnregisterConn(rConn net.Conn) {
	d.activeConnsMu.Lock()
	delete(d.activeConns, rConn)
	d.activeConnsMu.Unlock()
	d.closeRetiredIfIdle()
}

// ActiveConnCount reports how many relay pairs and UDP endpoints are still
// registered on this wrapper.
func (d *Dialer) ActiveConnCount() int {
	d.activeConnsMu.Lock()
	n := len(d.activeConns)
	d.activeConnsMu.Unlock()
	d.udpEndpointsMu.Lock()
	n += len(d.udpEndpoints)
	d.udpEndpointsMu.Unlock()
	return n
}

// Retired reports whether this wrapper has been retired: no group selects it
// any more, but its established connections and UDP endpoints are still being
// served until they end. It closes itself once the last one is gone.
func (d *Dialer) Retired() bool {
	return d != nil && d.retired.Load()
}

// Retire marks a wrapper as replaced by a clone (for example when a group
// changes its check options). Existing connections keep running on it; it
// closes itself when the last one exits. Callers must stop selecting it for
// new relays (its group now references the clone).
func (d *Dialer) Retire() {
	d.mu.Lock()
	if d.closed.Load() {
		d.mu.Unlock()
		return
	}
	d.retired.Store(true)
	cancel := d.checkCancel
	d.checkActivated = false
	d.mu.Unlock()
	// No group references this wrapper any more: stop probing it and cancel a
	// pending abort so the connections we are draining are not cut by checks.
	if cancel != nil {
		cancel()
	}
	common.DeleteDialerCheckMetrics(d.metricID)
	d.cancelAbortConns()
	d.closeRetiredIfIdle()
}

func (d *Dialer) closeRetiredIfIdle() {
	if !d.retired.Load() || d.ActiveConnCount() != 0 {
		return
	}
	if d.retireCloseScheduled.CompareAndSwap(false, true) {
		// Close takes activeConnsMu/UDP locks; never call it from a path that
		// may still hold them.
		go func() {
			_ = d.Close()
		}()
	}
}

// AbortConns closes every registered connection pair (lConn + rConn) and
// empties the registry. Closing lConn FIRST is important: if a relay
// goroutine is stuck in Write(lConn) (because the client stopped reading
// and the local kernel send buffer is full), the rConn close from
// QStream.CancelRead/Close only unblocks reads on rConn — it does NOT
// unblock the Write(lConn) call. Closing lConn forces the Write to return
// with a "use of closed network connection" error, which is the only thing
// that lets the relay goroutine actually exit and run its defers
// (activeConnectionsCounter.Dec, UnregisterConn, rLogConn.Close).
func (d *Dialer) AbortConns() {
	type connPair struct {
		lConn io.Closer
		rConn io.Closer
	}
	d.activeConnsMu.Lock()
	pairs := make([]connPair, 0, len(d.activeConns))
	for rConn, lConn := range d.activeConns {
		pairs = append(pairs, connPair{lConn: lConn, rConn: rConn})
	}
	clear(d.activeConns)
	d.activeConnsMu.Unlock()

	for _, p := range pairs {
		// Close the local side first so a goroutine parked in
		// Write(lConn) or Read(lConn) gets unblocked; then close
		// the upstream side to also unblock the opposite relay
		// direction.
		if p.lConn != nil {
			_ = p.lConn.Close()
		}
		if p.rConn != nil {
			_ = p.rConn.Close()
		}
	}
	d.AbortUdpEndpoints()
}

// RegisterUdpEndpoint registers a live UDP endpoint created through this
// dialer so that AbortConns (alive -> not alive, or dialer removal) can
// close it. The returned unregister func removes the entry; call it when
// the endpoint is closed for any other reason. Closing an already-closed
// endpoint from AbortConns is safe (idempotent), so a stale entry that
// raced with a natural close is harmless.
func (d *Dialer) RegisterUdpEndpoint(ue io.Closer) (unregister func()) {
	if !d.RegisterUdpEndpointDirect(ue) {
		return func() {}
	}
	return func() {
		d.UnregisterUdpEndpoint(ue)
	}
}

// RegisterUdpEndpointDirect registers ue without allocating an unregister
// closure. Call UnregisterUdpEndpoint(ue) on teardown if this returns true.
func (d *Dialer) RegisterUdpEndpointDirect(ue io.Closer) bool {
	d.udpEndpointsMu.Lock()
	if d.closed.Load() {
		d.udpEndpointsMu.Unlock()
		if ue != nil {
			_ = ue.Close()
		}
		return false
	}
	d.udpEndpoints[ue] = struct{}{}
	d.udpEndpointsMu.Unlock()
	return true
}

// UnregisterUdpEndpoint removes a previously registered UDP endpoint and closes
// the dialer if it was retired and became idle.
func (d *Dialer) UnregisterUdpEndpoint(ue io.Closer) {
	d.udpEndpointsMu.Lock()
	delete(d.udpEndpoints, ue)
	d.udpEndpointsMu.Unlock()
	d.closeRetiredIfIdle()
}

// AbortUdpEndpoints closes every registered UDP endpoint and empties the
// registry outside udpEndpointsMu so Close implementations cannot deadlock by
// calling their unregister callback.
func (d *Dialer) AbortUdpEndpoints() {
	d.udpEndpointsMu.Lock()
	endpoints := make([]io.Closer, 0, len(d.udpEndpoints))
	for ue := range d.udpEndpoints {
		endpoints = append(endpoints, ue)
	}
	clear(d.udpEndpoints)
	d.udpEndpointsMu.Unlock()

	for _, ue := range endpoints {
		if ue != nil {
			_ = ue.Close()
		}
	}
}
