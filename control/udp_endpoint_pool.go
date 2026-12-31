/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"errors"
	"io"
	"maps"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	log "github.com/daeuniverse/dae/pkg/logger"
	"github.com/daeuniverse/dae/pkg/logger/fastlog"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/pool"
)

type UdpEndpoint struct {
	// Pointer-bearing fields grouped ahead of scalars/bools to cut padding and
	// GC pointer scan area.
	conn           net.PacketConn
	writeAddrPort  PacketConnAddrPort // cached at Create time; avoids per-packet type assertion in WriteTo
	af             *Anyfrom
	afPool         *AnyfromPool
	outbound       *outbound.DialerGroup
	dialer         *dialer.Dialer
	counterTraffic *common.Series
	sniffedDomain  string
	labels         [5]string
	// connEntry is embedded by value so creating a UDP flow saves one heap
	// allocation; registered in the control API connection table by pointer.
	connEntry connectionEntry

	UdpEndpointKey
	natTimeout time.Duration
	// lastTrafficNano is the monotonic instant (udpNatNowNano) of the last
	// tick that saw traffic in its window; the endpoint closes once it is
	// natTimeout in the past. It is only moved by natTick, not by packets.
	lastTrafficNano atomic.Int64
	// firstWriteNano is the instant of the first client datagram sent upstream;
	// rttReported guards the one-shot round-trip sample (first write -> first
	// reply) stored on connEntry.rttMS, mirroring the TCP relay's rttConn.
	firstWriteNano atomic.Int64
	connID         uint64
	// Teardown state: cleans up dialer + connection-registry registrations
	// when the endpoint terminates, avoiding both a dedicated per-endpoint
	// watcher goroutine and a per-endpoint closure allocation.
	onCloseOnce sync.Once
	// sawTraffic is set by any datagram in either direction and consumed by
	// the next tick: read-before-write atomic bool avoids per-packet
	// cross-core MESI cache-line invalidation on full-duplex flows.
	sawTraffic         atomic.Bool
	closed             atomic.Bool
	rttReported        atomic.Bool
	pooled             atomic.Bool
	receivedReply      bool
	registeredOnDialer bool
}

func (ue *UdpEndpoint) runOnClose() {
	ue.onCloseOnce.Do(func() {
		if ue.registeredOnDialer && ue.dialer != nil {
			ue.dialer.UnregisterUdpEndpoint(ue)
		}
		if ue.connID != 0 {
			unregisterConnection(ue.connID)
		}
	})
}

type ReadPacketFunc func(buf []byte) (int, netip.AddrPort, error)

const (
	// udpReadSize is the reply buffer an endpoint starts with: one MTU's worth
	// of payload (pooled in outbound/pool's 1536B class), which covers the
	// overwhelming majority of datagrams including QUIC.
	udpReadSize = consts.EthernetMtu
	// udpMaxReadSize is the largest buffer a reply can need: a UDP datagram's
	// length field is 16 bits, so no reply is larger.
	udpMaxReadSize = 64 << 10
	// udpReadShrinkAfter is the number of consecutive replies using less than
	// half of the buffer before it shrinks one step. A single oversized datagram
	// raises the buffer; only a sustained run of small replies lowers it, so a
	// flow alternating between large and small datagrams does not thrash.
	udpReadShrinkAfter = 8
)

// udpReadSizeAfterDrop returns the buffer size to use after the transport
// dropped a datagram as oversized. The datagram's size is not reported, so the
// buffer grows one step (1500 -> 4096 -> 8192 -> ... -> 65536): jumping
// straight to udpMaxReadSize would pin 64 KiB on every flow that ever carried
// a single large reply.
func udpReadSizeAfterDrop(size int) int {
	if size <= udpReadSize {
		return 4096
	}
	if size >= udpMaxReadSize {
		return udpMaxReadSize
	}
	return min(size*2, udpMaxReadSize)
}

// udpReadSizeAfterShrinkStep returns the buffer size one step toward
// udpReadSize (65536 -> ... -> 4096 -> 1500), so a flow that is back to small
// replies releases the memory a past large datagram made it hold.
func udpReadSizeAfterShrinkStep(size int) int {
	if size <= 4096 {
		return udpReadSize
	}
	return max(size>>1, udpReadSize)
}

func (ue *UdpEndpoint) recordRTT(d time.Duration) {
	ms := max(d.Milliseconds(), 1)
	ue.connEntry.rttMS.Store(ms)
	if ue.labels[0] != "" {
		common.Metrics.ConnRTTMs.With4([4]string{ue.labels[0], ue.labels[1], ue.labels[2], ue.labels[4]}).Set(ms)
	}
	ue.outbound.RecordConnRTT(ms)
}

func (ue *UdpEndpoint) run() {
	if !ue.pooled.Load() {
		// Standalone (unpooled) endpoint used by unit tests: keep a per-endpoint
		// NAT timer. Pooled endpoints are swept by UdpEndpointPool's shared ticker.
		var timerMu sync.Mutex
		var timerStopped bool
		var deadlineTimer *time.Timer
		timerMu.Lock()
		deadlineTimer = time.AfterFunc(udpNatTickInterval, func() {
			if ue.natTick(udpNatNowNano()) {
				timerMu.Lock()
				if !timerStopped {
					deadlineTimer.Reset(udpNatTickInterval)
				}
				timerMu.Unlock()
			}
		})
		timerMu.Unlock()
		defer func() {
			timerMu.Lock()
			timerStopped = true
			deadlineTimer.Stop()
			timerMu.Unlock()
		}()
	}

	activeConnectionCounter := common.Metrics.ActiveConnections.With5(ue.labels)
	activeConnectionCounter.Inc()
	defer activeConnectionCounter.Dec()
	defer ue.runOnClose()
	pcAP := ue.writeAddrPort
	if pcAP == nil {
		pcAP, _ = ue.conn.(PacketConnAddrPort)
	}
	var readErr error
	// QUIC (443) uses the batching writer, which takes ownership of each
	// datagram buffer (sent asynchronously by sendmmsg), so every iteration
	// gets a fresh pooled buffer and the batch path needs no copy. Other
	// traffic is written synchronously and keeps reusing one long-lived
	// buffer.
	ownsBuf := ue.Dst.Port() == 443
	// readSize tracks the largest reply this flow has recently needed: it grows
	// a step per oversized drop and shrinks a step after a run of small replies.
	readSize := udpReadSize
	smallReplies := 0
	var reuseBuf []byte
	if !ownsBuf {
		reuseBuf = pool.GetBuffer(readSize)
		// Release whatever reuseBuf holds at return: it is replaced, not
		// mutated, when readSize changes.
		defer func() { pool.PutBuffer(reuseBuf) }()
	}
	resizeReadBuf := func(next int) {
		if next == readSize {
			return
		}
		readSize = next
		if !ownsBuf {
			pool.PutBuffer(reuseBuf)
			reuseBuf = pool.GetBuffer(readSize)
		}
	}
	for {
		buf := reuseBuf
		if ownsBuf {
			buf = pool.GetBuffer(readSize)
		}
		var (
			n    int
			from netip.AddrPort
			e    error
		)
		if pcAP != nil {
			n, from, e = pcAP.ReadFromAddrPort(buf)
		} else {
			var addr net.Addr
			n, addr, e = ue.conn.ReadFrom(buf)
			from = ToAddrPort(addr)
		}
		if e != nil {
			if ownsBuf {
				pool.PutBuffer(buf)
			}
			// A datagram-dropped rejection is a per-datagram event: the
			// outbound consumed and discarded exactly one datagram (e.g. one
			// larger than the caller's buffer) and the session stays usable,
			// so keep reading instead of retiring the endpoint.
			// (Contract ported from olicesx/outbound 7f939b6.)
			var dropped *netproxy.ErrDatagramDropped
			if errors.As(e, &dropped) && !ue.IsClosed() {
				// A short-buffer drop means the transport drained a datagram
				// larger than this loop's buffer. Only the datagrams after it
				// can be saved: read those with a larger buffer from now on,
				// instead of dropping every oversized reply of the session.
				// (Idea ported from kdae 246eb44d, grown in steps so a single
				// large datagram does not pin 64 KiB for the flow's lifetime.)
				if errors.Is(e, io.ErrShortBuffer) {
					resizeReadBuf(udpReadSizeAfterDrop(readSize))
					smallReplies = 0
				}
				continue
			}
			if ue.IsClosed() {
				break
			}
			readErr = common.Wrap(e, "failed to ReadFromAddrPort")
			break
		}
		if ue.connEntry.ID != 0 {
			ue.counterTraffic.AddStripe(int64(n), ue.connEntry.ID)
			recordTrafficStripe(false, int64(n), ue.connEntry.ID)
			ue.connEntry.Down.Add(int64(n))
		} else {
			ue.counterTraffic.Add(int64(n))
			recordTraffic(false, int64(n))
		}
		ue.markNatTraffic()
		// Only print routing for new connection to avoid the log exploded (Quic and BT).
		if !ue.receivedReply {
			fastlog.LogUdpReply(ue.Src, from)
		}

		// The flow's first round trip (client's first datagram -> this reply),
		// reported once, same semantics as the TCP relay's rttConn sample.
		if !ue.rttReported.Load() {
			if w := ue.firstWriteNano.Load(); w > 0 && ue.rttReported.CompareAndSwap(false, true) {
				ue.recordRTT(time.Duration(relayMonotonicNano() - w))
			}
		}
		var writeErr error
		if ownsBuf {
			// QUIC: auto direct for sparse flows, batch for heavy.
			_, writeErr = ue.af.WriteToAddrPort(buf[:n], ue.Src)
		} else {
			// non-QUIC (e.g. Games): always direct, no batching for latency.
			_, writeErr = ue.af.WriteToUDPAddrPort(buf[:n], ue.Src)
		}
		// A reply that fits inside the next smaller buffer step and uses less
		// than half of the current buffer does not need this size; release the
		// buffer a past large datagram made the flow hold, one step at a time
		// and only after a sustained run of small replies. Requiring n <= next
		// prevents 1501..2047 B replies from shrinking 4096 -> 1500 and
		// dropping every 9th datagram in an oscillation loop.
		// Runs after writeFunc finishes so reuseBuf (aliased by buf when !ownsBuf)
		// is never returned to the pool while still being written.
		next := udpReadSizeAfterShrinkStep(readSize)
		if readSize > udpReadSize && n <= next && n < readSize>>1 {
			smallReplies++
			if smallReplies >= udpReadShrinkAfter {
				smallReplies = 0
				resizeReadBuf(next)
			}
		} else {
			smallReplies = 0
		}
		if writeErr != nil {
			// Write to client failed (NAT rebinding, etc.) — continue;
			// don't kill the endpoint because the proxy side is still alive.
			continue
		}
		ue.receivedReply = true
	}
	// Recycle anyfrom back to the exact pool it was obtained from so a reload
	// swapping defaultAnyfromPool never recycles into the wrong pool.
	if ue.afPool != nil {
		ue.afPool.Recycle(ue.Dst, ue.af)
	}
	DefaultUdpEndpointPool.RemoveIfMatch(ue.UdpEndpointKey, ue)
	if readErr != nil && !errors.Is(readErr, io.EOF) {
		isNetError, isClosed, isTimeout, isTemporary := GetNetErrorInfo(readErr)
		if !isNetError || isClosed || (!isTimeout && ue.dialer.NeedAliveState()) {
			readErr = common.
				In("UdpEndpoint r -> l relay").
				With("Is NetError", isNetError).
				With("Is Temporary", isTemporary).
				With("Is Timeout", isTimeout).
				With("Dialer", ue.dialer.Name).
				Wrap(readErr)
			if !isNetError {
				common.Metrics.ErrorCount.With5(ue.labels).Inc()
				log.Warnf("%+v", readErr)
			} else if isClosed {
				// Endpoint was closed locally; normal termination. This runs
				// once per endpoint teardown, so keep the level check first.
				if log.IsLevelEnabled(log.DebugLevel) {
					log.Debugf("%+v", readErr)
				}
			} else if !isTimeout && ue.dialer.NeedAliveState() {
				common.Metrics.ErrorCount.With5(ue.labels).Inc()
				ue.dialer.ReportUnavailable()
				log.Warnf("%+v", readErr)
			}
		}
	}
}

// markNatTraffic notes that a datagram in either direction traversed the
// endpoint. Both directions count: a packet from the client refreshes the NAT
// binding just like a reply does (the same rule conntrack applies), so a flow
// the client keeps sending into is not retired under it.
func (ue *UdpEndpoint) markNatTraffic() {
	if !ue.sawTraffic.Load() {
		ue.sawTraffic.Store(true)
	}
}

// natTick runs every udpNatTickInterval. When the window that just ended saw
// traffic, the tick moves the last-traffic instant to itself; the endpoint is
// closed once that instant is natTimeout in the past. It reports whether the
// timer should keep firing.
func (ue *UdpEndpoint) natTick(nowNano int64) bool {
	if ue.IsClosed() {
		return false
	}
	if ue.sawTraffic.Swap(false) {
		ue.lastTrafficNano.Store(nowNano)
	}
	if nowNano-ue.lastTrafficNano.Load() >= int64(ue.natTimeout) {
		ue.Close()
		return false
	}
	return true
}

func (ue *UdpEndpoint) IsClosed() bool {
	return ue.closed.Load()
}

// recordRacedInitialExchange credits the raced initial client datagrams and
// the winning server reply, records the one-shot RTT sample, logs the reply,
// and synchronously forwards the first reply to the local client before
// ue.run() starts reading subsequent replies (preserving reply order while
// leaving firstReply buffer ownership with the caller).
func (ue *UdpEndpoint) recordRacedInitialExchange(upBytes, downBytes int64, rtt time.Duration, from netip.AddrPort, firstReply []byte) {
	if ue.connEntry.ID != 0 {
		if upBytes > 0 {
			ue.counterTraffic.AddStripe(upBytes, ue.connEntry.ID)
			recordTrafficStripe(true, upBytes, ue.connEntry.ID)
			ue.connEntry.Up.Add(upBytes)
		}
		if downBytes > 0 {
			ue.counterTraffic.AddStripe(downBytes, ue.connEntry.ID)
			recordTrafficStripe(false, downBytes, ue.connEntry.ID)
			ue.connEntry.Down.Add(downBytes)
		}
	} else {
		if upBytes > 0 {
			ue.counterTraffic.Add(upBytes)
			recordTraffic(true, upBytes)
		}
		if downBytes > 0 {
			ue.counterTraffic.Add(downBytes)
			recordTraffic(false, downBytes)
		}
	}
	ue.markNatTraffic()
	if !ue.receivedReply {
		fastlog.LogUdpReply(ue.Src, from)
	}
	if ue.rttReported.CompareAndSwap(false, true) {
		ue.recordRTT(rtt)
	}
	if _, werr := ue.af.WriteToUDPAddrPort(firstReply, ue.Src); werr == nil {
		ue.receivedReply = true
	}
}

func (ue *UdpEndpoint) WriteTo(b []byte, addr netip.AddrPort) (n int, err error) {
	// Stamp monotonic first-write time BEFORE the underlying write so a fast
	// reply cannot beat firstWriteNano (and include proxy write latency).
	var stamped int64
	if len(b) > 0 && !ue.rttReported.Load() && ue.firstWriteNano.Load() == 0 {
		ts := relayMonotonicNano()
		if ue.firstWriteNano.CompareAndSwap(0, ts) {
			stamped = ts
		}
	}
	if ue.writeAddrPort != nil {
		n, err = ue.writeAddrPort.WriteToAddrPort(b, addr)
	} else {
		n, err = ue.conn.WriteTo(b, net.UDPAddrFromAddrPort(addr))
	}
	if n == 0 && stamped != 0 && !ue.rttReported.Load() {
		ue.firstWriteNano.CompareAndSwap(stamped, 0)
	}
	if n > 0 {
		n64 := int64(n)
		if ue.connEntry.ID != 0 {
			ue.counterTraffic.AddStripe(n64, ue.connEntry.ID)
			recordTrafficStripe(true, n64, ue.connEntry.ID)
			ue.connEntry.Up.Add(n64)
		} else {
			ue.counterTraffic.Add(n64)
			recordTraffic(true, n64)
		}
		// Client-to-upstream traffic counts toward the NAT window too.
		ue.markNatTraffic()
	}
	return n, err
}

// Close should only called by UdpEndpointPool.Remove
func (ue *UdpEndpoint) Close() error {
	ue.closed.Store(true)
	return ue.conn.Close()
}

// UdpEndpointKey is the pool key. Dst=0 for Full-Cone NAT, non-zero for QUIC.
type UdpEndpointKey = AddrPortPair

const (
	udpEndpointPoolShards     = 64
	udpEndpointShardCacheLine = 64
)

type udpEndpointShard struct {
	// snap holds an immutable copy-on-write snapshot for lock-free per-packet
	// Get lookups, isolated on its own 64-byte cache line so write-path mu
	// contention never invalidates concurrent readers' cache lines.
	snap atomic.Pointer[map[UdpEndpointKey]*UdpEndpoint]
	_    [udpEndpointShardCacheLine - unsafe.Sizeof(atomic.Pointer[map[UdpEndpointKey]*UdpEndpoint]{})]byte
	mu   sync.Mutex
	m    map[UdpEndpointKey]*UdpEndpoint
	// Pad second cache line to 64B on both 32-bit and 64-bit targets.
	_ [udpEndpointShardCacheLine - (unsafe.Sizeof(sync.Mutex{}) + unsafe.Sizeof((map[UdpEndpointKey]*UdpEndpoint)(nil)))]byte
}

// publishLocked clones s.m into an immutable snapshot for lock-free Get readers.
func (s *udpEndpointShard) publishLocked() {
	if len(s.m) == 0 {
		s.snap.Store(nil)
		return
	}
	cp := maps.Clone(s.m)
	s.snap.Store(&cp)
}

// UdpEndpointPool is a full-cone udp conn pool backed by a cache-line-padded
// sharded typed map with copy-on-write atomic snapshots for lock-free lookups.
type UdpEndpointPool struct {
	shards               [udpEndpointPoolShards]udpEndpointShard
	UdpEndpointKeyLocker *common.ShardedKeyLocker[UdpEndpointKey]
	sweeperOnce          sync.Once
}

func (p *UdpEndpointPool) startSweeper() {
	p.sweeperOnce.Do(func() {
		go func() {
			ticker := time.NewTicker(udpNatTickInterval)
			defer ticker.Stop()
			for range ticker.C {
				now := udpNatNowNano()
				for i := range p.shards {
					m := p.shards[i].snap.Load()
					if m == nil {
						continue
					}
					for _, ue := range *m {
						ue.natTick(now)
					}
				}
			}
		}()
	})
}

var DefaultUdpEndpointPool = UdpEndpointPool{
	UdpEndpointKeyLocker: common.NewShardedKeyLocker(1024, AddrPortPairShard),
}

func (p *UdpEndpointPool) shardFor(key UdpEndpointKey) *udpEndpointShard {
	return &p.shards[AddrPortPairShard(key, udpEndpointPoolShards-1)]
}

func (p *UdpEndpointPool) Remove(key UdpEndpointKey) (err error) {
	s := p.shardFor(key)
	s.mu.Lock()
	ue, ok := s.m[key]
	if ok {
		delete(s.m, key)
		s.publishLocked()
	}
	s.mu.Unlock()
	if ok {
		ue.Close()
	}
	return nil
}

// RemoveIfMatch deletes key only if it still maps to ue, preventing an exiting
// endpoint goroutine from evicting a newer endpoint created under the same key.
func (p *UdpEndpointPool) RemoveIfMatch(key UdpEndpointKey, ue *UdpEndpoint) {
	s := p.shardFor(key)
	s.mu.Lock()
	if cur, ok := s.m[key]; ok && cur == ue {
		delete(s.m, key)
		s.publishLocked()
	}
	s.mu.Unlock()
	if ue != nil {
		_ = ue.Close()
	}
}

func (p *UdpEndpointPool) Get(key UdpEndpointKey) (udpEndpoint *UdpEndpoint, ok bool) {
	s := p.shardFor(key)
	m := s.snap.Load()
	if m == nil {
		return nil, false
	}
	udpEndpoint, ok = (*m)[key]
	return udpEndpoint, ok
}

func (p *UdpEndpointPool) store(key UdpEndpointKey, ue *UdpEndpoint) {
	ue.pooled.Store(true)
	p.startSweeper()
	s := p.shardFor(key)
	s.mu.Lock()
	if s.m == nil {
		s.m = make(map[UdpEndpointKey]*UdpEndpoint)
	}
	s.m[key] = ue
	s.publishLocked()
	s.mu.Unlock()
}

func (p *UdpEndpointPool) newEndpoint(
	key UdpEndpointKey,
	udpConn net.PacketConn,
	initNatTimeout time.Duration) (ue *UdpEndpoint, err error) {
	afPool := getDefaultAnyfromPool()
	if afPool == nil {
		return nil, errors.New("anyfrom pool is not initialized")
	}
	af, err := afPool.Obtain(key.Dst, AnyfromTimeoutDefault)
	if err != nil {
		return nil, err
	}
	writeAP, _ := udpConn.(PacketConnAddrPort)
	ue = &UdpEndpoint{
		UdpEndpointKey: key,
		conn:           udpConn,
		writeAddrPort:  writeAP,
		natTimeout:     initNatTimeout,
		af:             af,
		afPool:         afPool,
	}
	ue.lastTrafficNano.Store(udpNatNowNano())
	return ue, nil
}
