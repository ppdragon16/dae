/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/dae/pkg/logger/fastlog"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/pool"
	log "github.com/sirupsen/logrus"
)

type UdpHandler func(data []byte, from netip.AddrPort) error

type UdpEndpoint struct {
	UdpEndpointKey
	conn net.PacketConn

	af *Anyfrom

	natTimeout            time.Duration
	bonusNatTimeout       time.Duration
	bonusTraffic          int64
	trafficSinceLastCheck int64

	ctx    context.Context
	cancel context.CancelFunc

	dialer         *dialer.Dialer
	labels         [4]string
	counterTraffic *common.Series
	sniffedDomain  string
	receivedReply  bool

	// connEntry is this endpoint's row in the control API connection table,
	// so a UDP flow shows up (and can be closed) next to the TCP ones.
	connEntry *connectionEntry
}

type ReadPacketFunc func(buf []byte) (int, netip.AddrPort, error)

const (
	// udpReadSize is the reply buffer an endpoint starts with: one MTU's worth
	// of payload, which covers the overwhelming majority of datagrams.
	udpReadSize = 2048
	// udpMaxReadSize is the largest UDP payload (16-bit length). It replaces
	// udpReadSize once the transport has dropped a datagram as oversized.
	udpMaxReadSize = 65535
)

func (ue *UdpEndpoint) run() {
	var deadlineTimer *time.Timer
	deadlineTimer = time.AfterFunc(ue.natTimeout, func() {
		if ue.IsClosed() {
			return
		}
		traffic := atomic.SwapInt64(&ue.trafficSinceLastCheck, 0)
		if traffic <= 0 {
			ue.Close()
			return
		}
		newTimeout := ue.natTimeout
		if traffic > ue.bonusTraffic {
			newTimeout = ue.bonusNatTimeout
		}
		deadlineTimer.Reset(newTimeout)
	})

	activeConnectionCounter := common.Metrics.ActiveConnections.With4(ue.labels)
	activeConnectionCounter.Inc()
	defer activeConnectionCounter.Dec()
	var readFunc ReadPacketFunc
	if pc, ok := ue.conn.(PacketConnAddrPort); ok {
		readFunc = pc.ReadFromAddrPort
	} else {
		readFunc = func(buf []byte) (int, netip.AddrPort, error) {
			n, from, err := ue.conn.ReadFrom(buf)
			return n, ToAddrPort(from), err
		}
	}
	var readErr error
	// QUIC (443) uses the batching writer, which takes ownership of each
	// datagram buffer (sent asynchronously by sendmmsg), so every iteration
	// gets a fresh pooled buffer and the batch path needs no copy. Other
	// traffic is written synchronously and keeps reusing one long-lived
	// buffer.
	var writeFunc func(buf []byte, dst netip.AddrPort) (int, error)
	ownsBuf := ue.Dst.Port() == 443
	if ownsBuf {
		// QUIC: auto direct for sparse flows, batch for heavy.
		writeFunc = ue.af.WriteToAddrPort
	} else {
		// non-QUIC (e.g. Games): always direct, no batching for latency.
		writeFunc = ue.af.WriteToUDPAddrPort
	}
	// readSize grows once, after the transport drops a datagram as oversized.
	readSize := udpReadSize
	var reuseBuf []byte
	if !ownsBuf {
		reuseBuf = pool.GetBuffer(readSize)
		// Release whatever reuseBuf holds at return: it is replaced, not
		// mutated, when readSize grows.
		defer func() { pool.PutBuffer(reuseBuf) }()
	}
	for {
		buf := reuseBuf
		if ownsBuf {
			buf = pool.GetBuffer(readSize)
		}
		n, from, e := readFunc(buf)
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
				// can be saved: read those with a max-size buffer from now on,
				// instead of dropping every oversized reply of the session.
				// (Idea ported from kdae 246eb44d.)
				if errors.Is(e, io.ErrShortBuffer) && readSize < udpMaxReadSize {
					readSize = udpMaxReadSize
					if !ownsBuf {
						pool.PutBuffer(reuseBuf)
						reuseBuf = pool.GetBuffer(readSize)
					}
				}
				continue
			}
			if ue.IsClosed() {
				break
			}
			readErr = common.Wrap(e, "failed to ReadFromAddrPort")
			break
		}
		ue.counterTraffic.Add(int64(n))
		recordTraffic(false, int64(n))
		if ue.connEntry != nil {
			ue.connEntry.Down.Add(int64(n))
		}
		atomic.AddInt64(&ue.trafficSinceLastCheck, int64(n))
		// Only print routing for new connection to avoid the log exploded (Quic and BT).
		if !ue.receivedReply {
			fastlog.LogUdpReply(ue.Src, from)
		}

		if _, writeErr := writeFunc(buf[:n], ue.Src); writeErr != nil {
			// Write to client failed (NAT rebinding, etc.) — continue;
			// don't kill the endpoint because the proxy side is still alive.
			continue
		}
		ue.receivedReply = true
	}
	deadlineTimer.Stop()
	DefaultAnyfromPool.Recycle(ue.Dst, ue.af)
	DefaultUdpEndpointPool.Remove(ue.UdpEndpointKey)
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
				common.Metrics.ErrorCount.With4(ue.labels).Inc()
				log.Warnf("%+v", readErr)
			} else if isClosed {
				// Endpoint was closed locally; normal termination. This runs
				// once per endpoint teardown, so keep the level check first.
				if log.IsLevelEnabled(log.DebugLevel) {
					log.Debugf("%+v", readErr)
				}
			} else if !isTimeout && ue.dialer.NeedAliveState() {
				common.Metrics.ErrorCount.With4(ue.labels).Inc()
				ue.dialer.ReportUnavailable()
				log.Warnf("%+v", readErr)
			}
		}
	}
}

func (ue *UdpEndpoint) IsClosed() bool {
	return ue.ctx.Err() != nil
}

func (ue *UdpEndpoint) WriteTo(b []byte, addr netip.AddrPort) (n int, err error) {
	if pc, ok := ue.conn.(PacketConnAddrPort); ok {
		n, err = pc.WriteToAddrPort(b, addr)
	} else {
		n, err = ue.conn.WriteTo(b, net.UDPAddrFromAddrPort(addr))
	}
	ue.counterTraffic.Add(int64(n))
	recordTraffic(true, int64(n))
	if ue.connEntry != nil {
		ue.connEntry.Up.Add(int64(n))
	}
	return n, err
}

// Close should only called by UdpEndpointPool.Remove
func (ue *UdpEndpoint) Close() error {
	ue.cancel()
	return ue.conn.Close()
}

// UdpEndpointKey is the pool key. Dst=0 for Full-Cone NAT, non-zero for QUIC.
type UdpEndpointKey = AddrPortPair

// UdpEndpointPool is a full-cone udp conn pool
type UdpEndpointPool struct {
	pool                 sync.Map
	UdpEndpointKeyLocker *common.ShardedKeyLocker[UdpEndpointKey]
}

var DefaultUdpEndpointPool = UdpEndpointPool{
	UdpEndpointKeyLocker: common.NewShardedKeyLocker(1024, AddrPortPairShard),
}

func (p *UdpEndpointPool) Remove(key UdpEndpointKey) (err error) {
	if ue, ok := p.pool.LoadAndDelete(key); ok {
		ue.(*UdpEndpoint).Close()
	}
	return nil
}

func (p *UdpEndpointPool) Get(key UdpEndpointKey) (udpEndpoint *UdpEndpoint, ok bool) {
	_ue, ok := p.pool.Load(key)
	if !ok {
		return nil, ok
	}
	return _ue.(*UdpEndpoint), ok
}

func (p *UdpEndpointPool) Create(
	key UdpEndpointKey,
	udpConn net.PacketConn,
	initNatTimeout time.Duration) (ue *UdpEndpoint, err error) {
	af, err := DefaultAnyfromPool.Obtain(key.Dst, AnyfromTimeoutDefault)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	ue = &UdpEndpoint{
		UdpEndpointKey: key,
		conn:           udpConn,
		natTimeout:     initNatTimeout,
		ctx:            ctx,
		cancel:         cancel,
		af:             af,
	}
	p.pool.Store(key, ue)
	return
}
