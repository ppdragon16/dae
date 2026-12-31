/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/pool"
)

const (
	// udpRaceFirstReadBufSize is the pooled buffer size used to capture the
	// upstream server's first QUIC reply datagram during racing.
	udpRaceFirstReadBufSize = 4096
)

type udpRaceWin struct {
	dialer    *dialer.Dialer
	conn      net.PacketConn
	firstBuf  []byte
	firstN    int
	firstFrom netip.AddrPort
	rtt       time.Duration
}

// cloneRaceDatagrams copies pending fragments and the current datagram into a
// single GC-owned backing slice with 3-index subslices so losing race
// goroutines can never alias a recycled pooled buffer or overwrite adjacent
// fragments after dialAndRaceUDP returns.
func cloneRaceDatagrams(pending [][]byte, last []byte) ([][]byte, int64) {
	total := len(last)
	for _, p := range pending {
		total += len(p)
	}
	backing := make([]byte, total)
	pkts := make([][]byte, len(pending)+1)
	off := 0
	for i, p := range pending {
		copy(backing[off:], p)
		end := off + len(p)
		pkts[i] = backing[off:end:end]
		off = end
	}
	copy(backing[off:], last)
	end := off + len(last)
	pkts[len(pending)] = backing[off:end:end]
	return pkts, int64(total)
}

func discardUDPRaceWin(win udpRaceWin) {
	pool.PutBuffer(win.firstBuf)
	_ = win.conn.Close()
}

// dialAndRaceUDP opens PacketConns on candidates[0] (primary) at t=0 and
// launches each backup candidates[i] (i >= 1) independently at
// candidates[i].Delay relative to t=0 (or immediately at 0ms when Delay <= 0
// or primary fails early), replaying initialPkts (pure QUIC Initial fragments)
// and picking the first candidate to return a valid reply datagram.
func dialAndRaceUDP(
	parentCtx context.Context,
	candidates []outbound.RaceCandidate,
	dialTarget string,
	dst netip.AddrPort,
	initialPkts [][]byte,
) (udpRaceWin, error) {
	return raceDial(parentCtx, candidates,
		func(idx int, d *dialer.Dialer, raceCtx context.Context, raceDeadline time.Time, won *atomic.Bool, guard *raceConnGuard) (udpRaceWin, bool, error, bool) {
			conn, err := d.ListenPacket(raceCtx, dialTarget)
			if err != nil {
				return udpRaceWin{}, false, err, shouldReportPrimaryDialErr(idx, d, "race_tag candidate ListenPacket failed", err, won, raceCtx)
			}
			if won.Load() || raceCtx.Err() != nil {
				_ = conn.Close()
				return udpRaceWin{}, false, context.Canceled, false
			}

			// Interrupt a blocked WriteTo or ReadFrom immediately if another
			// candidate wins or the outer context cancels.
			if !guard.attach(conn) {
				_ = conn.Close()
				return udpRaceWin{}, false, context.Canceled, false
			}
			if !raceDeadline.IsZero() {
				_ = conn.SetDeadline(raceDeadline)
			}

			pcAP, hasAP := conn.(PacketConnAddrPort)
			var dstAddr net.Addr
			if !hasAP {
				dstAddr = net.UDPAddrFromAddrPort(dst)
			}

			tWrite := relayMonotonicNano()
			for _, pkt := range initialPkts {
				var (
					nw   int
					werr error
				)
				if hasAP {
					nw, werr = pcAP.WriteToAddrPort(pkt, dst)
				} else {
					nw, werr = conn.WriteTo(pkt, dstAddr)
				}
				if werr != nil || nw != len(pkt) {
					if werr == nil {
						werr = io.ErrShortWrite
					}
					guard.detach()
					_ = conn.Close()
					return udpRaceWin{}, false, werr, false
				}
			}

			readSize := udpRaceFirstReadBufSize
			firstBuf := pool.GetBuffer(readSize)
			var (
				n    int
				from netip.AddrPort
				rerr error
			)
			for {
				if hasAP {
					n, from, rerr = pcAP.ReadFromAddrPort(firstBuf)
				} else {
					var addr net.Addr
					n, addr, rerr = conn.ReadFrom(firstBuf)
					from = ToAddrPort(addr)
				}
				if rerr != nil {
					var dropped *netproxy.ErrDatagramDropped
					if errors.As(rerr, &dropped) && !won.Load() && raceCtx.Err() == nil {
						if errors.Is(rerr, io.ErrShortBuffer) && readSize < udpMaxReadSize {
							pool.PutBuffer(firstBuf)
							readSize = udpReadSizeAfterDrop(readSize)
							firstBuf = pool.GetBuffer(readSize)
						}
						continue
					}
				}
				break
			}
			// Detach the cancellation guard BEFORE claiming victory. If detach
			// returns false, cancellation already closed/deadlined conn, so
			// this PacketConn must be discarded.
			if !guard.detach() {
				pool.PutBuffer(firstBuf)
				_ = conn.Close()
				return udpRaceWin{}, false, context.Canceled, false
			}
			if n == 0 || rerr != nil {
				pool.PutBuffer(firstBuf)
				_ = conn.Close()
				if rerr == nil {
					rerr = io.ErrUnexpectedEOF
				}
				return udpRaceWin{}, false, rerr, false
			}

			_ = conn.SetDeadline(time.Time{})
			return udpRaceWin{
				dialer:    d,
				conn:      conn,
				firstBuf:  firstBuf,
				firstN:    n,
				firstFrom: from,
				rtt:       time.Duration(relayMonotonicNano() - tWrite),
			}, true, nil, false
		},
		discardUDPRaceWin,
	)
}
