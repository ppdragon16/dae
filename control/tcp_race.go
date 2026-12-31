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
	"sync"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/dae/component/sniffing"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/pool"
)

const (
	// defaultRaceReadTimeout bounds how long handleConn waits for the client's
	// TLS ClientHello when sniffing_timeout is 0.
	defaultRaceReadTimeout = 200 * time.Millisecond

	// raceFirstReadBufSize is the pooled buffer size used to capture the
	// upstream server's first response chunk (typically TLS ServerHello +
	// certificates) during racing.
	raceFirstReadBufSize = 4096
)

// prefixConn replays an already-read byte prefix before delegating to the
// underlying net.Conn, preserving netproxy.CloseWriter when supported.
type prefixConn struct {
	net.Conn
	mu      sync.Mutex
	prefix  []byte
	off     int
	drained atomic.Bool
}

type prefixConnCloseWriter struct {
	prefixConn
}

func (c *prefixConnCloseWriter) CloseWrite() error {
	return c.Conn.(netproxy.CloseWriter).CloseWrite()
}

func newPrefixConn(conn net.Conn, prefix []byte) net.Conn {
	if len(prefix) == 0 {
		return conn
	}
	if _, ok := conn.(netproxy.CloseWriter); ok {
		return &prefixConnCloseWriter{
			prefixConn: prefixConn{
				Conn:   conn,
				prefix: prefix,
			},
		}
	}
	return &prefixConn{
		Conn:   conn,
		prefix: prefix,
	}
}

func (c *prefixConn) Read(p []byte) (int, error) {
	if c.drained.Load() {
		return c.Conn.Read(p)
	}
	c.mu.Lock()
	if c.off < len(c.prefix) {
		n := copy(p, c.prefix[c.off:])
		c.off += n
		if c.off >= len(c.prefix) {
			c.prefix = nil
			c.off = 0
			c.drained.Store(true)
		}
		c.mu.Unlock()
		return n, nil
	}
	c.drained.Store(true)
	c.mu.Unlock()
	return c.Conn.Read(p)
}

// eofReadConn wraps a net.Conn whose Read immediately returns io.EOF (used
// when the winning race Read already observed EOF alongside the first chunk),
// while keeping Write, Close, and CloseWrite intact for RelayTCP half-close.
type eofReadConn struct {
	net.Conn
}

type eofReadConnCloseWriter struct {
	eofReadConn
}

func (c *eofReadConnCloseWriter) CloseWrite() error {
	return c.Conn.(netproxy.CloseWriter).CloseWrite()
}

func newEOFReadConn(conn net.Conn) net.Conn {
	if _, ok := conn.(netproxy.CloseWriter); ok {
		return &eofReadConnCloseWriter{eofReadConn: eofReadConn{Conn: conn}}
	}
	return &eofReadConn{Conn: conn}
}

func (c *eofReadConn) Read([]byte) (int, error) {
	return 0, io.EOF
}

// readRaceClientHello reads from conn until either:
//   - a complete, pure TLS ClientHello is assembled (isClientHello=true, hello non-nil),
//   - the stream is confirmed non-TLS / TLS 1.3 0-RTT / oversized / timed out
//     (isClientHello=false; any bytes already read are returned in prefix so
//     the caller can wrap conn with newPrefixConn and fall back losslessly), or
//   - the client closed or reset before sending any bytes (clientClosed=true).
func readRaceClientHello(conn net.Conn, timeout time.Duration, alreadyTimedOut bool) (hello []byte, prefix []byte, isClientHello bool, clientClosed bool) {
	if alreadyTimedOut {
		return nil, nil, false, false
	}
	if timeout <= 0 {
		timeout = defaultRaceReadTimeout
	}
	chunk := pool.GetBuffer(2048)
	defer pool.PutBuffer(chunk)

	type bufferedSniffConn interface {
		HasBufferedSniffData() bool
	}
	bsc, hasBufferedCheck := conn.(bufferedSniffConn)
	deadlineArmed := false
	armDeadline := func() {
		if !deadlineArmed {
			deadlineArmed = true
			_ = conn.SetReadDeadline(time.Now().Add(timeout))
		}
	}
	defer func() {
		if deadlineArmed {
			_ = conn.SetReadDeadline(time.Time{})
		}
	}()

	var buf []byte
	for {
		rem := sniffing.TlsRaceMaxBufferedSize - len(buf)
		if rem <= 0 {
			return nil, buf, false, false
		}
		if !hasBufferedCheck || !bsc.HasBufferedSniffData() {
			armDeadline()
		}
		readCap := min(len(chunk), rem)
		n, rerr := conn.Read(chunk[:readCap])
		if n > 0 {
			buf = append(buf, chunk[:n]...)
			complete, maybeMore := sniffing.IsCompleteTlsClientHello(buf)
			if complete {
				return buf, nil, true, false
			}
			if !maybeMore {
				return nil, buf, false, false
			}
		}
		if rerr != nil {
			if isNetErr, _, isTimeout, _ := GetNetErrorInfo(rerr); isNetErr && !isTimeout {
				// Client connection reset/aborted (even after partial bytes):
				// no reason to dial upstream for a dead client socket.
				return nil, nil, false, true
			}
			if len(buf) == 0 && errors.Is(rerr, io.EOF) {
				return nil, nil, false, true
			}
			return nil, buf, false, false
		}
		if n == 0 {
			return nil, buf, false, false
		}
	}
}

type tlsRaceWin struct {
	dialer   *dialer.Dialer
	conn     net.Conn
	firstBuf []byte
	firstN   int
	firstEOF bool
	rtt      time.Duration
}

func discardTLSRaceWin(win tlsRaceWin) {
	pool.PutBuffer(win.firstBuf)
	_ = win.conn.Close()
}

// dialAndRaceTLS dials candidates[0] (primary) at t=0 and launches each backup
// candidates[i] (i >= 1) independently at candidates[i].Delay relative to t=0
// (or immediately at 0ms when Delay <= 0 or primary fails early), replaying
// clientHello and picking the first candidate to return a valid TLS response
// chunk.
func dialAndRaceTLS(
	parentCtx context.Context,
	candidates []outbound.RaceCandidate,
	dialTarget string,
	clientHello []byte,
) (tlsRaceWin, error) {
	return raceDial(parentCtx, candidates,
		func(idx int, d *dialer.Dialer, raceCtx context.Context, raceDeadline time.Time, won *atomic.Bool, guard *raceConnGuard) (tlsRaceWin, bool, error, bool) {
			conn, err := d.DialContext(raceCtx, "tcp", dialTarget)
			if err != nil {
				return tlsRaceWin{}, false, err, shouldReportPrimaryDialErr(idx, d, "race_tag candidate DialContext failed", err, won, raceCtx)
			}
			if won.Load() || raceCtx.Err() != nil {
				_ = conn.Close()
				return tlsRaceWin{}, false, context.Canceled, false
			}

			// Interrupt a blocked Write or Read immediately if another
			// candidate wins or the outer context cancels.
			if !guard.attach(conn) {
				_ = conn.Close()
				return tlsRaceWin{}, false, context.Canceled, false
			}
			if !raceDeadline.IsZero() {
				_ = conn.SetDeadline(raceDeadline)
			}

			tWrite := relayMonotonicNano()
			if nw, err := conn.Write(clientHello); err != nil || nw != len(clientHello) {
				if err == nil {
					err = io.ErrShortWrite
				}
				guard.detach()
				_ = conn.Close()
				return tlsRaceWin{}, false, err, false
			}

			firstBuf := pool.GetBuffer(raceFirstReadBufSize)
			n, rerr := conn.Read(firstBuf)
			// Detach the cancellation guard BEFORE claiming victory. If detach
			// returns false, cancellation already closed/deadlined conn, so
			// this connection must be discarded.
			if !guard.detach() {
				pool.PutBuffer(firstBuf)
				_ = conn.Close()
				return tlsRaceWin{}, false, context.Canceled, false
			}
			if n == 0 || (rerr != nil && !errors.Is(rerr, io.EOF)) {
				pool.PutBuffer(firstBuf)
				_ = conn.Close()
				if rerr == nil {
					rerr = io.ErrUnexpectedEOF
				}
				return tlsRaceWin{}, false, rerr, false
			}

			_ = conn.SetDeadline(time.Time{})
			return tlsRaceWin{
				dialer:   d,
				conn:     conn,
				firstBuf: firstBuf,
				firstN:   n,
				firstEOF: errors.Is(rerr, io.EOF),
				rtt:      time.Duration(relayMonotonicNano() - tWrite),
			}, true, nil, false
		},
		discardTLSRaceWin,
	)
}
