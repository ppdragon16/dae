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

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/dae/component/sniffing"
	log "github.com/daeuniverse/dae/pkg/logger"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/pool"
)

const (
	// maxRaceCandidates caps concurrent dialers participating in one race_tag
	// TCP handshake race so a broad filter cannot amplify connection load
	// unboundedly on a router.
	maxRaceCandidates = 3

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
	mu     sync.Mutex
	prefix []byte
	off    int
}

type prefixConnCloseWriter struct {
	*prefixConn
}

func (c *prefixConnCloseWriter) CloseWrite() error {
	return c.Conn.(netproxy.CloseWriter).CloseWrite()
}

func newPrefixConn(conn net.Conn, prefix []byte) net.Conn {
	if len(prefix) == 0 {
		return conn
	}
	pc := &prefixConn{
		Conn:   conn,
		prefix: prefix,
	}
	if _, ok := conn.(netproxy.CloseWriter); ok {
		return &prefixConnCloseWriter{prefixConn: pc}
	}
	return pc
}

func (c *prefixConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	if c.off < len(c.prefix) {
		n := copy(p, c.prefix[c.off:])
		c.off += n
		if c.off >= len(c.prefix) {
			c.prefix = nil
			c.off = 0
		}
		c.mu.Unlock()
		return n, nil
	}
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
	*eofReadConn
}

func (c *eofReadConnCloseWriter) CloseWrite() error {
	return c.Conn.(netproxy.CloseWriter).CloseWrite()
}

func newEOFReadConn(conn net.Conn) net.Conn {
	ec := &eofReadConn{Conn: conn}
	if _, ok := conn.(netproxy.CloseWriter); ok {
		return &eofReadConnCloseWriter{eofReadConn: ec}
	}
	return ec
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
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	defer func() {
		_ = conn.SetReadDeadline(time.Time{})
	}()

	chunk := pool.GetBuffer(2048)
	defer pool.PutBuffer(chunk)

	var buf []byte
	for {
		rem := sniffing.TlsRaceMaxBufferedSize - len(buf)
		if rem <= 0 {
			return nil, buf, false, false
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
	idx      int
	dialer   *dialer.Dialer
	conn     net.Conn
	firstBuf []byte
	firstN   int
	firstEOF bool
	rtt      time.Duration
}

type tlsRaceFail struct {
	idx               int
	err               error
	reportUnavailable bool
}

// dialAndRaceTLS dials candidates in strict rank order with per-hop cascading
// stagger delays: candidate #1 launches at t=0, waits candidates[0].Delay
// before launching #2, then waits candidates[1].Delay before launching #3
// (the last candidate's Delay is ignored). A delay <= 0 launches the successor
// immediately in the same wave; early failure of the pending candidate
// launches its successor immediately at 0ms. All losing candidates are
// immediately cancelled and closed without charging ErrorCount or
// ReportUnavailable.
func dialAndRaceTLS(
	parentCtx context.Context,
	candidates []outbound.RaceCandidate,
	dialTarget string,
	clientHello []byte,
) (*tlsRaceWin, error) {
	if len(candidates) == 0 {
		return nil, errors.New("no race candidates")
	}
	raceCtx, raceCancel := context.WithTimeout(parentCtx, consts.DefaultDialTimeout)
	defer raceCancel()

	candCtxs := make([]context.Context, len(candidates))
	candCancels := make([]context.CancelFunc, len(candidates))
	for i := range candidates {
		candCtxs[i], candCancels[i] = context.WithCancel(raceCtx)
	}
	cancelOthers := func(winIdx int) {
		for i, cancel := range candCancels {
			if i != winIdx && cancel != nil {
				cancel()
			}
		}
	}
	cancelAll := func() {
		for _, cancel := range candCancels {
			if cancel != nil {
				cancel()
			}
		}
	}

	var won atomic.Bool
	winCh := make(chan *tlsRaceWin, 1)
	errCh := make(chan tlsRaceFail, len(candidates))

	launch := func(idx int, d *dialer.Dialer) {
		candCtx := candCtxs[idx]
		go func() {
			if won.Load() || candCtx.Err() != nil {
				errCh <- tlsRaceFail{idx: idx, err: context.Canceled}
				return
			}
			conn, err := d.DialContext(candCtx, "tcp", dialTarget)
			if err != nil {
				// Defer ReportUnavailable to the coordinator so primary is not
				// double-reported if the whole race fails, and backups/cancelled
				// losers are never charged.
				reportUnavail := false
				if !won.Load() && candCtx.Err() == nil {
					if idx == 0 {
						if isNetErr, isClosed, isTimeout, _ := GetNetErrorInfo(err); isNetErr && !isClosed && !isTimeout && d.NeedAliveState() {
							reportUnavail = true
						}
					}
					if log.IsLevelEnabled(log.DebugLevel) {
						log.WithStr("dialer", d.Name).WithError(err).Debug("race_tag candidate dial failed")
					}
				}
				errCh <- tlsRaceFail{idx: idx, err: err, reportUnavailable: reportUnavail}
				return
			}

			if won.Load() || candCtx.Err() != nil {
				_ = conn.Close()
				errCh <- tlsRaceFail{idx: idx, err: context.Canceled}
				return
			}

			// Interrupt a blocked Write or Read immediately if another
			// candidate wins or the outer context cancels.
			stopCancel := context.AfterFunc(candCtx, func() {
				_ = conn.SetDeadline(time.Now())
				_ = conn.Close()
			})
			if dl, ok := raceCtx.Deadline(); ok {
				_ = conn.SetDeadline(dl)
			}

			tWrite := relayMonotonicNano()
			if nw, err := conn.Write(clientHello); err != nil || nw != len(clientHello) {
				if err == nil {
					err = io.ErrShortWrite
				}
				stopCancel()
				_ = conn.Close()
				errCh <- tlsRaceFail{idx: idx, err: err}
				return
			}

			firstBuf := pool.GetBuffer(raceFirstReadBufSize)
			n, rerr := conn.Read(firstBuf)
			// Stop the cancellation hook BEFORE claiming victory. If
			// stopCancel returns false, cancellation already fired and
			// closed/deadlined conn, so this connection must be discarded.
			if !stopCancel() {
				pool.PutBuffer(firstBuf)
				_ = conn.Close()
				errCh <- tlsRaceFail{idx: idx, err: context.Canceled}
				return
			}
			if n == 0 || (rerr != nil && !errors.Is(rerr, io.EOF)) {
				pool.PutBuffer(firstBuf)
				_ = conn.Close()
				if rerr == nil {
					rerr = io.ErrUnexpectedEOF
				}
				errCh <- tlsRaceFail{idx: idx, err: rerr}
				return
			}

			_ = conn.SetDeadline(time.Time{})
			if won.CompareAndSwap(false, true) {
				winCh <- &tlsRaceWin{
					idx:      idx,
					dialer:   d,
					conn:     conn,
					firstBuf: firstBuf,
					firstN:   n,
					firstEOF: errors.Is(rerr, io.EOF),
					rtt:      time.Duration(relayMonotonicNano() - tWrite),
				}
				return
			}
			pool.PutBuffer(firstBuf)
			_ = conn.Close()
			errCh <- tlsRaceFail{idx: idx, err: context.Canceled}
		}()
	}

	var (
		failed             int
		primaryErr         error
		primaryNeedsReport bool
	)
	recordFail := func(f tlsRaceFail) {
		failed++
		if f.idx == 0 {
			primaryErr = f.err
			if f.reportUnavailable {
				primaryNeedsReport = true
			}
		}
	}
	finishWin := func(win *tlsRaceWin) (*tlsRaceWin, error) {
		cancelOthers(win.idx)
		// If primary genuinely failed on DialContext while a backup rescued
		// this connection, handleConn will not call reportRelayOrDialError for
		// primary — notify primary's health check once here.
		if win.idx != 0 && primaryNeedsReport {
			candidates[0].Dialer.ReportUnavailable()
		}
		return win, nil
	}

	onRaceDone := func() (*tlsRaceWin, error) {
		cancelAll()
		if won.Swap(true) {
			// A candidate already won the CAS and sent (or is about to send)
			// its result on winCh. Always drain it to avoid leaking conn/buf.
			win := <-winCh
			if parentCtx.Err() == nil {
				return finishWin(win)
			}
			pool.PutBuffer(win.firstBuf)
			_ = win.conn.Close()
		}
		// Never attribute a backup's error to primary: if primary itself did
		// not fail before the deadline, report raceCtx.Err().
		if primaryErr != nil {
			return nil, primaryErr
		}
		return nil, raceCtx.Err()
	}

	nextIdx := 0
	var (
		timer   *time.Timer
		timerCh <-chan time.Time
	)
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	launchWave := func() {
		for nextIdx < len(candidates) {
			idx := nextIdx
			nextIdx++
			launch(idx, candidates[idx].Dialer)
			if nextIdx >= len(candidates) {
				if timer != nil {
					timer.Stop()
				}
				timerCh = nil
				return
			}
			if d := candidates[idx].Delay; d > 0 {
				if timer == nil {
					timer = time.NewTimer(d)
				} else {
					if !timer.Stop() {
						select {
						case <-timer.C:
						default:
						}
					}
					timer.Reset(d)
				}
				timerCh = timer.C
				return
			}
		}
	}

	launchWave()
	for failed < len(candidates) {
		select {
		case win := <-winCh:
			return finishWin(win)
		case f := <-errCh:
			recordFail(f)
			// If the candidate whose stagger timer is currently pending failed,
			// launch the next candidate immediately at 0ms without disturbing
			// an already-launched successor's own grace window.
			if !won.Load() && nextIdx < len(candidates) && f.idx == nextIdx-1 {
				launchWave()
			}
		case <-timerCh:
			timerCh = nil
			if !won.Load() {
				launchWave()
			}
		case <-raceCtx.Done():
			return onRaceDone()
		}
	}

	cancelAll()
	if primaryErr != nil {
		return nil, primaryErr
	}
	return nil, errors.New("all race candidates failed")
}
