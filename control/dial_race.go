/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	log "github.com/daeuniverse/dae/pkg/logger"
)

const (
	// maxRaceCandidates caps concurrent dialers participating in one race_tag
	// handshake race so a broad filter cannot amplify connection load
	// unboundedly on a router.
	maxRaceCandidates = 3
)

type raceAttemptFail struct {
	idx               int
	err               error
	reportUnavailable bool
}

type raceWinSlot[W any] struct {
	idx int
	val W
}

// shouldReportPrimaryDialErr classifies a candidate's dial error under the
// race_tag health-check policy: backups and cancelled losers are never charged,
// and only a genuine non-timeout/non-closed network error on primary (idx == 0)
// qualifies for deferred ReportUnavailable.
func shouldReportPrimaryDialErr(idx int, d *dialer.Dialer, failMsg string, err error, won *atomic.Bool, candCtx context.Context) bool {
	if won.Load() || candCtx.Err() != nil {
		return false
	}
	reportUnavail := false
	if idx == 0 {
		if isNetErr, isClosed, isTimeout, _ := GetNetErrorInfo(err); isNetErr && !isClosed && !isTimeout && d.NeedAliveState() {
			reportUnavail = true
		}
	}
	if log.IsLevelEnabled(log.DebugLevel) {
		log.WithStr("dialer", d.Name).WithError(err).Debug(failMsg)
	}
	return reportUnavail
}

// deadlineCloser is implemented by net.Conn and net.PacketConn so raceDial
// can interrupt blocked I/O on losing candidates without context.AfterFunc.
type deadlineCloser interface {
	SetDeadline(time.Time) error
	Close() error
}

// raceConnGuard coordinates cancellation of a single racing candidate's active
// connection without allocating a per-candidate context.WithCancel or
// context.AfterFunc closure.
type raceConnGuard struct {
	mu        sync.Mutex
	cancelled bool
	conn      deadlineCloser
}

func (g *raceConnGuard) attach(c deadlineCloser) bool {
	g.mu.Lock()
	if g.cancelled {
		g.mu.Unlock()
		return false
	}
	g.conn = c
	g.mu.Unlock()
	return true
}

func (g *raceConnGuard) detach() bool {
	g.mu.Lock()
	if g.cancelled {
		g.mu.Unlock()
		return false
	}
	g.conn = nil
	g.mu.Unlock()
	return true
}

func (g *raceConnGuard) cancel() {
	g.mu.Lock()
	g.cancelled = true
	c := g.conn
	g.conn = nil
	g.mu.Unlock()
	if c != nil {
		// Unblock any concurrent Read/Write asynchronously so finishWin never
		// stalls on a slow underlying Close().
		go func() {
			_ = c.SetDeadline(time.Now())
			_ = c.Close()
		}()
	}
}

var raceMonoEpoch = time.Now()

// raceMonoNano returns a strictly positive monotonic timestamp in nanoseconds
// so 0 cleanly serves as the unset sentinel in raceDelayTimer.dueAt.
func raceMonoNano() int64 {
	return time.Since(raceMonoEpoch).Nanoseconds() + 1
}

var raceDelayTimerPool = sync.Pool{
	New: func() any {
		t := time.NewTimer(time.Hour)
		t.Stop()
		return t
	},
}

// raceDelayTimer drives single-timer multi-deadline scheduling over an inline
// monotonic int64 dueAt array (with slice fallback for >8 candidates), where 0
// marks an inactive or already-launched candidate.
type raceDelayTimer struct {
	dueAtBuf     [8]int64
	dueAt        []int64
	timer        *time.Timer
	ch           <-chan time.Time
	nextDeadline int64
}

func (t *raceDelayTimer) init(n int) {
	if n <= len(t.dueAtBuf) {
		t.dueAt = t.dueAtBuf[:n]
	} else {
		t.dueAt = make([]int64, n)
	}
}

func (t *raceDelayTimer) schedule(idx int, nowNs int64, delay time.Duration) {
	due := nowNs + delay.Nanoseconds()
	if due <= 0 {
		due = 1
	}
	t.dueAt[idx] = due
}

func (t *raceDelayTimer) clear(idx int) {
	t.dueAt[idx] = 0
}

func (t *raceDelayTimer) hasPending(idx int) bool {
	return t.dueAt[idx] > 0
}

func (t *raceDelayTimer) stop() {
	if t.timer != nil {
		if !t.timer.Stop() {
			select {
			case <-t.timer.C:
			default:
			}
		}
		raceDelayTimerPool.Put(t.timer)
		t.timer = nil
	}
	t.ch = nil
}

func (t *raceDelayTimer) arm(nowNs int64, start int) {
	var minDue int64
	for i := start; i < len(t.dueAt); i++ {
		if d := t.dueAt[i]; d > 0 && (minDue == 0 || d < minDue) {
			minDue = d
		}
	}
	if minDue == 0 {
		t.stop()
		return
	}
	t.nextDeadline = minDue
	wait := time.Duration(max(int64(0), minDue-nowNs))
	if t.timer == nil {
		t.timer = raceDelayTimerPool.Get().(*time.Timer)
	} else if !t.timer.Stop() {
		select {
		case <-t.timer.C:
		default:
		}
	}
	t.timer.Reset(wait)
	t.ch = t.timer.C
}

func (t *raceDelayTimer) fire(start int, launch func(int)) {
	t.ch = nil
	nowNs := raceMonoNano()
	cutoff := t.nextDeadline
	if nowNs > cutoff {
		cutoff = nowNs
	}
	for i := start; i < len(t.dueAt); i++ {
		if d := t.dueAt[i]; d > 0 && d <= cutoff {
			launch(i)
		}
	}
	t.arm(nowNs, start)
}

// raceDial executes probe on candidates[0] (primary) at t=0 and schedules
// each backup candidates[i] (i >= 1) independently at t=candidates[i].Delay
// relative to t=0 (non-cumulative; Delay <= 0 launches immediately at t=0
// alongside primary). Primary's own Delay is ignored. All losing candidates
// are immediately cancelled without charging ErrorCount or ReportUnavailable;
// if primary genuinely failed its dial while a backup rescued the flow,
// primary's health check is notified once, and an early primary failure
// launches all unlaunched backups immediately at 0ms.
//
// probe must call guard.detach() before returning ok=true.
// discard is invoked to release any winning result that cannot be returned
// (e.g. lost the CAS or parentCtx cancelled).
func raceDial[W any](
	parentCtx context.Context,
	candidates []outbound.RaceCandidate,
	probe func(idx int, d *dialer.Dialer, raceCtx context.Context, raceDeadline time.Time, won *atomic.Bool, guard *raceConnGuard) (win W, ok bool, err error, reportUnavailable bool),
	discard func(W),
) (W, error) {
	var zero W
	if len(candidates) == 0 {
		return zero, errors.New("no race candidates")
	}
	raceCtx, raceCancel := context.WithTimeout(parentCtx, consts.DefaultDialTimeout)
	defer raceCancel()
	raceDeadline, _ := raceCtx.Deadline()

	var (
		guardsBuf [maxRaceCandidates]raceConnGuard
		guards    []raceConnGuard
	)
	if len(candidates) <= maxRaceCandidates {
		guards = guardsBuf[:len(candidates)]
	} else {
		guards = make([]raceConnGuard, len(candidates))
	}
	cancelOthers := func(winIdx int) {
		for i := range guards {
			if i != winIdx {
				guards[i].cancel()
			}
		}
	}
	cancelAll := func() {
		for i := range guards {
			guards[i].cancel()
		}
	}

	var won atomic.Bool
	winCh := make(chan raceWinSlot[W], 1)
	errCh := make(chan raceAttemptFail, len(candidates))

	var delayTimer raceDelayTimer
	delayTimer.init(len(candidates))
	defer delayTimer.stop()

	launch := func(idx int) {
		delayTimer.clear(idx)
		d := candidates[idx].Dialer
		guard := &guards[idx]
		go func() {
			if won.Load() || raceCtx.Err() != nil {
				errCh <- raceAttemptFail{idx: idx, err: context.Canceled}
				return
			}
			win, ok, err, reportUnavail := probe(idx, d, raceCtx, raceDeadline, &won, guard)
			if !ok {
				errCh <- raceAttemptFail{idx: idx, err: err, reportUnavailable: reportUnavail}
				return
			}
			if won.CompareAndSwap(false, true) {
				winCh <- raceWinSlot[W]{idx: idx, val: win}
				return
			}
			discard(win)
			errCh <- raceAttemptFail{idx: idx, err: context.Canceled}
		}()
	}

	var (
		failed             int
		primaryErr         error
		primaryNeedsReport bool
	)
	recordFail := func(f raceAttemptFail) {
		failed++
		if f.idx == 0 {
			primaryErr = f.err
			if f.reportUnavailable {
				primaryNeedsReport = true
			}
		}
	}
	finishWin := func(slot raceWinSlot[W]) (W, error) {
		cancelOthers(slot.idx)
		// Drain any errors already queued in errCh so a select tie between
		// winCh and primary's dial failure cannot drop ReportUnavailable.
		for {
			select {
			case f := <-errCh:
				recordFail(f)
			default:
				goto drained
			}
		}
	drained:
		if slot.idx != 0 && primaryNeedsReport {
			candidates[0].Dialer.ReportUnavailable()
		}
		return slot.val, nil
	}

	onRaceDone := func() (W, error) {
		cancelAll()
		if won.Swap(true) {
			// A candidate already won the CAS and sent (or is about to send)
			// its result on winCh. Always drain it to avoid leaking conn/buf.
			slot := <-winCh
			if parentCtx.Err() == nil {
				return finishWin(slot)
			}
			discard(slot.val)
		}
		// Never attribute a backup's error to primary: if primary itself did
		// not fail before the deadline, report raceCtx.Err().
		if primaryErr != nil {
			return zero, primaryErr
		}
		return zero, raceCtx.Err()
	}

	launchAllRemaining := func() {
		delayTimer.stop()
		for i := 1; i < len(candidates); i++ {
			if delayTimer.hasPending(i) {
				launch(i)
			}
		}
	}

	launch(0)
	var initNowNs int64
	for i := 1; i < len(candidates); i++ {
		d := candidates[i].Delay
		if d <= 0 {
			launch(i)
			continue
		}
		if initNowNs == 0 {
			initNowNs = raceMonoNano()
		}
		delayTimer.schedule(i, initNowNs, d)
	}
	if initNowNs != 0 {
		delayTimer.arm(initNowNs, 1)
	}
	for failed < len(candidates) {
		select {
		case slot := <-winCh:
			return finishWin(slot)
		case f := <-errCh:
			recordFail(f)
			if f.idx == 0 && !won.Load() {
				launchAllRemaining()
			}
		case <-delayTimer.ch:
			if won.Load() {
				delayTimer.stop()
				continue
			}
			delayTimer.fire(1, launch)
		case <-raceCtx.Done():
			return onRaceDone()
		}
	}

	cancelAll()
	if primaryErr != nil {
		return zero, primaryErr
	}
	return zero, errors.New("all race candidates failed")
}
