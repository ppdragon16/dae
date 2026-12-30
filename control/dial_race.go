/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"context"
	"errors"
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

// raceDelayTimer drives single-timer multi-deadline scheduling over a dueAt
// slice where a non-zero entry marks an unlaunched delayed backup and
// launching clears dueAt[i] to zero.
type raceDelayTimer struct {
	timer        *time.Timer
	ch           <-chan time.Time
	nextDeadline time.Time
}

func (t *raceDelayTimer) stop() {
	if t.timer != nil {
		t.timer.Stop()
	}
	t.ch = nil
}

func (t *raceDelayTimer) arm(now time.Time, dueAt []time.Time, start int) {
	var minDue time.Time
	for i := start; i < len(dueAt); i++ {
		if !dueAt[i].IsZero() && (minDue.IsZero() || dueAt[i].Before(minDue)) {
			minDue = dueAt[i]
		}
	}
	if minDue.IsZero() {
		t.stop()
		return
	}
	t.nextDeadline = minDue
	wait := max(0, minDue.Sub(now))
	if t.timer == nil {
		t.timer = time.NewTimer(wait)
	} else {
		t.timer.Reset(wait)
	}
	t.ch = t.timer.C
}

func (t *raceDelayTimer) fire(dueAt []time.Time, start int, launch func(int)) {
	t.ch = nil
	now := time.Now()
	cutoff := t.nextDeadline
	if now.After(cutoff) {
		cutoff = now
	}
	for i := start; i < len(dueAt); i++ {
		if !dueAt[i].IsZero() && !dueAt[i].After(cutoff) {
			launch(i)
		}
	}
	t.arm(now, dueAt, start)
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
// probe must stop any per-candidate cancellation hook before returning ok=true.
// discard is invoked to release any winning result that cannot be returned
// (e.g. lost the CAS or parentCtx cancelled).
func raceDial[W any](
	parentCtx context.Context,
	candidates []outbound.RaceCandidate,
	probe func(idx int, d *dialer.Dialer, candCtx context.Context, raceDeadline time.Time, won *atomic.Bool) (win W, ok bool, err error, reportUnavailable bool),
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
		candCancelsBuf [maxRaceCandidates]context.CancelFunc
		dueAtBuf       [maxRaceCandidates]time.Time
		candCancels    []context.CancelFunc
		dueAt          []time.Time
	)
	if len(candidates) <= maxRaceCandidates {
		candCancels = candCancelsBuf[:len(candidates)]
		dueAt = dueAtBuf[:len(candidates)]
	} else {
		candCancels = make([]context.CancelFunc, len(candidates))
		dueAt = make([]time.Time, len(candidates))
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
	winCh := make(chan raceWinSlot[W], 1)
	errCh := make(chan raceAttemptFail, len(candidates))

	launch := func(idx int) {
		dueAt[idx] = time.Time{}
		d := candidates[idx].Dialer
		candCtx, cancel := context.WithCancel(raceCtx)
		candCancels[idx] = cancel
		go func() {
			if won.Load() || candCtx.Err() != nil {
				errCh <- raceAttemptFail{idx: idx, err: context.Canceled}
				return
			}
			win, ok, err, reportUnavail := probe(idx, d, candCtx, raceDeadline, &won)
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

	var delayTimer raceDelayTimer
	defer delayTimer.stop()
	launchAllRemaining := func() {
		delayTimer.stop()
		for i := 1; i < len(candidates); i++ {
			if !dueAt[i].IsZero() {
				launch(i)
			}
		}
	}

	launch(0)
	var initNow time.Time
	for i := 1; i < len(candidates); i++ {
		d := candidates[i].Delay
		if d <= 0 {
			launch(i)
			continue
		}
		if initNow.IsZero() {
			initNow = time.Now()
		}
		dueAt[i] = initNow.Add(d)
	}
	if !initNow.IsZero() {
		delayTimer.arm(initNow, dueAt, 1)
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
			delayTimer.fire(dueAt, 1, launch)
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
