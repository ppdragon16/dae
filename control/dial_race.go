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

// raceDial executes probe on candidates[0] (primary) at t=0 and launches all
// remaining backups concurrently after delay (or immediately at 0ms when
// delay <= 0 or primary fails early). Backups' own race_delay values are
// ignored. All losing candidates are immediately cancelled without charging
// ErrorCount or ReportUnavailable; if primary genuinely failed its dial while a
// backup rescued the flow, primary's health check is notified once.
//
// probe must stop any per-candidate cancellation hook before returning ok=true.
// discard is invoked to release any winning result that cannot be returned
// (e.g. lost the CAS or parentCtx cancelled).
func raceDial[W any](
	parentCtx context.Context,
	candidates []*dialer.Dialer,
	delay time.Duration,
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

	var candCancelsBuf [maxRaceCandidates]context.CancelFunc
	var candCancels []context.CancelFunc
	if len(candidates) <= len(candCancelsBuf) {
		candCancels = candCancelsBuf[:len(candidates)]
	} else {
		candCancels = make([]context.CancelFunc, len(candidates))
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

	launch := func(idx int, d *dialer.Dialer) {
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
			candidates[0].ReportUnavailable()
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

	var (
		timer           *time.Timer
		timerCh         <-chan time.Time
		backupsLaunched bool
	)
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	launchBackups := func() {
		if backupsLaunched {
			return
		}
		backupsLaunched = true
		if timer != nil {
			timer.Stop()
		}
		timerCh = nil
		for i := 1; i < len(candidates); i++ {
			launch(i, candidates[i])
		}
	}

	launch(0, candidates[0])
	if delay <= 0 || len(candidates) <= 1 {
		launchBackups()
	} else {
		timer = time.NewTimer(delay)
		timerCh = timer.C
	}
	for failed < len(candidates) {
		select {
		case slot := <-winCh:
			return finishWin(slot)
		case f := <-errCh:
			recordFail(f)
			if f.idx == 0 && !backupsLaunched && !won.Load() {
				launchBackups()
			}
		case <-timerCh:
			timerCh = nil
			if !backupsLaunched && !won.Load() {
				launchBackups()
			}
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
