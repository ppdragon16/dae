/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

// Package fastlog provides a zero-allocation logger for high-frequency
// Info-level events (DNS requests, TCP/UDP connections). It bypasses
// logrus entirely and writes directly to the output using pooled buffers
// and append-based formatting.
package fastlog

import (
	"io"
	"sync"
	"sync/atomic"
	"time"

	log "github.com/sirupsen/logrus"
)

type tsEntry struct {
	unix int64
	buf  [15]byte // len("Jan 02 15:04:05") == 15
}

// Logger is a zero-allocation structured logger for high-frequency events.
// All methods are safe for concurrent use.
type Logger struct {
	mu  sync.Mutex // serializes writes to out
	out io.Writer

	tsCache atomic.Pointer[tsEntry]
	tsMu    sync.Mutex // serializes once-per-second timestamp refresh
}

var std *Logger

// logBufPool holds per-P reusable 512B formatting arrays so high-frequency
// info logging avoids outbound/pool's global classPool mutex contention.
var logBufPool = sync.Pool{
	New: func() any {
		return new([512]byte)
	},
}

// Configure initializes the global fast-log singleton.
// It should be called once during startup from SetLogger.
func Configure(out io.Writer) {
	if _, ok := out.(*ByteValidator); !ok {
		out = &ByteValidator{W: out}
	}
	std = &Logger{out: out}
}

// Enabled reports whether a Log* call would emit anything: the fast logger
// must be configured and the logrus level must admit Info lines. fastlog
// bypasses logrus — it hardcodes level=info into its output — so the level
// gate lives here and inside every Log* function (this same check); callers
// that precompute non-trivial arguments can additionally check Enabled()
// before doing so. The level is read live, so a runtime log_level change
// takes effect immediately.
func Enabled() bool {
	return std != nil && log.IsLevelEnabled(log.InfoLevel)
}

// getTs returns a cached timestamp as []byte.
// time.Time.AppendFormat is called at most once per second.
func (l *Logger) getTs() []byte {
	now := time.Now()
	unix := now.Unix()

	if e := l.tsCache.Load(); e != nil && e.unix == unix {
		return e.buf[:]
	}

	l.tsMu.Lock()
	defer l.tsMu.Unlock()
	// Double-check after acquiring write lock.
	if e := l.tsCache.Load(); e != nil && e.unix == unix {
		return e.buf[:]
	}
	e := &tsEntry{unix: unix}
	now.AppendFormat(e.buf[:0], "Jan 02 15:04:05")
	l.tsCache.Store(e)
	return e.buf[:]
}

// writeBuf writes the buffer to the output. It acquires the write lock
// for serialization and releases it immediately after Write returns.
func (l *Logger) writeBuf(buf []byte) {
	l.mu.Lock()
	l.out.Write(buf)
	l.mu.Unlock()
}
