/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

// Package fastlog provides a zero-allocation logger for high-frequency
// Info-level events (DNS requests, TCP/UDP connections). It formats lines
// directly with pooled buffers and append-based encoding while sharing the
// unified write mutex, output writer, level gate, and timestamp cache from
// pkg/logger.
package fastlog

import (
	"io"
	"sync"
	"sync/atomic"

	"github.com/daeuniverse/dae/pkg/logger"
)

// override lets standalone callers/tests redirect fastlog to a dedicated
// output without mutating logger.StandardLogger(). In production, override is
// nil and fastlog writes directly through logger.StandardLogger().
var override atomic.Pointer[logger.Logger]

// logBufPool holds per-P reusable 512B formatting arrays so high-frequency
// info logging avoids outbound/pool's global classPool mutex contention.
var logBufPool = sync.Pool{
	New: func() any {
		return new([512]byte)
	},
}

// Configure redirects fastlog to out (wrapped in ByteValidator).
// Passing nil clears the override so fastlog follows logger.StandardLogger().
func Configure(out io.Writer) {
	if out == nil {
		override.Store(nil)
		return
	}
	if _, ok := out.(*logger.ByteValidator); !ok {
		out = &logger.ByteValidator{W: out}
	}
	l := logger.New()
	l.SetOutput(out)
	l.SetTimestampFormat("Jan 02 15:04:05")
	l.SetFastLogEnabled(true)
	override.Store(l)
}

// enabledTarget loads the active fastlog target once and returns it only if
// Info-level logging is enabled on that target.
func enabledTarget() *logger.Logger {
	if l := override.Load(); l != nil {
		if l.IsLevelEnabled(logger.InfoLevel) {
			return l
		}
		return nil
	}
	std := logger.StandardLogger()
	if std.FastLogEnabled() && std.IsLevelEnabled(logger.InfoLevel) {
		return std
	}
	return nil
}

// Enabled reports whether a Log* call would emit anything on the active target.
func Enabled() bool {
	return enabledTarget() != nil
}
