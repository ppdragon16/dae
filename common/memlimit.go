// SPDX-License-Identifier: AGPL-3.0-only

package common

import (
	"math"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
)

const (
	poolBudgetDivisor = 4
	minPoolBudget     = 8 << 20  // 8 MiB
	maxPoolBudget     = 64 << 20 // 64 MiB

	// quicRingBudgetDivisor scales each quic-go packet-buffer ring (bufferPool
	// and largeBufferPool) relative to the userspace pool budget:
	// userspaceBudget/8 == usableMem/32 per ring (<= 6.25% combined).
	quicRingBudgetDivisor = 8
	minQuicRingBudget     = 1 << 20 // 1 MiB per ring
	maxQuicRingBudget     = 8 << 20 // 8 MiB per ring
)

// UsableMemoryLimit returns the tightest memory limit visible to the process:
// the minimum of GOMEMLIMIT, cgroup v2/v1 limits, and /proc/meminfo MemTotal,
// or 0 if unavailable.
func UsableMemoryLimit() int64 {
	lim := int64(math.MaxInt64)
	if v := debug.SetMemoryLimit(-1); v > 0 && v < lim {
		lim = v
	}
	for _, path := range []string{
		"/sys/fs/cgroup/memory.max",                   // cgroup v2
		"/sys/fs/cgroup/memory/memory.limit_in_bytes", // cgroup v1
	} {
		if m := readMemoryLimitFile(path); m > 0 && m < lim {
			lim = m
		}
	}
	if m := readProcMemTotal(); m > 0 && m < lim {
		lim = m
	}
	if lim == math.MaxInt64 {
		return 0
	}
	return lim
}

// ComputeBufferBudgets computes the retained-byte budgets for outbound/pool
// (shared across all userspace size classes) and each quic-go packet-buffer
// ring (bufferPool and largeBufferPool).
//
// An explicit DAE_BUFFER_BUDGET_MB environment variable overrides the userspace
// budget and proportionally scales the QUIC packet-buffer budget.
func ComputeBufferBudgets() (userspaceBytes int64, quicRingBytes int) {
	if v := os.Getenv("DAE_BUFFER_BUDGET_MB"); v != "" {
		if mb, err := strconv.ParseInt(v, 10, 64); err == nil && mb > 0 {
			u := mb << 20
			return u, quicRingBudgetFromUserspace(u)
		}
	}
	return computeBufferBudgetsForLimit(UsableMemoryLimit())
}

func computeBufferBudgetsForLimit(lim int64) (userspaceBytes int64, quicRingBytes int) {
	if lim <= 0 {
		lim = maxPoolBudget * poolBudgetDivisor
	}
	u := min(max(lim/poolBudgetDivisor, minPoolBudget), maxPoolBudget)
	return u, quicRingBudgetFromUserspace(u)
}

func quicRingBudgetFromUserspace(userspaceBytes int64) int {
	q := userspaceBytes / quicRingBudgetDivisor
	if q < minQuicRingBudget {
		return minQuicRingBudget
	}
	if q > maxQuicRingBudget {
		return maxQuicRingBudget
	}
	return int(q)
}

// readMemoryLimitFile reads a cgroup memory limit file. "max" (v2) and values
// >= 1<<60 ("unlimited" in v1) return 0.
func readMemoryLimitFile(path string) int64 {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	s := strings.TrimSpace(string(data))
	if s == "" || s == "max" {
		return 0
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil || v <= 0 || v >= 1<<60 {
		return 0
	}
	return v
}

// readProcMemTotal returns MemTotal from /proc/meminfo in bytes, or 0 if unavailable.
func readProcMemTotal() int64 {
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0
	}
	for line := range strings.SplitSeq(string(data), "\n") {
		if !strings.HasPrefix(line, "MemTotal:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return 0
		}
		kb, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil || kb <= 0 {
			return 0
		}
		return kb << 10
	}
	return 0
}
