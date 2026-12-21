// SPDX-License-Identifier: AGPL-3.0-only

package common

import (
	"math"
	"os"
	"path"
	"path/filepath"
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
	if m := readCgroupMemoryLimit("/proc/self/cgroup", "/sys/fs/cgroup"); m > 0 && m < lim {
		lim = m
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

// readCgroupMemoryLimit parses procCgroupPath (/proc/self/cgroup) for both
// cgroup v2 (0::<relpath>) and cgroup v1 (<id>:...memory...:<relpath>) entries,
// walking ancestor memory limit files up to cgroupRoot and returning the
// tightest positive limit. Direct cgroupRoot v2/v1 files are also checked as
// fallbacks.
func readCgroupMemoryLimit(procCgroupPath, cgroupRoot string) int64 {
	lim := int64(math.MaxInt64)
	update := func(m int64) {
		if m > 0 && m < lim {
			lim = m
		}
	}
	if data, err := os.ReadFile(procCgroupPath); err == nil {
		for line := range strings.SplitSeq(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			parts := strings.SplitN(line, ":", 3)
			if len(parts) != 3 {
				continue
			}
			id, controllers, relPath := parts[0], parts[1], parts[2]
			if id == "0" && controllers == "" {
				update(walkCgroupMemoryLimit(cgroupRoot, relPath, "memory.max"))
			} else if hasCgroupController(controllers, "memory") {
				update(walkCgroupMemoryLimit(filepath.Join(cgroupRoot, "memory"), relPath, "memory.limit_in_bytes"))
			}
		}
	}
	update(readMemoryLimitFile(filepath.Join(cgroupRoot, "memory.max")))
	update(readMemoryLimitFile(filepath.Join(cgroupRoot, "memory", "memory.limit_in_bytes")))
	if lim == math.MaxInt64 {
		return 0
	}
	return lim
}

func hasCgroupController(controllers, name string) bool {
	for c := range strings.SplitSeq(controllers, ",") {
		if c == name {
			return true
		}
	}
	return false
}

// walkCgroupMemoryLimit reads fileName in root/relPath and every ancestor up
// to root (inclusive), returning the tightest positive limit or 0 if none.
func walkCgroupMemoryLimit(root, relPath, fileName string) int64 {
	lim := int64(math.MaxInt64)
	clean := strings.TrimPrefix(path.Clean("/"+strings.TrimSpace(relPath)), "/")
	for {
		dir := root
		if clean != "" {
			dir = filepath.Join(root, filepath.FromSlash(clean))
		}
		if m := readMemoryLimitFile(filepath.Join(dir, fileName)); m > 0 && m < lim {
			lim = m
		}
		if clean == "" {
			break
		}
		if idx := strings.LastIndexByte(clean, '/'); idx >= 0 {
			clean = clean[:idx]
		} else {
			clean = ""
		}
	}
	if lim == math.MaxInt64 {
		return 0
	}
	return lim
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
