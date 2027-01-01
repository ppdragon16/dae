/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

// Package kernelcheck probes the kernel features dae needs, without a running
// daemon and without leaving state behind. It exists so that "dae does not
// start on my router" turns into one command whose output names the missing
// feature instead of a verifier log.
package kernelcheck

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/features"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	"github.com/daeuniverse/dae/common/consts"
	ebpf_internal "github.com/daeuniverse/dae/pkg/ebpf_internal"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// Status is the outcome of one probe.
type Status string

const (
	StatusPass Status = "pass"
	StatusWarn Status = "warn"
	StatusFail Status = "fail"
	StatusSkip Status = "skip"
)

// Result is one probe's outcome. Required distinguishes a missing feature dae
// cannot run without from one that only costs an optimization.
type Result struct {
	Name     string `json:"name"`
	Status   Status `json:"status"`
	Required bool   `json:"required"`
	Detail   string `json:"detail,omitempty"`
	Hint     string `json:"hint,omitempty"`
}

// Report is the full check, ready for JSON output.
type Report struct {
	Kernel   string   `json:"kernel"`
	Arch     string   `json:"arch"`
	Results  []Result `json:"results"`
	Passed   int      `json:"passed"`
	Warnings int      `json:"warnings"`
	Failed   int      `json:"failed"`
	Skipped  int      `json:"skipped"`
	Ready    bool     `json:"ready"`
}

// Run executes every probe. Probes are ordered from cheap and non-invasive to
// ones that touch the network namespace, so an unprivileged run still reports
// everything it can before the privileged probes fail.
func Run(ctx context.Context) *Report {
	report := &Report{Arch: runtime.GOARCH}
	version, versionErr := ebpf_internal.KernelVersion()
	if versionErr == nil {
		report.Kernel = version.String()
	} else {
		report.Kernel = "unknown"
	}

	add := func(r Result) { report.Results = append(report.Results, r) }

	add(checkKernelVersion(version, versionErr))
	add(checkBTF())
	bpfResult, bpfUsable := checkBPF()
	add(bpfResult)
	add(checkCgroupV2())
	// The remaining probes need bpf(). Reporting seven identical "operation not
	// permitted" lines hides the one line that matters, so they are skipped with
	// the reason instead.
	if bpfUsable {
		add(checkBpfLoop())
		add(checkSkStorageHelper())
		add(checkSockOpsNetnsCookieHelper())
		add(checkMapTypes())
		add(checkProgramHelper())
	} else {
		add(skipped("bpf_loop helper", "blocked: bpf() is not usable"))
		add(skipped("bpf_sk_storage_get helper", "blocked: bpf() is not usable"))
		add(skipped("sock_ops bpf_get_netns_cookie helper", "blocked: bpf() is not usable"))
		add(skipped("map types", "blocked: bpf() is not usable"))
		add(skipped("bpf_get_current_task helper", "blocked: bpf() is not usable"))
	}
	addProbesOverNetns(ctx, bpfUsable, add)

	summarize(report)
	return report
}

// summarize fills the counters and the verdict from the probe results.
func summarize(report *Report) {
	for _, r := range report.Results {
		switch r.Status {
		case StatusPass:
			report.Passed++
		case StatusWarn:
			report.Warnings++
		case StatusFail:
			report.Failed++
		case StatusSkip:
			report.Skipped++
		}
	}
	report.Ready = report.Failed == 0
}

func pass(name string, required bool, detail string) Result {
	return Result{Name: name, Status: StatusPass, Required: required, Detail: detail}
}

func warn(name, detail, hint string) Result {
	return Result{Name: name, Status: StatusWarn, Detail: detail, Hint: hint}
}

func skipped(name, detail string) Result {
	return Result{Name: name, Status: StatusSkip, Detail: detail, Required: true}
}

func fail(name, detail, hint string) Result {
	return Result{Name: name, Status: StatusFail, Required: true, Detail: detail, Hint: hint}
}

// checkKernelVersion mirrors the control plane's own gates: the checksum
// requirement is unconditional, while the timer and sk_assign gates only apply
// when wan_interface or lan_interface is configured. Without a config the
// latter two are reported as a warning instead of a verdict.
func checkKernelVersion(version ebpf_internal.Version, err error) Result {
	if err != nil {
		return fail("kernel version", err.Error(), "dae reads the version through vdso/utsname; a container may hide it")
	}
	if version.Less(consts.ChecksumFeatureVersion) {
		return fail("kernel version",
			fmt.Sprintf("%v < %v", version, consts.ChecksumFeatureVersion),
			fmt.Sprintf("dae needs Linux %v or newer (checksum related BPF features)", consts.ChecksumFeatureVersion))
	}
	var missing []string
	if version.Less(consts.BpfTimerFeatureVersion) {
		missing = append(missing, fmt.Sprintf("wan_interface needs %v", consts.BpfTimerFeatureVersion))
	}
	if version.Less(consts.SkAssignFeatureVersion) {
		missing = append(missing, fmt.Sprintf("lan_interface needs %v", consts.SkAssignFeatureVersion))
	}
	detail := fmt.Sprintf("%v >= %v", version, consts.ChecksumFeatureVersion)
	if len(missing) > 0 {
		return Result{
			Name: "kernel version", Status: StatusWarn, Detail: detail,
			Hint: strings.Join(missing, "; "),
		}
	}
	if version.Less(consts.RedirectPeerFeatureVersion) {
		return Result{
			Name: "kernel version", Status: StatusWarn, Detail: detail,
			Hint: fmt.Sprintf("below %v dae cannot use bpf_redirect_peer; local redirect keeps the slower non-peer path",
				consts.RedirectPeerFeatureVersion),
		}
	}
	return pass("kernel version", true, detail)
}

// checkBpfLoop proves the routing helper the control plane checks first at
// startup: without bpf_loop the routing program cannot be loaded at all.
func checkBpfLoop() Result {
	if err := features.HaveProgramHelper(ebpf.SchedCLS, asm.FnLoop); err != nil {
		return fail("bpf_loop helper", err.Error(),
			fmt.Sprintf("dae's routing program needs bpf_loop; expect kernel >= %v", consts.BpfLoopFeatureVersion))
	}
	return pass("bpf_loop helper", true, "available for SchedCLS")
}

func checkSkStorageHelper() Result {
	if err := features.HaveProgramHelper(ebpf.SchedCLS, asm.FnSkStorageGet); err != nil {
		return fail("bpf_sk_storage_get helper", err.Error(),
			"dae's process attribution needs bpf_sk_storage_get on SchedCLS; expect kernel >= 5.11")
	}
	return pass("bpf_sk_storage_get helper", true, "available for SchedCLS")
}

func checkSockOpsNetnsCookieHelper() Result {
	if err := features.HaveProgramHelper(ebpf.SockOps, asm.FnGetNetnsCookie); err != nil {
		if isPermissionError(err) {
			return warn("sock_ops bpf_get_netns_cookie helper", fmt.Sprintf("not determined (%v)", err),
				"this process may not load BPF programs, so the helper probe could not run")
		}
		return warn("sock_ops bpf_get_netns_cookie helper",
			fmt.Sprintf("unavailable (%v)", err),
			"passive TCP sock_ops socket binding needs kernel >= 5.15 (already required by dae's 5.17+ baseline)")
	}
	return pass("sock_ops bpf_get_netns_cookie helper", false, "available for SockOps")
}

func checkBTF() Result {
	const path = "/sys/kernel/btf/vmlinux"
	if _, err := os.Stat(path); err != nil {
		return fail("BTF", err.Error(),
			"dae's eBPF objects are CO-RE; enable CONFIG_DEBUG_INFO_BTF and mount debugfs/sysfs")
	}
	return pass("BTF", true, path)
}

// checkBPF proves the bpf() syscall is usable: memlock accounting can be
// raised and a map can be created and closed. A container without CAP_BPF or
// with a restrictive seccomp profile fails here, which is exactly the case
// that otherwise surfaces as an opaque verifier error at startup.
func checkBPF() (Result, bool) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return fail("bpf() syscall", err.Error(),
			"run as root with CAP_BPF and CAP_SYS_ADMIN; LXC/Docker, and any seccomp profile that blocks bpf(), fail here even as root"), false
	}
	m, err := ebpf.NewMap(&ebpf.MapSpec{
		Type:       ebpf.Array,
		KeySize:    4,
		ValueSize:  4,
		MaxEntries: 1,
	})
	if err != nil {
		return fail("bpf() syscall", err.Error(),
			"check kernel.unprivileged_bpf_disabled and the container's seccomp profile"), false
	}
	_ = m.Close()
	return pass("bpf() syscall", true, "memlock raised, map created"), true
}

// isPermissionError separates "this process may not use bpf()" from "the
// kernel or the verifier refused this particular object": the hints differ, and
// reporting a verifier problem for EPERM sends the reader down the wrong path.
func isPermissionError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "operation not permitted") || strings.Contains(msg, "permission denied")
}

// checkCgroupV2 verifies the controllers file the cgroup hooks depend on.
func checkCgroupV2() Result {
	const path = "/sys/fs/cgroup/cgroup.controllers"
	data, err := os.ReadFile(path)
	if err != nil {
		return fail("cgroup v2", err.Error(),
			"mount cgroup2 at /sys/fs/cgroup; dae attaches cgroup/sock_create, connect4/6 and sendmsg4/6 programs")
	}
	controllers := strings.Fields(string(data))
	if len(controllers) == 0 {
		return fail("cgroup v2", "cgroup.controllers is empty",
			"the unified hierarchy is mounted but exposes no controllers; check CONFIG_CGROUP_BPF")
	}
	return pass("cgroup v2", true, strings.Join(controllers, " "))
}

// checkMapTypes creates and closes one map of every type the datapath uses.
func checkMapTypes() Result {
	type probe struct {
		name string
		spec *ebpf.MapSpec
	}
	probes := []probe{
		{"ARRAY", &ebpf.MapSpec{Type: ebpf.Array, KeySize: 4, ValueSize: 4, MaxEntries: 1}},
		{"HASH", &ebpf.MapSpec{Type: ebpf.Hash, KeySize: 16, ValueSize: 8, MaxEntries: 1}},
		{"LRU_HASH", &ebpf.MapSpec{Type: ebpf.LRUHash, KeySize: 16, ValueSize: 8, MaxEntries: 1}},
		{"LPM_TRIE", &ebpf.MapSpec{Type: ebpf.LPMTrie, KeySize: 8, ValueSize: 4, MaxEntries: 1, Flags: unix.BPF_F_NO_PREALLOC}},
		{"PERCPU_ARRAY", &ebpf.MapSpec{Type: ebpf.PerCPUArray, KeySize: 4, ValueSize: 4, MaxEntries: 1}},
		{"RINGBUF", &ebpf.MapSpec{Type: ebpf.RingBuf, MaxEntries: 4096}},
		{"SOCKMAP", &ebpf.MapSpec{Type: ebpf.SockMap, KeySize: 4, ValueSize: 4, MaxEntries: 1}},
		{"SK_STORAGE", &ebpf.MapSpec{
			Type:       ebpf.SkStorage,
			KeySize:    4,
			ValueSize:  4,
			MaxEntries: 0,
			Flags:      unix.BPF_F_NO_PREALLOC,
			Key:        &btf.Int{Name: "int", Size: 4, Encoding: btf.Signed},
			Value:      &btf.Int{Name: "u32", Size: 4, Encoding: btf.Unsigned},
		}},
		{"ARRAY_OF_MAPS", &ebpf.MapSpec{
			Type:       ebpf.ArrayOfMaps,
			KeySize:    4,
			MaxEntries: 1,
			InnerMap:   &ebpf.MapSpec{Type: ebpf.LPMTrie, KeySize: 8, ValueSize: 4, MaxEntries: 1, Flags: unix.BPF_F_NO_PREALLOC},
		}},
	}
	var failed []string
	for _, p := range probes {
		m, err := ebpf.NewMap(p.spec)
		if err != nil {
			failed = append(failed, fmt.Sprintf("%s: %v", p.name, err))
			continue
		}
		_ = m.Close()
	}
	if len(failed) > 0 {
		return fail("map types", strings.Join(failed, "; "),
			"the running kernel is missing a map type the datapath needs")
	}
	names := make([]string, 0, len(probes))
	for _, p := range probes {
		names = append(names, p.name)
	}
	return pass("map types", true, strings.Join(names, " "))
}

// checkProgramHelper reports the helper whose absence only degrades process
// attribution, the same way the control plane treats it.
func checkProgramHelper() Result {
	if err := features.HaveProgramHelper(ebpf.CGroupSockAddr, asm.FnGetCurrentTask); err != nil {
		if isPermissionError(err) {
			return warn("bpf_get_current_task helper", fmt.Sprintf("not determined (%v)", err),
				"this process may not load BPF programs, so the helper probe could not run")
		}
		return warn("bpf_get_current_task helper",
			fmt.Sprintf("unavailable (%v)", err),
			"process names fall back to bpf_get_current_comm, which truncates them; needs kernel >= 5.15")
	}
	return pass("bpf_get_current_task helper", false, "available")
}

// addProbesOverNetns runs the probes that create links, qdiscs and tracepoints
// inside a temporary network namespace, so nothing appears in the host's
// namespace even if cleanup fails.
func addProbesOverNetns(ctx context.Context, bpfUsable bool, add func(Result)) {
	tc, tp, tcx, err := withTempNetns(ctx, func() (Result, Result, Result) {
		return checkTC(bpfUsable), checkTracepoint(bpfUsable), checkTCX(bpfUsable)
	})
	if err != nil {
		hint := "dae needs CAP_NET_ADMIN and CAP_SYS_ADMIN to create its netns and attach TC filters"
		add(fail("network namespace", err.Error(), hint))
		add(skipped("TC clsact attach", "blocked: no network namespace"))
		add(skipped("TCX link attach", "blocked: no network namespace"))
		add(skipped("sched_process_exit tracepoint", "blocked: no network namespace"))
		return
	}
	add(pass("network namespace", true, "created a temporary namespace, restored the host one"))
	add(tc)
	add(tcx)
	add(tp)
}

// withTempNetns runs fn inside a fresh network namespace and always returns the
// calling thread to the host namespace. Unlike netns.NewNamed it creates no
// /run/netns entry, so a crash cannot leave a named namespace behind.
func withTempNetns(ctx context.Context, fn func() (Result, Result, Result)) (tc, tp, tcx Result, err error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	hostNs, err := netns.Get()
	if err != nil {
		return Result{}, Result{}, Result{}, fmt.Errorf("read current netns: %w", err)
	}
	defer hostNs.Close()

	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		return Result{}, Result{}, Result{}, fmt.Errorf("unshare(CLONE_NEWNET): %w", err)
	}
	// Restoring must not be skipped: a silently failed setns leaves this
	// thread - and every later goroutine scheduled on it - in the temporary
	// namespace.
	defer func() {
		if restoreErr := netns.Set(hostNs); restoreErr != nil {
			err = fmt.Errorf("restore host netns: %w (thread left in the temporary namespace)", restoreErr)
		}
	}()

	if ctx.Err() != nil {
		return Result{}, Result{}, Result{}, ctx.Err()
	}
	tc, tp, tcx = fn()
	return tc, tp, tcx, nil
}

// tinySchedCLS is the smallest program that can be attached to a clsact
// filter or TCX link: it returns TC_ACT_UNSPEC (TCX_NEXT) and touches nothing.
func tinySchedCLS() (*ebpf.Program, error) {
	return ebpf.NewProgram(&ebpf.ProgramSpec{
		Type: ebpf.SchedCLS,
		Instructions: asm.Instructions{
			asm.Mov.Imm(asm.R0, -1), // TC_ACT_UNSPEC / TCX_NEXT
			asm.Return(),
		},
		License: "Dual BSD/GPL",
	})
}

func checkTCX(bpfUsable bool) Result {
	if !bpfUsable {
		return skipped("TCX link attach", "blocked: bpf() is not usable")
	}
	lo, err := netlink.LinkByName("lo")
	if err != nil {
		return warn("TCX link attach", fmt.Sprintf("look up lo: %v", err),
			"falls back to clsact qdisc")
	}
	prog, err := tinySchedCLS()
	if err != nil {
		return warn("TCX link attach", fmt.Sprintf("load SchedCLS program: %v", err),
			"falls back to clsact qdisc")
	}
	defer prog.Close()
	l, err := link.AttachTCX(link.TCXOptions{
		Interface: lo.Attrs().Index,
		Program:   prog,
		Attach:    ebpf.AttachTCXIngress,
	})
	if err != nil {
		if errors.Is(err, link.ErrNotSupported) || errors.Is(err, unix.EINVAL) || errors.Is(err, unix.EOPNOTSUPP) {
			return warn("TCX link attach", fmt.Sprintf("unavailable (%v)", err),
				"TCX requires Linux >= 6.6; dae falls back to clsact qdisc")
		}
		return warn("TCX link attach", err.Error(), "falls back to clsact qdisc")
	}
	_ = l.Close()
	return pass("TCX link attach", false, "TCX ingress link attached and detached on lo")
}

// checkTC adds a clsact qdisc to the loopback interface, attaches a filter and
// removes the qdisc again, using the same netlink path the control plane uses
// to attach its programs.
//
// It probes on lo rather than on a dummy interface it creates itself: lo exists
// in every network namespace, while CONFIG_DUMMY is an optional module that
// says nothing about whether dae can attach its programs. Probing with a dummy
// link reported a kernel without that module as "clsact does not work", which
// was a false negative on kernels that run dae fine.
func checkTC(bpfUsable bool) Result {
	return probeClsact("lo", bpfUsable)
}

// probeClsact is checkTC against a named interface, split out so the
// missing-interface path can be tested without privileges.
func probeClsact(linkName string, bpfUsable bool) Result {
	link, err := netlink.LinkByName(linkName)
	if err != nil {
		return fail("TC clsact attach", fmt.Sprintf("look up interface %s: %v", linkName, err),
			"the probe interface must exist in the network namespace; failing to find it points at a netlink/permission problem, not a kernel feature")
	}
	if err := netlink.LinkSetUp(link); err != nil && !isPermissionError(err) {
		return fail("TC clsact attach", fmt.Sprintf("bring loopback up: %v", err),
			"needs CAP_NET_ADMIN")
	}

	qdisc := &netlink.GenericQdisc{
		QdiscAttrs: netlink.QdiscAttrs{
			LinkIndex: link.Attrs().Index,
			Handle:    netlink.MakeHandle(0xffff, 0),
			Parent:    netlink.HANDLE_CLSACT,
		},
		QdiscType: "clsact",
	}
	if err := netlink.QdiscReplace(qdisc); err != nil {
		hint := "needs CONFIG_NET_SCH_CLSACT (usually built in) and CONFIG_NET_CLS_ACT"
		if isPermissionError(err) {
			hint = "this process may not modify qdiscs (CAP_NET_ADMIN); the kernel feature may still be present"
		}
		return fail("TC clsact attach", fmt.Sprintf("add clsact qdisc on lo: %v", err), hint)
	}
	// The namespace is discarded when the probe returns, so a failed removal is
	// not worth reporting.
	defer func() { _ = netlink.QdiscDel(qdisc) }()

	if !bpfUsable {
		return skipped("TC clsact attach", "clsact qdisc created; the filter attach is blocked by bpf()")
	}
	prog, err := tinySchedCLS()
	if err != nil {
		hint := "the verifier rejected a two-instruction program, which points at the kernel's BPF JIT/CONFIG_BPF_JIT setting"
		if isPermissionError(err) {
			hint = "this process may not load BPF programs (CAP_BPF/seccomp), not a kernel feature problem"
		}
		return fail("TC clsact attach", fmt.Sprintf("load SchedCLS program: %v", err), hint)
	}
	defer prog.Close()

	filter := &netlink.BpfFilter{
		FilterAttrs: netlink.FilterAttrs{
			LinkIndex: link.Attrs().Index,
			Parent:    netlink.HANDLE_MIN_INGRESS,
			Handle:    netlink.MakeHandle(0x2023, 0),
			Protocol:  unix.ETH_P_ALL,
			Priority:  1,
		},
		Name:         "dae_check_kernel",
		DirectAction: true,
		Fd:           prog.FD(),
	}
	if err := netlink.FilterAdd(filter); err != nil {
		hint := "needs CAP_NET_ADMIN and CONFIG_NET_CLS_BPF"
		if isPermissionError(err) {
			hint = "this process may not attach filters (CAP_NET_ADMIN); the kernel feature may still be present"
		}
		return fail("TC clsact attach", fmt.Sprintf("attach filter: %v", err), hint)
	}
	if err := netlink.FilterDel(filter); err != nil {
		return warn("TC clsact attach", fmt.Sprintf("attached but could not detach: %v", err),
			"the probe namespace is discarded anyway; a leftover filter would only matter if the namespace were kept")
	}
	return pass("TC clsact attach", true, "clsact qdisc and eBPF filter on lo")
}

// checkTracepoint attaches to sched/sched_process_exit, which the datapath
// uses to notice that dae died (unexpected_exit_behavior).
func checkTracepoint(bpfUsable bool) Result {
	if !bpfUsable {
		return skipped("sched_process_exit tracepoint", "blocked: bpf() is not usable")
	}
	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Type: ebpf.TracePoint,
		Instructions: asm.Instructions{
			asm.Mov.Imm(asm.R0, 0),
			asm.Return(),
		},
		License: "Dual BSD/GPL",
	})
	if err != nil {
		hint := "needs CONFIG_PERF_EVENTS and CONFIG_BPF_EVENTS; dae relies on it for unexpected_exit_behavior"
		if isPermissionError(err) {
			hint = "this process may not load BPF programs (CAP_BPF/seccomp), not a kernel feature problem"
		}
		return fail("sched_process_exit tracepoint", fmt.Sprintf("load tracepoint program: %v", err), hint)
	}
	defer prog.Close()

	l, err := link.Tracepoint("sched", "sched_process_exit", prog, nil)
	if err != nil {
		return fail("sched_process_exit tracepoint", err.Error(),
			"needs CONFIG_PERF_EVENTS and CONFIG_BPF_EVENTS; dae relies on it for unexpected_exit_behavior")
	}
	_ = l.Close()
	return pass("sched_process_exit tracepoint", true, "attached and detached")
}

// Timeout bounds the whole check, so a probe stuck on a kernel operation cannot
// hang a service script.
const Timeout = 20 * time.Second

// WithTimeout derives the context Run expects.
func WithTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, Timeout)
}

// Format renders one result for the human-readable table.
func Format(r Result) string {
	if r.Hint != "" {
		if r.Detail != "" {
			return r.Detail + " — " + r.Hint
		}
		return r.Hint
	}
	return r.Detail
}
