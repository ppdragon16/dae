/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	ciliumLink "github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

type fakeTcxLink struct {
	ciliumLink.Link
	pinFn    func(path string) error
	unpinErr error
	detached bool
	closed   bool
	unpinned int
}

func (f *fakeTcxLink) Pin(path string) error {
	if f.pinFn != nil {
		return f.pinFn(path)
	}
	return nil
}

func (f *fakeTcxLink) Unpin() error {
	f.unpinned++
	return f.unpinErr
}

func (f *fakeTcxLink) Detach() error {
	f.detached = true
	return nil
}

func (f *fakeTcxLink) Close() error {
	f.closed = true
	return nil
}

func TestTcxPinFilenameRoundTrip(t *testing.T) {
	cases := []struct {
		role    tcxRole
		ifindex int
		linkID  ciliumLink.ID
	}{
		{tcxRoleLanIngress, 3, 42},
		{tcxRoleLanEgress, 3, 43},
		{tcxRoleWanEgress, 2, 1001},
		{tcxRoleDae0Ingress, 10, 7},
		{tcxRoleDae0PeerIngress, 11, 8},
	}
	for _, tc := range cases {
		name := tcxPinFilename(tc.role, tc.ifindex, tc.linkID)
		r, idx, id, ok := parseTcxPinFilename(name)
		if !ok || r != tc.role || idx != tc.ifindex || id != tc.linkID {
			t.Fatalf("parseTcxPinFilename(%q) = (%q,%d,%d,%v), want (%q,%d,%d,true)",
				name, r, idx, id, ok, tc.role, tc.ifindex, tc.linkID)
		}
	}
	for _, bad := range []string{"", "junk", "unknown_if1_id2", "lan_ingress_if0_id2", "lan_ingress_if1_id0", "lan_ingress_if+3_id1", "lan_ingress_if03_id042", "lan_ingress_if1_idabc"} {
		if _, _, _, ok := parseTcxPinFilename(bad); ok {
			t.Fatalf("parseTcxPinFilename(%q) = ok, want false", bad)
		}
	}
}

func TestIsBpffsMountedNonBpffsDir(t *testing.T) {
	if isBpffsMounted(t.TempDir()) {
		t.Fatal("temp dir reported as bpffs")
	}
}

func TestSetPinTcxLinksNoopAndRejectsNonBpffs(t *testing.T) {
	clsactCore := &controlPlaneCore{useTCX: false, pinTcxLinks: false}
	if err := clsactCore.SetPinTcxLinks(true); err != nil {
		t.Fatalf("clsact SetPinTcxLinks(true) = %v, want nil", err)
	}
	if clsactCore.pinTcxLinks {
		t.Fatal("clsact SetPinTcxLinks must not flip pinTcxLinks")
	}

	tcxCore := &controlPlaneCore{
		useTCX:      true,
		pinTcxLinks: false,
		tcxPinDir:   filepath.Join(t.TempDir(), "tcx"),
	}
	if err := tcxCore.SetPinTcxLinks(true); err == nil {
		t.Fatal("expected error when bpffs is not mounted")
	}
	if tcxCore.pinTcxLinks {
		t.Fatal("pinTcxLinks must remain false after failed enable")
	}
}

func TestTcxDetachAndCloseCleanup(t *testing.T) {
	f1 := &fakeTcxLink{}
	f2 := &fakeTcxLink{}
	f3 := &fakeTcxLink{}
	core := &controlPlaneCore{
		useTCX:      true,
		pinTcxLinks: true,
		tcxLinks: map[tcxSlotKey]*tcxBinding{
			{ifindex: 5, role: tcxRoleLanIngress}: {link: f1, linkID: 1, pinPath: "/sys/fs/bpf/dae/tcx/lan_ingress_if5_id1"},
			{ifindex: 5, role: tcxRoleLanEgress}:  {link: f2, linkID: 2, pinPath: "/sys/fs/bpf/dae/tcx/lan_egress_if5_id2"},
			{ifindex: 9, role: tcxRoleWanEgress}:  {link: f3, linkID: 3, pinPath: "/sys/fs/bpf/dae/tcx/wan_egress_if9_id3"},
		},
	}

	// Unpin on SetPinTcxLinks(false) keeps FDs open.
	if err := core.SetPinTcxLinks(false); err != nil {
		t.Fatalf("SetPinTcxLinks(false): %v", err)
	}
	if f1.unpinned != 1 || f1.closed || f3.unpinned != 1 || f3.closed {
		t.Fatalf("unexpected link state after unpin: f1=%+v f3=%+v", f1, f3)
	}

	// detachTcxForIfindex closes only slots matching ifindex 5.
	core.detachTcxForIfindex(5)
	if !f1.closed || !f2.closed || f3.closed {
		t.Fatalf("unexpected close state after detach(5): f1=%v f2=%v f3=%v", f1.closed, f2.closed, f3.closed)
	}

	// closeTcxLinksLocked detaches and closes remaining links.
	f3.unpinErr = errors.New("ignore")
	if err := core.closeTcxLinksLocked(); err == nil {
		t.Fatal("expected unpin error to be surfaced by closeTcxLinksLocked")
	}
	if !f3.detached || !f3.closed {
		t.Fatalf("expected f3 detached and closed, got %+v", f3)
	}
	// Failed Unpin preserves pinPath and pinTcxLinks state.
	unpinFail := errors.New("unpin busy")
	fFail := &fakeTcxLink{unpinErr: unpinFail}
	failCore := &controlPlaneCore{
		useTCX:      true,
		pinTcxLinks: true,
		tcxLinks: map[tcxSlotKey]*tcxBinding{
			{ifindex: 12, role: tcxRoleWanEgress}: {link: fFail, linkID: 12, pinPath: "/sys/fs/bpf/dae/tcx/wan_egress_if12_id12"},
		},
	}
	if err := failCore.SetPinTcxLinks(false); !errors.Is(err, unpinFail) {
		t.Fatalf("SetPinTcxLinks(false) err = %v, want %v", err, unpinFail)
	}
	if !failCore.pinTcxLinks || failCore.tcxLinks[tcxSlotKey{ifindex: 12, role: tcxRoleWanEgress}].pinPath == "" {
		t.Fatal("failed Unpin must preserve pinTcxLinks and b.pinPath")
	}
}

func TestLiveTCXAttachAndQuery(t *testing.T) {
	if os.Geteuid() != 0 {
		skipOrRequireLiveBpf(t, "requires root privileges")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		if isEpermErr(err) {
			skipOrRequireLiveBpf(t, "cannot raise memlock rlimit: %v", err)
		}
		t.Fatalf("RemoveMemlock: %v", err)
	}
	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Type: ebpf.SchedCLS,
		Instructions: asm.Instructions{
			asm.Mov.Imm(asm.R0, -1), // TC_ACT_UNSPEC / TCX_NEXT
			asm.Return(),
		},
		License: "Dual BSD/GPL",
	})
	if err != nil {
		if isEpermErr(err) {
			skipOrRequireLiveBpf(t, "cannot load BPF program: %v", err)
		}
		t.Fatalf("NewProgram: %v", err)
	}
	defer prog.Close()

	supported, err := probeTCXSupport(prog)
	if err != nil {
		t.Fatalf("probeTCXSupport: %v", err)
	}
	if !supported {
		t.Skip("kernel does not support TCX")
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	hostNs, err := netns.Get()
	if err != nil {
		t.Fatalf("netns.Get: %v", err)
	}
	defer hostNs.Close()
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		t.Skipf("unshare(CLONE_NEWNET): %v", err)
	}
	defer func() { _ = netns.Set(hostNs) }()
	lo, err := netlink.LinkByName("lo")
	if err != nil {
		t.Fatalf("LinkByName(lo): %v", err)
	}
	l, err := ciliumLink.AttachTCX(ciliumLink.TCXOptions{
		Interface: lo.Attrs().Index,
		Program:   prog,
		Attach:    ebpf.AttachTCXIngress,
	})
	if err != nil {
		t.Fatalf("AttachTCX: %v", err)
	}
	defer l.Close()
	info, err := l.Info()
	if err != nil {
		t.Fatalf("Info: %v", err)
	}
	live, err := queryTcxLinkLive(lo.Attrs().Index, ebpf.AttachTCXIngress, info.ID, nil)
	if err != nil || !live {
		t.Fatalf("queryTcxLinkLive = (%v, %v), want (true, nil)", live, err)
	}
}

func TestSetPinTcxLinksPartialFailureRepinAndRollback(t *testing.T) {
	unpinBusy := errors.New("busy")
	f1 := &fakeTcxLink{}
	f2 := &fakeTcxLink{unpinErr: unpinBusy}
	slot1 := tcxSlotKey{ifindex: 5, role: tcxRoleLanIngress}
	slot2 := tcxSlotKey{ifindex: 5, role: tcxRoleLanEgress}
	core := &controlPlaneCore{
		useTCX:         true,
		pinTcxLinks:    true,
		tcxPinDir:      filepath.Join(t.TempDir(), "tcx"),
		bpffsMountedFn: func(string) bool { return true },
		tcxLinks: map[tcxSlotKey]*tcxBinding{
			slot1: {link: f1, linkID: 1, pinPath: "/sys/fs/bpf/dae/tcx/lan_ingress_if5_id1"},
			slot2: {link: f2, linkID: 2, pinPath: "/sys/fs/bpf/dae/tcx/lan_egress_if5_id2"},
		},
	}

	// Partial unpin failure clears slot1.pinPath while keeping pinTcxLinks true.
	if err := core.SetPinTcxLinks(false); !errors.Is(err, unpinBusy) {
		t.Fatalf("SetPinTcxLinks(false) err = %v, want %v", err, unpinBusy)
	}
	if !core.pinTcxLinks || core.tcxLinks[slot1].pinPath != "" || core.tcxLinks[slot2].pinPath == "" {
		t.Fatalf("unexpected post-partial-unpin state: pinTcxLinks=%v slot1=%q slot2=%q",
			core.pinTcxLinks, core.tcxLinks[slot1].pinPath, core.tcxLinks[slot2].pinPath)
	}

	// Subsequent SetPinTcxLinks(true) must NOT short-circuit and must re-pin slot1.
	var pinned []string
	f1.pinFn = func(p string) error {
		pinned = append(pinned, p)
		return nil
	}
	if err := core.SetPinTcxLinks(true); err != nil {
		t.Fatalf("SetPinTcxLinks(true): %v", err)
	}
	if len(pinned) != 1 || core.tcxLinks[slot1].pinPath == "" {
		t.Fatalf("expected slot1 re-pinned once, pinned=%v slot1=%q", pinned, core.tcxLinks[slot1].pinPath)
	}

	// Rollback unpins only newly pinned links when a later link fails Pin.
	pinFail := errors.New("enospc")
	f3 := &fakeTcxLink{pinFn: func(string) error { return pinFail }}
	f4 := &fakeTcxLink{}
	slot3 := tcxSlotKey{ifindex: 7, role: tcxRoleWanEgress}
	slot4 := tcxSlotKey{ifindex: 8, role: tcxRoleWanEgress}
	rbCore := &controlPlaneCore{
		useTCX:         true,
		pinTcxLinks:    false,
		tcxPinDir:      filepath.Join(t.TempDir(), "tcx2"),
		bpffsMountedFn: func(string) bool { return true },
		tcxLinks: map[tcxSlotKey]*tcxBinding{
			slot1: {link: &fakeTcxLink{}, linkID: 1, pinPath: "/existing/pin"},
			slot3: {link: f3, linkID: 3},
			slot4: {link: f4, linkID: 4},
		},
	}
	if err := rbCore.SetPinTcxLinks(true); !errors.Is(err, pinFail) {
		t.Fatalf("rollback SetPinTcxLinks(true) err = %v, want %v", err, pinFail)
	}
	if rbCore.pinTcxLinks || rbCore.tcxLinks[slot1].pinPath != "/existing/pin" ||
		rbCore.tcxLinks[slot3].pinPath != "" || rbCore.tcxLinks[slot4].pinPath != "" {
		t.Fatalf("unexpected rollback state: pinTcxLinks=%v slot1=%q slot3=%q slot4=%q",
			rbCore.pinTcxLinks, rbCore.tcxLinks[slot1].pinPath, rbCore.tcxLinks[slot3].pinPath, rbCore.tcxLinks[slot4].pinPath)
	}
	if f4.unpinned > 1 {
		t.Fatalf("f4 unpinned %d times, want <= 1", f4.unpinned)
	}

	// If Unpin fails during rollback, keep nb.pinPath so the pin stays tracked.
	pinCount := 0
	var pinnedFirst *tcxBinding
	makePinFn := func(b *tcxBinding) func(string) error {
		return func(string) error {
			pinCount++
			if pinCount == 1 {
				pinnedFirst = b
				return nil
			}
			return pinFail
		}
	}
	f5 := &fakeTcxLink{unpinErr: unpinBusy}
	f6 := &fakeTcxLink{unpinErr: unpinBusy}
	b5 := &tcxBinding{link: f5, linkID: 3}
	b6 := &tcxBinding{link: f6, linkID: 4}
	f5.pinFn = makePinFn(b5)
	f6.pinFn = makePinFn(b6)
	rbFailCore := &controlPlaneCore{
		useTCX:         true,
		pinTcxLinks:    false,
		tcxPinDir:      filepath.Join(t.TempDir(), "tcx3"),
		bpffsMountedFn: func(string) bool { return true },
		tcxLinks: map[tcxSlotKey]*tcxBinding{
			slot3: b5,
			slot4: b6,
		},
	}
	if err := rbFailCore.SetPinTcxLinks(true); !errors.Is(err, pinFail) {
		t.Fatalf("rollback-unpin-fail SetPinTcxLinks(true) err = %v, want %v", err, pinFail)
	}
	if pinnedFirst == nil || pinnedFirst.pinPath == "" {
		t.Fatal("failed rollback Unpin must preserve nb.pinPath")
	}
}

func TestSortStaleTcxPinsNumericID(t *testing.T) {
	slot := tcxSlotKey{ifindex: 3, role: tcxRoleLanEgress}
	core := &controlPlaneCore{
		staleTcxPins: map[tcxSlotKey][]staleTcxPin{
			slot: {
				{info: &ciliumLink.Info{ID: 11}, path: "lan_egress_if3_id11"},
				{info: &ciliumLink.Info{ID: 9}, path: "lan_egress_if3_id9"},
				{info: &ciliumLink.Info{ID: 100}, path: "lan_egress_if3_id100"},
			},
		},
	}
	core.sortStaleTcxPinsLocked()
	got := []ciliumLink.ID{
		core.staleTcxPins[slot][0].info.ID,
		core.staleTcxPins[slot][1].info.ID,
		core.staleTcxPins[slot][2].info.ID,
	}
	if got[0] != 9 || got[1] != 11 || got[2] != 100 {
		t.Fatalf("sorted stale pin IDs = %v, want [9 11 100]", got)
	}
}
