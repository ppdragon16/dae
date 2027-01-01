/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"errors"
	"os"
	"path/filepath"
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
		t.Skip("requires root privileges")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		if isEpermErr(err) {
			t.Skipf("cannot raise memlock rlimit: %v", err)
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
			t.Skipf("cannot load BPF program: %v", err)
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
