package control

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"github.com/vishvananda/netns"
)

// TestReleaseNetnsHandleGuardsBareZeroValueHandle pins the fd-0 hazard: a bare
// DaeNetns zero-value daeNs handle reads as open (fd 0), so releasing it must
// be a no-op instead of closing stdin — closing fd 0 lets a later NewNamed
// recycle the descriptor for a real namespace fd.
func TestReleaseNetnsHandleGuardsBareZeroValueHandle(t *testing.T) {
	bare := &DaeNetns{}
	bare.releaseNetnsHandle()
	if _, err := unix.FcntlInt(0, unix.F_GETFD, 0); err != nil {
		t.Fatalf("releaseNetnsHandle closed fd 0 on a bare DaeNetns: %v", err)
	}

	// A real open handle is closed exactly once; releasing again is a no-op.
	h, err := netns.Get()
	if err != nil {
		t.Skipf("netns.Get unavailable: %v", err)
	}
	ns := &DaeNetns{handlesInitialized: true, daeNs: h}
	ns.releaseNetnsHandle()
	if ns.daeNs.IsOpen() {
		t.Fatal("daeNs handle still open after releaseNetnsHandle")
	}
	ns.releaseNetnsHandle() // Must stay a no-op once released.
}

// TestSetupPrefersPeerBornInNetns runs the real setup sequence and pins the
// structural property the in-netns path exists for: after setup, the host
// namespace has no dae0peer (it was born inside daens), while daens has both
// ends wired (peer up, addresses and routes applied). Root required.
func TestSetupPrefersPeerBornInNetns(t *testing.T) {
	if uid := fmt.Sprint(os.Getuid()); uid != "0" {
		t.Skipf("root required, uid=%s", uid)
	}
	if err := InitSysctlManager(); err != nil {
		t.Skipf("sysctl watcher unavailable: %v", err)
	}
	InitDaeNetns()
	ns := GetDaeNetns()
	if err := ns.Setup(); err != nil {
		t.Fatalf("setup: %v", err)
	}
	t.Cleanup(func() { _ = ns.Close() })

	// The host namespace must not see the peer at all.
	if _, err := netlink.LinkByName(NsVethName); err == nil {
		t.Fatal("dae0peer is visible in the host namespace; the peer was not born inside daens")
	}
	if ns.dae0 == nil || ns.dae0peer == nil {
		t.Fatal("setup left the pair links unresolved")
	}
	if typ := ns.dae0.Type(); typ != "netkit" && typ != "veth" {
		t.Fatalf("dae0 type = %q, want netkit or veth", typ)
	}
	for name, mac := range map[string][]byte{
		HostVethName: ns.dae0.Attrs().HardwareAddr,
		NsVethName:   ns.dae0peer.Attrs().HardwareAddr,
	} {
		if len(mac) != 6 || bytes.Equal(mac, make([]byte, 6)) {
			t.Fatalf("%s MAC = %x, want 6 non-zero bytes", name, mac)
		}
	}

	// Inside daens the peer exists, is up, and carries the datapath address.
	if err := ns.With(func() error {
		peer, err := netlink.LinkByName(NsVethName)
		if err != nil {
			return err
		}
		if peer.Type() != ns.dae0.Type() {
			t.Fatalf("dae0peer type = %q, want %q (matching dae0)", peer.Type(), ns.dae0.Type())
		}
		if peer.Attrs().Flags&unix.IFF_UP == 0 {
			t.Fatalf("dae0peer is down inside daens")
		}
		addrs, err := netlink.AddrList(peer, netlink.FAMILY_V4)
		if err != nil {
			return err
		}
		if len(addrs) == 0 {
			t.Fatal("dae0peer has no IPv4 datapath address inside daens")
		}
		return nil
	}); err != nil {
		t.Fatalf("daens check: %v", err)
	}
}

func TestBuildNetkitNewLinkRequest(t *testing.T) {
	check := func(t *testing.T, peerNsFd int) {
		t.Helper()
		req := buildNetkitNewLinkRequest("dae0", "dae0peer", peerNsFd)
		raw := req.Serialize()

		if req.Type != unix.RTM_NEWLINK {
			t.Fatalf("nlmsg type = %d, want RTM_NEWLINK (%d)", req.Type, unix.RTM_NEWLINK)
		}
		wantFlags := uint16(unix.NLM_F_REQUEST | unix.NLM_F_CREATE | unix.NLM_F_EXCL | unix.NLM_F_ACK)
		if req.Flags != wantFlags {
			t.Fatalf("nlmsg flags = %#x, want %#x", req.Flags, wantFlags)
		}

		attrs, err := nl.ParseRouteAttr(raw[unix.SizeofNlMsghdr+unix.SizeofIfInfomsg:])
		if err != nil {
			t.Fatalf("ParseRouteAttr(top): %v", err)
		}
		var ifName string
		var linkInfoBytes []byte
		for _, a := range attrs {
			switch a.Attr.Type & nl.NLA_TYPE_MASK {
			case unix.IFLA_IFNAME:
				ifName = nl.BytesToString(a.Value)
			case unix.IFLA_LINKINFO:
				linkInfoBytes = a.Value
			case unix.IFLA_TXQLEN:
				t.Fatalf("unexpected IFLA_TXQLEN in netkit request")
			}
		}
		if ifName != "dae0" {
			t.Fatalf("IFLA_IFNAME = %q, want dae0", ifName)
		}
		if linkInfoBytes == nil {
			t.Fatal("missing IFLA_LINKINFO")
		}

		liAttrs, err := nl.ParseRouteAttr(linkInfoBytes)
		if err != nil {
			t.Fatalf("ParseRouteAttr(linkinfo): %v", err)
		}
		var kind string
		var dataBytes []byte
		for _, a := range liAttrs {
			switch a.Attr.Type & nl.NLA_TYPE_MASK {
			case nl.IFLA_INFO_KIND:
				kind = string(bytes.TrimRight(a.Value, "\x00"))
			case nl.IFLA_INFO_DATA:
				dataBytes = a.Value
			}
		}
		if kind != "netkit" {
			t.Fatalf("IFLA_INFO_KIND = %q, want netkit", kind)
		}
		if dataBytes == nil {
			t.Fatal("missing IFLA_INFO_DATA")
		}

		dataAttrs, err := nl.ParseRouteAttr(dataBytes)
		if err != nil {
			t.Fatalf("ParseRouteAttr(info_data): %v", err)
		}
		var sawMode bool
		var mode uint32
		var peerBytes []byte
		for _, a := range dataAttrs {
			switch a.Attr.Type & nl.NLA_TYPE_MASK {
			case nl.IFLA_NETKIT_MODE:
				if len(a.Value) != 4 {
					t.Fatalf("IFLA_NETKIT_MODE len = %d, want 4", len(a.Value))
				}
				sawMode = true
				mode = binary.NativeEndian.Uint32(a.Value)
			case nl.IFLA_NETKIT_PEER_INFO:
				peerBytes = a.Value
			case nl.IFLA_NETKIT_POLICY, nl.IFLA_NETKIT_PEER_POLICY:
				t.Fatalf("unexpected policy attr %d in netkit request", a.Attr.Type)
			case nl.IFLA_NETKIT_SCRUB, nl.IFLA_NETKIT_PEER_SCRUB:
				t.Fatalf("unexpected 6.13+ scrub attr %d in request", a.Attr.Type)
			}
		}
		if !sawMode || mode != uint32(netlink.NETKIT_MODE_L2) {
			t.Fatalf("IFLA_NETKIT_MODE saw=%v mode=%d, want true/NETKIT_MODE_L2(0)", sawMode, mode)
		}
		if len(peerBytes) < unix.SizeofIfInfomsg {
			t.Fatalf("IFLA_NETKIT_PEER_INFO len = %d, want >= %d", len(peerBytes), unix.SizeofIfInfomsg)
		}

		peerAttrs, err := nl.ParseRouteAttr(peerBytes[unix.SizeofIfInfomsg:])
		if err != nil {
			t.Fatalf("ParseRouteAttr(peer): %v", err)
		}
		var peerName string
		var sawNsFd bool
		var gotNsFd uint32
		for _, a := range peerAttrs {
			switch a.Attr.Type & nl.NLA_TYPE_MASK {
			case unix.IFLA_IFNAME:
				peerName = nl.BytesToString(a.Value)
			case unix.IFLA_NET_NS_FD:
				if len(a.Value) != 4 {
					t.Fatalf("IFLA_NET_NS_FD len = %d, want 4", len(a.Value))
				}
				sawNsFd = true
				gotNsFd = binary.NativeEndian.Uint32(a.Value)
			}
		}
		if peerName != "dae0peer" {
			t.Fatalf("peer IFLA_IFNAME = %q, want dae0peer", peerName)
		}
		if peerNsFd >= 0 {
			if !sawNsFd || gotNsFd != uint32(peerNsFd) {
				t.Fatalf("IFLA_NET_NS_FD saw=%v val=%d, want true/%d", sawNsFd, gotNsFd, peerNsFd)
			}
		} else if sawNsFd {
			t.Fatalf("unexpected IFLA_NET_NS_FD=%d when peerNsFd=%d", gotNsFd, peerNsFd)
		}
	}

	t.Run("with_peer_ns_fd", func(t *testing.T) { check(t, 42) })
	t.Run("without_peer_ns_fd", func(t *testing.T) { check(t, -1) })
}

func TestAddLinkPairFallback(t *testing.T) {
	origNetkit, origVeth := addNetkitPairFn, addVethPairFn
	t.Cleanup(func() {
		addNetkitPairFn = origNetkit
		addVethPairFn = origVeth
	})

	t.Run("netkit_success", func(t *testing.T) {
		vethCalled := false
		addNetkitPairFn = func(name, peer string, nsFd int) error {
			if name != "dae0" || peer != "dae0peer" || nsFd != 7 {
				t.Fatalf("netkit args = (%q, %q, %d), want (dae0, dae0peer, 7)", name, peer, nsFd)
			}
			return nil
		}
		addVethPairFn = func(name, peer string, nsFd int) error {
			vethCalled = true
			return nil
		}
		kind, err := addLinkPair("dae0", "dae0peer", 7)
		if err != nil || kind != "netkit" {
			t.Fatalf("addLinkPair = (%q, %v), want (netkit, nil)", kind, err)
		}
		if vethCalled {
			t.Fatal("veth fallback must not run when netkit succeeds")
		}
	})

	for _, tc := range []struct {
		name string
		err  error
	}{
		{"eopnotsupp", unix.EOPNOTSUPP},
		{"enoent", unix.ENOENT},
		{"einval", unix.EINVAL},
	} {
		t.Run("fallback_on_"+tc.name, func(t *testing.T) {
			vethCalled := false
			addNetkitPairFn = func(name, peer string, nsFd int) error { return tc.err }
			addVethPairFn = func(name, peer string, nsFd int) error {
				if name != "dae0" || peer != "dae0peer" || nsFd != 7 {
					t.Fatalf("veth args = (%q, %q, %d), want (dae0, dae0peer, 7)", name, peer, nsFd)
				}
				vethCalled = true
				return nil
			}
			kind, err := addLinkPair("dae0", "dae0peer", 7)
			if err != nil || kind != "veth" {
				t.Fatalf("addLinkPair = (%q, %v), want (veth, nil)", kind, err)
			}
			if !vethCalled {
				t.Fatal("expected veth fallback to be called")
			}
		})
	}

	t.Run("no_fallback_on_eperm", func(t *testing.T) {
		vethCalled := false
		addNetkitPairFn = func(name, peer string, nsFd int) error { return unix.EPERM }
		addVethPairFn = func(name, peer string, nsFd int) error {
			vethCalled = true
			return nil
		}
		kind, err := addLinkPair("dae0", "dae0peer", 7)
		if kind != "" || !errors.Is(err, unix.EPERM) {
			t.Fatalf("addLinkPair = (%q, %v), want (\"\", EPERM)", kind, err)
		}
		if vethCalled {
			t.Fatal("veth fallback must not run on non-compatibility error EPERM")
		}
	})

	t.Run("both_fail", func(t *testing.T) {
		wantErr := errors.New("veth boom")
		addNetkitPairFn = func(name, peer string, nsFd int) error { return unix.EOPNOTSUPP }
		addVethPairFn = func(name, peer string, nsFd int) error { return wantErr }
		kind, err := addLinkPair("dae0", "dae0peer", -1)
		if kind != "" || !errors.Is(err, wantErr) || !errors.Is(err, unix.EOPNOTSUPP) {
			t.Fatalf("addLinkPair = (%q, %v), want (\"\", wrapped EOPNOTSUPP + %v)", kind, err, wantErr)
		}
	})
}

func TestDaensTcpSysctlKeys(t *testing.T) {
	if got := string(SysctlKeyf("net.ipv4.%s", "tcp_migrate_req")); got != "/proc/sys/net/ipv4/tcp_migrate_req" {
		t.Fatalf("tcp_migrate_req key = %q, want /proc/sys/net/ipv4/tcp_migrate_req", got)
	}
	if got := string(SysctlKeyf("net.ipv4.%s", "tcp_syncookies")); got != "/proc/sys/net/ipv4/tcp_syncookies" {
		t.Fatalf("tcp_syncookies key = %q, want /proc/sys/net/ipv4/tcp_syncookies", got)
	}
}
