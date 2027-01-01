/*
*  SPDX-License-Identifier: AGPL-3.0-only
*  Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/daeuniverse/dae/common/consts"
	log "github.com/daeuniverse/dae/pkg/logger"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

const (
	NsName       = "daens"
	HostVethName = "dae0"
	NsVethName   = "dae0peer"
)

var (
	daeNetns *DaeNetns
	once     sync.Once
)

type DaeNetns struct {
	setupDone          atomic.Bool
	handlesInitialized bool
	mu                 sync.RWMutex

	dae0, dae0peer netlink.Link
	hostNs, daeNs  netns.NsHandle
	netnsCookie    uint64
}

func InitDaeNetns() {
	once.Do(func() {
		daeNetns = &DaeNetns{
			hostNs: netns.None(),
			daeNs:  netns.None(),
		}
	})
}

func GetDaeNetns() *DaeNetns {
	return daeNetns
}

func (ns *DaeNetns) Dae0() netlink.Link {
	ns.mu.RLock()
	defer ns.mu.RUnlock()
	return ns.dae0
}

func (ns *DaeNetns) Dae0Peer() netlink.Link {
	ns.mu.RLock()
	defer ns.mu.RUnlock()
	return ns.dae0peer
}

func (ns *DaeNetns) NetnsCookie() uint64 {
	if ns == nil {
		return 0
	}
	ns.mu.RLock()
	defer ns.mu.RUnlock()
	return ns.netnsCookie
}

func (ns *DaeNetns) Setup() (err error) {
	if ns.setupDone.Load() {
		return
	}

	ns.mu.Lock()
	defer ns.mu.Unlock()
	if ns.setupDone.Load() {
		return
	}
	if err = ns.setup(); err != nil {
		return
	}
	ns.setupDone.Store(true)
	return nil
}

func (ns *DaeNetns) Close() (err error) {
	if ns == nil {
		return nil
	}
	ns.mu.Lock()
	defer ns.mu.Unlock()
	ns.setupDone.Store(false)
	ns.dae0 = nil
	ns.dae0peer = nil
	ns.netnsCookie = 0
	DeleteNamedNetns(NsName)
	DeleteLink(HostVethName)
	if ns.handlesInitialized {
		if ns.hostNs.IsOpen() {
			if closeErr := ns.hostNs.Close(); closeErr != nil {
				err = closeErr
			}
			ns.hostNs = netns.None()
		}
		if ns.daeNs.IsOpen() {
			if closeErr := ns.daeNs.Close(); closeErr != nil {
				err = closeErr
			}
			ns.daeNs = netns.None()
		}
		ns.handlesInitialized = false
	}
	return
}

func (ns *DaeNetns) With(f func() error) (err error) {
	if err = ns.Setup(); err != nil {
		return fmt.Errorf("failed to setup dae netns: %v", err)
	}

	ns.mu.RLock()
	defer ns.mu.RUnlock()
	if !ns.handlesInitialized || !ns.daeNs.IsOpen() || !ns.hostNs.IsOpen() {
		return fmt.Errorf("dae netns is closed")
	}

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	if err = netns.Set(ns.daeNs); err != nil {
		return fmt.Errorf("failed to switch to daens: %v", err)
	}
	defer func() {
		// A silently-failed restore would leave this worker thread inside
		// the dae namespace when it returns to the scheduler pool, so
		// unrelated goroutines scheduled on it would run in the wrong
		// namespace. Fail closed instead of ignoring the error.
		if restoreErr := netns.Set(ns.hostNs); restoreErr != nil {
			log.Errorf("failed to restore host netns: %v", restoreErr)
			if err == nil {
				err = fmt.Errorf("failed to restore host netns: %v", restoreErr)
			}
		}
	}()

	if err = f(); err != nil {
		return fmt.Errorf("failed to run func in dae netns: %v", err)
	}
	return
}

func (ns *DaeNetns) setup() (err error) {
	log.Trace("setting up dae netns")

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	if !ns.handlesInitialized {
		ns.hostNs = netns.None()
		ns.daeNs = netns.None()
	}
	if ns.hostNs, err = netns.Get(); err != nil {
		return fmt.Errorf("failed to get host netns: %v", err)
	}
	ns.handlesInitialized = true
	defer func() {
		// Same as With(): the restore must never fail silently, or the
		// thread leaks back into the scheduler pool inside whatever
		// namespace it was last in, and every later guest of that thread
		// inherits the wrong namespace.
		if restoreErr := netns.Set(ns.hostNs); restoreErr != nil {
			log.Errorf("failed to restore host netns: %v", restoreErr)
			if err == nil {
				err = fmt.Errorf("failed to restore host netns: %v", restoreErr)
			}
		}
		// On setup failure, close any open namespace FDs so a retry does not
		// leak descriptors.
		if err != nil {
			if ns.daeNs.IsOpen() {
				_ = ns.daeNs.Close()
				ns.daeNs = netns.None()
			}
			if ns.hostNs.IsOpen() {
				_ = ns.hostNs.Close()
				ns.hostNs = netns.None()
			}
			ns.handlesInitialized = false
		}
	}()

	if err = ns.ensureNetnsAndLo(); err != nil {
		return
	}
	// Preferred path: create the pair with the peer landing directly in daens,
	// so the host namespace never sees a transient dae0peer (every appearance
	// broadcasts an RTM_NEWLINK/DELLINK pair that races netlink watchers).
	// Any failure falls back to the legacy two-step sequence, which keeps the
	// transient window but preserves today's behavior.
	if err = ns.setupVethInNetns(); err != nil {
		log.WithError(err).Warn("failed to create the link pair with the peer directly in the daens namespace; " +
			"falling back to the legacy create-then-move sequence (transient dae0peer window returns)")
		if err = ns.setupVeth(); err != nil {
			return
		}
		ns.releaseNetnsHandle()
		if err = ns.setupNetns(); err != nil {
			return
		}
	} else if err = ns.setupPeerInNetns(); err != nil {
		log.WithError(err).Warn("failed to bring up the peer inside the daens namespace; " +
			"falling back to the legacy create-then-move sequence (transient dae0peer window returns)")
		_ = DeleteLink(HostVethName)
		ns.dae0 = nil
		ns.dae0peer = nil
		if err = ns.setupVeth(); err != nil {
			return
		}
		ns.releaseNetnsHandle()
		if err = ns.setupNetns(); err != nil {
			return
		}
	}
	if err = ns.setupSysctl(); err != nil {
		return
	}
	if err = ns.setupIPv4Datapath(); err != nil {
		return
	}
	if err = ns.setupIPv6Datapath(); err != nil {
		return
	}
	if err = ns.setupRoutingPolicy(); err != nil {
		return
	}
	return
}

func (ns *DaeNetns) setupRoutingPolicy() (err error) {
	if err = netns.Set(ns.daeNs); err != nil {
		return fmt.Errorf("failed to switch to daens: %v", err)
	}
	defer netns.Set(ns.hostNs)

	/// Insert ip rule / ip route.
	var table = 2023

	/** ip table
	ip route add local default dev lo table 2023
	ip -6 route add local default dev lo table 2023
	*/
	routes := []netlink.Route{{
		Scope:     unix.RT_SCOPE_HOST,
		LinkIndex: consts.LoopbackIfIndex,
		Dst: &net.IPNet{
			IP:   []byte{0, 0, 0, 0},
			Mask: net.CIDRMask(0, 32),
		},
		Table: table,
		Type:  unix.RTN_LOCAL,
	}, {
		Scope:     unix.RT_SCOPE_HOST,
		LinkIndex: consts.LoopbackIfIndex,
		Dst: &net.IPNet{
			IP:   []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
			Mask: net.CIDRMask(0, 128),
		},
		Table: table,
		Type:  unix.RTN_LOCAL,
	}}
	for _, route := range routes {
		if err = netlink.RouteAdd(&route); err != nil {
			if len(route.Dst.IP) == net.IPv6len {
				// ipv6
				log.Warnln("IpRouteAdd: Bad IPv6 support. Perhaps your machine disabled IPv6.")
				continue
			}
			return fmt.Errorf("IpRouteAdd: %w", err)
		}
	}

	/** ip rule
	ip rule add fwmark 0x8000000/0x8000000 table 2023 proto kernel
	ip -6 rule add fwmark 0x8000000/0x8000000 table 2023 proto kernel
	*/
	rules := []netlink.Rule{{
		SuppressIfgroup:   -1,
		SuppressPrefixlen: -1,
		Priority:          -1,
		Goto:              -1,
		Flow:              -1,
		Family:            unix.AF_INET,
		Table:             table,
		Mark:              consts.TproxyMark,
		Mask:              &consts.TproxyMark,
		Protocol:          unix.RTPROT_KERNEL,
	}, {
		SuppressIfgroup:   -1,
		SuppressPrefixlen: -1,
		Priority:          -1,
		Goto:              -1,
		Flow:              -1,
		Family:            unix.AF_INET6,
		Table:             table,
		Mark:              consts.TproxyMark,
		Mask:              &consts.TproxyMark,
		Protocol:          unix.RTPROT_KERNEL,
	}}

	for _, rule := range rules {
		if err = netlink.RuleAdd(&rule); err != nil {
			if rule.Family == unix.AF_INET6 {
				// ipv6
				log.Warnln("IpRuleAdd: Bad IPv6 support. Perhaps your machine disabled IPv6 (need CONFIG_IPV6_MULTIPLE_TABLES).")
				continue
			}
			return fmt.Errorf("IpRuleAdd: %w", err)
		}
	}
	return nil
}

var (
	addNetkitPairFn = addNetkitPair
	addVethPairFn   = addVethPair
)

// buildNetkitNewLinkRequest constructs a minimal Linux 6.7+ RTM_NEWLINK request
// for a netkit L2 pair. It intentionally omits IFLA_NETKIT_POLICY,
// IFLA_NETKIT_PEER_POLICY, IFLA_NETKIT_SCRUB, IFLA_NETKIT_PEER_SCRUB, and
// IFLA_TXQLEN (unlike vishvananda/netlink@v1.3.1's addNetkitAttrs, which
// unconditionally emits 6.13+ scrub attrs defaulted to NETKIT_SCRUB_NONE), so
// the kernel applies its defaults across all Linux 6.7+ kernels.
func buildNetkitNewLinkRequest(name, peerName string, peerNsFd int) *nl.NetlinkRequest {
	req := nl.NewNetlinkRequest(unix.RTM_NEWLINK, unix.NLM_F_CREATE|unix.NLM_F_EXCL|unix.NLM_F_ACK)
	req.AddData(nl.NewIfInfomsg(unix.AF_UNSPEC))
	req.AddData(nl.NewRtAttr(unix.IFLA_IFNAME, nl.ZeroTerminated(name)))

	linkInfo := nl.NewRtAttr(unix.IFLA_LINKINFO, nil)
	linkInfo.AddRtAttr(nl.IFLA_INFO_KIND, nl.NonZeroTerminated("netkit"))

	data := linkInfo.AddRtAttr(nl.IFLA_INFO_DATA, nil)
	data.AddRtAttr(nl.IFLA_NETKIT_MODE, nl.Uint32Attr(uint32(netlink.NETKIT_MODE_L2)))

	peer := data.AddRtAttr(nl.IFLA_NETKIT_PEER_INFO, nil)
	nl.NewIfInfomsgChild(peer, unix.AF_UNSPEC)
	peer.AddRtAttr(unix.IFLA_IFNAME, nl.ZeroTerminated(peerName))
	if peerNsFd >= 0 {
		peer.AddRtAttr(unix.IFLA_NET_NS_FD, nl.Uint32Attr(uint32(peerNsFd)))
	}

	req.AddData(linkInfo)
	return req
}

func addNetkitPair(name, peerName string, peerNsFd int) error {
	_, err := buildNetkitNewLinkRequest(name, peerName, peerNsFd).Execute(unix.NETLINK_ROUTE, 0)
	return err
}

func addVethPair(name, peerName string, peerNsFd int) error {
	veth := &netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{
			Name:   name,
			TxQLen: 1000,
		},
		PeerName:   peerName,
		PeerTxQLen: 1000,
	}
	if peerNsFd >= 0 {
		veth.PeerNamespace = netlink.NsFd(peerNsFd)
	}
	return netlink.LinkAdd(veth)
}

func isNetkitUnavailable(err error) bool {
	return errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENOENT)
}

func shouldFallbackFromNetkit(err error) bool {
	return isNetkitUnavailable(err) || errors.Is(err, unix.EINVAL)
}

func addLinkPair(name, peerName string, peerNsFd int) (string, error) {
	netkitErr := addNetkitPairFn(name, peerName, peerNsFd)
	if netkitErr == nil {
		return "netkit", nil
	}
	if !shouldFallbackFromNetkit(netkitErr) {
		return "", fmt.Errorf("create netkit L2 pair %s/%s: %w", name, peerName, netkitErr)
	}
	if isNetkitUnavailable(netkitErr) {
		log.Debugf("netkit unavailable (%v); falling back to veth for %s/%s", netkitErr, name, peerName)
	} else {
		log.WithError(netkitErr).Warnf("failed to create netkit L2 pair %s/%s; falling back to veth", name, peerName)
	}
	if err := addVethPairFn(name, peerName, peerNsFd); err != nil {
		return "", fmt.Errorf("netkit: %w; veth fallback: %w", netkitErr, err)
	}
	return "veth", nil
}

func (ns *DaeNetns) setupVeth() (err error) {
	// ip l a dae0 type netkit mode l2 peer name dae0peer (fallback: veth)
	DeleteLink(HostVethName)
	kind, err := addLinkPair(HostVethName, NsVethName, -1)
	if err != nil {
		return fmt.Errorf("failed to add link pair: %v", err)
	}
	if ns.dae0, err = netlink.LinkByName(HostVethName); err != nil {
		_ = DeleteLink(HostVethName)
		return fmt.Errorf("failed to get link dae0: %v", err)
	}
	if ns.dae0peer, err = netlink.LinkByName(NsVethName); err != nil {
		_ = DeleteLink(HostVethName)
		return fmt.Errorf("failed to get link dae0peer: %v", err)
	}
	// ip l s dae0 up
	if err = netlink.LinkSetUp(ns.dae0); err != nil {
		_ = DeleteLink(HostVethName)
		return fmt.Errorf("failed to set link dae0 up: %v", err)
	}
	log.Infof("Created %s/%s link pair (%s)", HostVethName, NsVethName, kind)
	return
}

// ensureNetnsAndLo creates the daens named namespace and brings its loopback
// up, leaving the calling thread back in the host namespace (setup() holds the
// OS thread for the whole sequence). It is split out of setupNetns so that the
// namespace exists before the veth pair is created, which allows the peer end
// to be born directly inside daens.
func (ns *DaeNetns) ensureNetnsAndLo() (err error) {
	// ip netns a daens (with the stale-mount recovery path)
	_ = DeleteNamedNetns(NsName)
	if ns.daeNs, err = netns.NewNamed(NsName); err != nil {
		return fmt.Errorf("failed to create netns: %v", err)
	}
	ns.handlesInitialized = true
	// NewNamed() switches the thread into the new namespace. Bring its
	// loopback up HERE: netlink link lookups resolve against the current
	// netns, so a LinkByName("lo") after returning to the host namespace
	// would find the host's lo (already up, a silent no-op) and leave daens'
	// lo down — the "Nexthop device is not up" failure of the v6 local route
	// in setupRoutingPolicy follows from exactly that.
	lo, err := netlink.LinkByName("lo")
	if err != nil {
		return fmt.Errorf("failed to get link lo: %v", err)
	}
	// (ip net e daens) ip l s lo up
	if err = netlink.LinkSetUp(lo); err != nil {
		return fmt.Errorf("failed to set link lo up: %v", err)
	}
	if err = netns.Set(ns.hostNs); err != nil {
		return fmt.Errorf("failed to switch to host netns: %v", err)
	}
	return
}

// releaseNetnsHandle closes the daens handle opened by ensureNetnsAndLo when
// the legacy fallback is about to re-create the namespace via setupNetns;
// otherwise the superseded handle would leak. Only meaningful on a setup()
// path: a bare DaeNetns zero-value daeNs handle reads as open (fd 0), which
// must never be closed, hence the handlesInitialized guard.
func (ns *DaeNetns) releaseNetnsHandle() {
	if !ns.handlesInitialized || !ns.daeNs.IsOpen() {
		return
	}
	_ = ns.daeNs.Close()
	ns.daeNs = netns.None()
}

// setupVethInNetns creates the link pair (netkit L2 on Linux 6.7+, fallback to
// veth) with the peer born directly inside the daens namespace via
// IFLA_NET_NS_FD nested in the peer attributes, so the host namespace never
// sees a link named dae0peer and there is no RTM_NEWLINK broadcast for it at
// all. It only brings up the host end; the peer end is brought up later by
// setupPeerInNetns. On failure the caller falls back to the legacy
// create-then-move sequence.
func (ns *DaeNetns) setupVethInNetns() (err error) {
	// Prefer a netkit L2 pair (Linux 6.7+) with the peer born directly inside
	// daens, falling back to veth when unavailable or rejected.
	_ = DeleteLink(HostVethName)
	kind, err := addLinkPair(HostVethName, NsVethName, int(ns.daeNs))
	if err != nil {
		return fmt.Errorf("failed to add link pair with peer in netns: %v", err)
	}
	if ns.dae0, err = netlink.LinkByName(HostVethName); err != nil {
		_ = DeleteLink(HostVethName)
		return fmt.Errorf("failed to get link dae0: %v", err)
	}
	// ip l s dae0 up
	if err = netlink.LinkSetUp(ns.dae0); err != nil {
		_ = DeleteLink(HostVethName)
		return fmt.Errorf("failed to set link dae0 up: %v", err)
	}
	log.Infof("Created %s/%s link pair (%s)", HostVethName, NsVethName, kind)
	return
}

// setupPeerInNetns brings up the peer end inside daens and re-fetches its link
// (for the latest MAC address).
func (ns *DaeNetns) setupPeerInNetns() (err error) {
	if err = netns.Set(ns.daeNs); err != nil {
		return fmt.Errorf("failed to switch to daens: %v", err)
	}
	defer func() { _ = netns.Set(ns.hostNs) }()
	// (ip net e daens) ip l s dae0peer up
	if ns.dae0peer, err = netlink.LinkByName(NsVethName); err != nil {
		return fmt.Errorf("failed to get link dae0peer in daens: %v", err)
	}
	if err = netlink.LinkSetUp(ns.dae0peer); err != nil {
		return fmt.Errorf("failed to set link dae0peer up: %v", err)
	}
	// re-fetch dae0peer to make sure we have the latest mac address
	if ns.dae0peer, err = netlink.LinkByName(NsVethName); err != nil {
		return fmt.Errorf("failed to get link dae0peer: %v", err)
	}
	return
}

func (ns *DaeNetns) setupNetns() (err error) {
	// ip netns a daens
	DeleteNamedNetns(NsName)
	ns.daeNs, err = netns.NewNamed(NsName)
	if err != nil {
		return fmt.Errorf("failed to create netns: %v", err)
	}
	// NewNamed() will switch to the new netns, switch back to host netns
	if err = netns.Set(ns.hostNs); err != nil {
		return fmt.Errorf("failed to switch to host netns: %v", err)
	}
	// ip l s dae0peer netns daens
	if err = netlink.LinkSetNsFd(ns.dae0peer, int(ns.daeNs)); err != nil {
		return fmt.Errorf("failed to move dae0peer to daens: %v", err)
	}

	if err = netns.Set(ns.daeNs); err != nil {
		return fmt.Errorf("failed to switch to daens: %v", err)
	}
	defer netns.Set(ns.hostNs)
	// (ip net e daens) ip l s dae0peer up
	if err = netlink.LinkSetUp(ns.dae0peer); err != nil {
		return fmt.Errorf("failed to set link dae0peer up: %v", err)
	}
	// re-fetch dae0peer to make sure we have the latest mac address
	if ns.dae0peer, err = netlink.LinkByName(NsVethName); err != nil {
		return fmt.Errorf("failed to get link dae0peer: %v", err)
	}
	lo, err := netlink.LinkByName("lo")
	if err != nil {
		return fmt.Errorf("failed to get link lo: %v", err)
	}
	// (ip net e daens) ip l s lo up
	if err = netlink.LinkSetUp(lo); err != nil {
		return fmt.Errorf("failed to set link lo up: %v", err)
	}
	return
}

func (ns *DaeNetns) setupSysctl() (err error) {
	// sysctl net.ipv6.conf.dae0.disable_ipv6=0
	if err = SysctlKeyf("net.ipv6.conf.%s.disable_ipv6", HostVethName).Set("0", true); err != nil {
		return fmt.Errorf("failed to set disable_ipv6 for dae0: %v", err)
	}
	// sysctl net.ipv6.conf.dae0.forwarding=1
	if err = SysctlKeyf("net.ipv6.conf.%s.forwarding", HostVethName).Set("1", true); err != nil {
		return fmt.Errorf("failed to set forwarding for dae0: %v", err)
	}

	if err = netns.Set(ns.daeNs); err != nil {
		return fmt.Errorf("failed to switch to daens: %v", err)
	}
	defer netns.Set(ns.hostNs)

	// *_early_demux is not mandatory, but it's recommended to enable it for better performance
	SysctlKeyf("net.ipv4.tcp_early_demux").Set("1", false)
	SysctlKeyf("net.ipv4.ip_early_demux").Set("1", false)

	// Reverse-path filtering in daens can reject locally generated proxied IPv4
	// traffic before the TProxy socket receives it. Linux uses the stricter of
	// conf/all and conf/<interface>, so both values must be disabled here.
	if err = SysctlKeyf("net.ipv4.conf.all.rp_filter").Set("0", false); err != nil {
		return fmt.Errorf("failed to set rp_filter for all in daens: %v", err)
	}
	if err = SysctlKeyf("net.ipv4.conf.%s.rp_filter", NsVethName).Set("0", false); err != nil {
		return fmt.Errorf("failed to set rp_filter for dae0peer: %v", err)
	}

	// (ip net e daens) sysctl net.ipv4.conf.dae0peer.accept_local=1
	// This is to prevent kernel from dropping skb due to "martian source" check: https://elixir.bootlin.com/linux/v6.6/source/net/ipv4/fib_frontend.c#L381
	if err = SysctlKeyf("net.ipv4.conf.%s.accept_local", NsVethName).Set("1", false); err != nil {
		return fmt.Errorf("failed to set accept_local for dae0peer: %v", err)
	}

	// Disable TCP handshake shortcuts inside daens so passive sock_ops sees
	// exact client ISN = ops->rcv_nxt - 1 and never migrates reqsk across
	// SO_REUSEPORT listeners. Always pass watch=false inside daens.
	ns.netnsCookie = 0
	tfoKey := SysctlKeyf("net.ipv4.tcp_fastopen")
	if tfoErr := tfoKey.Set("0", false); tfoErr != nil {
		log.Warnf("failed to disable net.ipv4.tcp_fastopen in daens; sock_ops TCP binding disabled: %v", tfoErr)
		return nil
	}
	if tfoVal, getErr := tfoKey.Get(); getErr != nil || strings.TrimSpace(tfoVal) != "0" {
		log.Warnf("net.ipv4.tcp_fastopen in daens is %q (err=%v); sock_ops TCP binding disabled", strings.TrimSpace(tfoVal), getErr)
		return nil
	}
	for _, optKey := range []string{"net.ipv4.tcp_migrate_req", "net.ipv4.tcp_syncookies"} {
		if optErr := SysctlKeyf("%s", optKey).Set("0", false); optErr != nil && !os.IsNotExist(optErr) {
			log.Warnf("failed to disable %s in daens: %v", optKey, optErr)
		}
	}
	if cookie, cookieErr := queryCurrentNetnsCookie(); cookieErr != nil {
		log.Warnf("failed to query SO_NETNS_COOKIE for daens; sock_ops TCP binding disabled: %v", cookieErr)
	} else {
		ns.netnsCookie = cookie
	}
	return
}

func queryCurrentNetnsCookie() (uint64, error) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return 0, err
	}
	defer unix.Close(fd)
	cookie, err := unix.GetsockoptUint64(fd, unix.SOL_SOCKET, unix.SO_NETNS_COOKIE)
	if err != nil {
		return 0, err
	}
	if cookie == 0 {
		return 0, errors.New("kernel returned zero netns cookie")
	}
	return cookie, nil
}

func (ns *DaeNetns) setupIPv4Datapath() (err error) {
	if err = netns.Set(ns.daeNs); err != nil {
		return fmt.Errorf("failed to switch to daens: %v", err)
	}
	defer netns.Set(ns.hostNs)

	// (ip net e daens) ip a a 169.254.0.11 dev dae0peer
	// Although transparent UDP socket doesn't use this IP, it's still needed to make proper L3 header
	ip, ipNet, err := net.ParseCIDR("169.254.0.11/32")
	if err != nil {
		return fmt.Errorf("failed to parse ip 169.254.0.11: %v", err)
	}
	ipNet.IP = ip
	if err = netlink.AddrAdd(ns.dae0peer, &netlink.Addr{IPNet: ipNet}); err != nil {
		return fmt.Errorf("failed to add v4 addr to dae0peer: %v", err)
	}
	// (ip net e daens) ip r a 169.254.0.1 dev dae0peer
	// 169.254.0.1 is the link-local address used for ARP caching
	if err = netlink.RouteAdd(&netlink.Route{
		LinkIndex: ns.dae0peer.Attrs().Index,
		Dst:       &net.IPNet{IP: net.ParseIP("169.254.0.1"), Mask: net.CIDRMask(32, 32)},
		Gw:        nil,
		Scope:     netlink.SCOPE_LINK,
	}); err != nil {
		return fmt.Errorf("failed to add v4 route1 to dae0peer: %v", err)
	}
	// (ip net e daens) ip r a default via 169.254.0.1 dev dae0peer
	if err = netlink.RouteAdd(&netlink.Route{
		LinkIndex: ns.dae0peer.Attrs().Index,
		Dst:       &net.IPNet{IP: net.IPv4(0, 0, 0, 0), Mask: net.CIDRMask(0, 32)},
		Gw:        net.ParseIP("169.254.0.1"),
	}); err != nil {
		return fmt.Errorf("failed to add v4 route2 to dae0peer: %v", err)
	}
	// (ip net e daens) ip n r 169.254.0.1 dev dae0peer lladdr $mac_dae0 nud permanent
	if err = netlink.NeighSet(&netlink.Neigh{
		IP:           net.ParseIP("169.254.0.1"),
		HardwareAddr: ns.dae0.Attrs().HardwareAddr,
		LinkIndex:    ns.dae0peer.Attrs().Index,
		State:        netlink.NUD_PERMANENT,
	}); err != nil {
		return fmt.Errorf("failed to add neigh to dae0peer: %v", err)
	}
	return
}

func (ns *DaeNetns) setupIPv6Datapath() (err error) {
	// ip -6 a a fe80::ecee:eeff:feee:eeee/128 dev dae0 scope link
	// fe80::ecee:eeff:feee:eeee/128 is the link-local address used for L2 NDP addressing
	if err = netlink.AddrAdd(ns.dae0, &netlink.Addr{
		IPNet: &net.IPNet{
			IP:   net.ParseIP("fe80::ecee:eeff:feee:eeee"),
			Mask: net.CIDRMask(128, 128),
		},
	}); err != nil {
		return fmt.Errorf("failed to add v6 addr to dae0: %v", err)
	}

	if err = netns.Set(ns.daeNs); err != nil {
		return fmt.Errorf("failed to switch to daens: %v", err)
	}
	defer netns.Set(ns.hostNs)

	// (ip net e daens) ip -6 r a default via fe80::ecee:eeff:feee:eeee dev dae0peer
	if err = netlink.RouteAdd(&netlink.Route{
		LinkIndex: ns.dae0peer.Attrs().Index,
		Dst:       &net.IPNet{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)},
		Gw:        net.ParseIP("fe80::ecee:eeff:feee:eeee"),
	}); err != nil {
		return fmt.Errorf("failed to add v6 route to dae0peer: %v", err)
	}
	// (ip net e daens) ip n r fe80::ecee:eeff:feee:eeee dev dae0peer lladdr $mac_dae0 nud permanent
	if err = netlink.NeighSet(&netlink.Neigh{
		IP:           net.ParseIP("fe80::ecee:eeff:feee:eeee"),
		HardwareAddr: ns.dae0.Attrs().HardwareAddr,
		LinkIndex:    ns.dae0peer.Attrs().Index,
		State:        netlink.NUD_PERMANENT,
	}); err != nil {
		return fmt.Errorf("failed to add neigh to dae0peer: %v", err)
	}
	return
}

func DeleteNamedNetns(name string) error {
	namedPath := path.Join("/run/netns", name)
	// Try a synchronous unmount first; MNT_DETACH alone is lazy and may leave
	// the mount point behind (os.Remove then fails with EBUSY), which leaks
	// /run/netns/<name> and breaks a subsequent restart. Fall back to lazy
	// unmount only if the synchronous one fails (e.g. device busy).
	if err := unix.Unmount(namedPath, 0); err != nil {
		_ = unix.Unmount(namedPath, unix.MNT_DETACH)
	}
	return os.Remove(namedPath)
}

func DeleteLink(name string) error {
	link, err := netlink.LinkByName(name)
	if err == nil {
		return netlink.LinkDel(link)
	}
	return err
}
