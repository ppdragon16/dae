/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"context"
	"errors"
	"math/bits"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/cilium/ebpf"
	ciliumLink "github.com/cilium/ebpf/link"
	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component"
	internal "github.com/daeuniverse/dae/pkg/ebpf_internal"
	log "github.com/daeuniverse/dae/pkg/logger"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// coreFlip should be 0 or 1
var coreFlip = 0
var exitHandlerClose func() error

type filterDeferKey struct {
	linkIndex int
	parent    uint32
	handle    uint32
}

type controlPlaneCore struct {
	mu sync.Mutex

	deferFuncs   []func() error
	filterDefers map[filterDeferKey]func() error
	bpf          *bpfState

	kernelVersion *internal.Version

	flip       int
	isReload   bool
	bpfEjected bool

	// IP -> per-rule match state. Single source of truth for both
	// domain_bump_map and domain_routing_map in eBPF; pushed verbatim
	// to the kernel on every change so the two states stay in sync.
	// domainStates is guarded by domainStateMu; reuse key/value scratch storage
	// for zero-alloc cilium/ebpf unsafe.Pointer map operations.
	domainStates     map[netip.Addr]*domainState
	domainStateMu    sync.RWMutex
	domainKeyScratch [4]uint32
	domainValScratch bpfDomainRouting

	// domainBitLength is the number of rule-index slots a domainState.matched
	// slice needs (max domain rule index + 1). Set from the routing matcher
	// once it is built; sized lazily per domainState so a small config does
	// not waste ~4KB per IP.
	domainBitLength int
	// domainMapOps is an optional test hook replacing BPF map updates/deletes
	// for domain_bump_map and domain_routing_map.
	domainMapOps *domainMapOps

	closed context.Context
	close  context.CancelFunc
	ifmgr  *component.InterfaceManager

	// connectivityMu serializes updates to bpf.OutboundConnectivityMap across
	// selector health callbacks, SetRedirect/rebuildOutboundRedirects, and
	// UpdateGlobal refreshes. outboundRedirectsSnap mirrors the owning
	// ControlPlane's lock-free redirect table.
	// connectivitySuppressed suppresses BPF connectivity writes while a reload
	// candidate is still validating userspace state before cutover.
	connectivityMu         sync.Mutex
	connectivitySuppressed atomic.Bool
	outboundRedirectsSnap  atomic.Pointer[outboundRedirectTable]
	// connectivityWriter is a test hook replacing bpf.OutboundConnectivityMap.Update.
	connectivityWriter func(outbound uint8, networkType *common.NetworkType, value uint32) error

	// tcpBindingAttached is true while the root-cgroup sock_ops hook is attached.
	tcpBindingAttached atomic.Bool
	// tcpBindingLookupFn is an optional test seam replacing TcpSocketBindingMap.Lookup.
	tcpBindingLookupFn func(fd int32, out *bpfTcpSocketBinding) error

	// TCX link state (Linux 6.6+, falls back to legacy clsact qdisc when false).
	useTCX         bool
	pinTcxLinks    bool
	tcxPinDir      string
	tcxLinks       map[tcxSlotKey]*tcxBinding
	staleTcxPins   map[tcxSlotKey][]staleTcxPin
	bpffsMountedFn func(string) bool
}

func newControlPlaneCore(
	bpf *bpfState,
	kernelVersion *internal.Version,
	isReload bool,
) *controlPlaneCore {
	if isReload {
		coreFlip = coreFlip&1 ^ 1
	}
	var deferFuncs []func() error
	if !isReload && bpf != nil {
		deferFuncs = append(deferFuncs, bpf.Close)
	}
	closed, toClose := context.WithCancel(context.Background())
	ifmgr := component.NewInterfaceManager()
	deferFuncs = append(deferFuncs, ifmgr.Close)
	core := &controlPlaneCore{
		deferFuncs:    deferFuncs,
		filterDefers:  make(map[filterDeferKey]func() error),
		bpf:           bpf,
		kernelVersion: kernelVersion,
		flip:          coreFlip,
		isReload:      isReload,
		bpfEjected:    isReload || bpf == nil,
		ifmgr:         ifmgr,
		domainStates:  make(map[netip.Addr]*domainState),
		closed:        closed,
		close:         toClose,
	}
	if isReload || bpf == nil {
		core.connectivitySuppressed.Store(true)
	}
	if bpf != nil {
		core.registerDae0IfindexWatcher()
	}

	return core
}

// attachLoadedBpf hands a cold-started bpfState (loaded concurrently with
// userspace setup) into core's lifecycle and initializes the dae0 ifindex map.
func (c *controlPlaneCore) attachLoadedBpf(bpf *bpfState) {
	c.mu.Lock()
	c.bpf = bpf
	if !c.isReload && bpf != nil {
		// Keep bpf.Close at index 0 to match newControlPlaneCore/EjectBpf/InjectBpf:
		// Close() runs deferFuncs in reverse order (ifmgr.Close before bpf.Close),
		// and EjectBpf() drops index 0 when handing bpf off to a reloaded core.
		c.deferFuncs = append([]func() error{bpf.Close}, c.deferFuncs...)
		c.bpfEjected = false
	}
	c.mu.Unlock()
	if bpf != nil {
		c.registerDae0IfindexWatcher()
	}
}

func (c *controlPlaneCore) registerDae0IfindexWatcher() {
	// Hot-update dae0 ifindex via dae_ifindex_map when the kernel recreates
	// the device and assigns a new ifindex. Previously this required a full
	// dae restart (SIGUSR1 reload reuses bpfObjects and does NOT refresh
	// PARAM.dae0_ifindex).
	c.ifmgr.Register(HostVethName,
		func(link netlink.Link) {
			// initCallback: set initial ifindex in the runtime map.
			bpf := c.bpf
			if bpf == nil || bpf.DaeIfindexMap == nil {
				return
			}
			if err := bpf.DaeIfindexMap.Update(uint32(0), uint32(link.Attrs().Index), ebpf.UpdateAny); err != nil {
				log.Errorf("Failed to init dae_ifindex_map: %v", err)
			}
		},
		func(link netlink.Link) {
			// newCallback: dae0 was recreated; hot-update if it drifted.
			newIfindex := uint32(link.Attrs().Index)
			bpf := c.bpf
			if bpf == nil || bpf.DaeIfindexMap == nil {
				return
			}
			var currentIfindex uint32
			if err := bpf.DaeIfindexMap.Lookup(uint32(0), &currentIfindex); err != nil {
				currentIfindex = 0
			}
			if newIfindex == currentIfindex {
				return
			}
			if err := bpf.DaeIfindexMap.Update(uint32(0), newIfindex, ebpf.UpdateAny); err != nil {
				log.Errorf("Failed to update dae_ifindex_map: %v", err)
			} else {
				log.Warnf("dae0 ifindex drift detected and recovered: %d -> %d", currentIfindex, newIfindex)
			}
		},
		nil,
	)
}

func (c *controlPlaneCore) Flip() {
	coreFlip = coreFlip&1 ^ 1
}
func (c *controlPlaneCore) Close() (err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	select {
	case <-c.closed.Done():
		return nil
	default:
	}
	// The datapath event consumer owns a ringbuf reader over this bpf state's
	// map, so it has to stop before the objects are closed -- and only when this
	// core is the one tearing the state down. A reload ejects the bpf state into
	// its successor, which keeps the same reader running (see
	// datapathEventConsumer's ownership note).
	if !c.bpfEjected {
		stopDatapathEventConsumer()
	}
	// Invoke TCX/filter cleanup hooks before deferFuncs (ifmgr.Close / bpf.Close),
	// then run deferFuncs in reverse order. Copy-drop-run so closures don't
	// stay rooted through a retired core.
	if tcxErr := c.closeTcxLinksLocked(); tcxErr != nil {
		err = tcxErr
	}
	pendingFilters := c.filterDefers
	c.filterDefers = nil
	pending := c.deferFuncs
	c.deferFuncs = nil
	for _, v := range pendingFilters {
		if e := v(); e != nil {
			if err != nil {
				err = common.Errf("%w; %v", err, e)
			} else {
				err = e
			}
		}
	}
	for _, v := range slices.Backward(pending) {
		if e := v(); e != nil {
			// Combine errors.
			if err != nil {
				err = common.Errf("%w; %v", err, e)
			} else {
				err = e
			}
		}
	}
	c.close()
	return err
}

func linkHdrLenFromLink(link netlink.Link) uint32 {
	attrs := link.Attrs()
	switch attrs.EncapType {
	case "none", "ipip", "tunnel6", "sit", "ppp", "tun", "rawip", "unknown519", "gre", "ip6gre", "unknown823":
		// unknown519 is ARPHRD_RAWIP (519) and unknown823 is ARPHRD_IP6GRE (823)
		// in vishvananda/netlink v1.3.1. GRE/IP6GRE are always L3 raw-IP devices
		// even when IFF_BROADCAST is set (multicast-remote GRE); gretap and
		// ip6gretap use ARPHRD_ETHER ("ether").
		return consts.LinkHdrLen_None
	case "ether":
		return consts.LinkHdrLen_Ethernet
	default:
		log.Warnf("Maybe unsupported link type %v, using default link header length", attrs.EncapType)
		return consts.LinkHdrLen_Ethernet
	}
}

func addQdiscLink(link netlink.Link) error {
	qdisc := &netlink.GenericQdisc{
		QdiscAttrs: netlink.QdiscAttrs{
			LinkIndex: link.Attrs().Index,
			Handle:    netlink.MakeHandle(0xffff, 0),
			Parent:    netlink.HANDLE_CLSACT,
		},
		QdiscType: "clsact",
	}
	if err := netlink.QdiscReplace(qdisc); err != nil {
		return common.Errf("cannot replace clsact qdisc: %w", err)
	}
	return nil
}

// attachBpfFilter replaces a TC BPF filter with make-before-break reload
// semantics (cleaning up the sibling flip slot) and registers its teardown.
// withNetns may be nil when operating in the host network namespace.
func (c *controlPlaneCore) attachBpfFilter(
	ifname string,
	filter *netlink.BpfFilter,
	withNetns func(func() error) error,
	registerByKey bool,
	ignoreNotExistOnDel bool,
) error {
	run := func(fn func() error) error {
		if withNetns != nil {
			return withNetns(fn)
		}
		return fn()
	}
	flipped := *filter
	flipped.FilterAttrs.Handle ^= 1

	_ = run(func() error { return netlink.FilterDel(filter) })
	if !c.isReload {
		// Clean up thoroughly.
		_ = run(func() error { return netlink.FilterDel(&flipped) })
	}
	if err := run(func() error { return netlink.FilterAdd(filter) }); err != nil {
		return common.Errf("cannot attach ebpf object to filter %v: %w", filter.Name, err)
	}
	if c.isReload {
		// make-before-break: the new generation's filter is attached above;
		// reload reuses the same BPF program, so both flip handles point at
		// the same program and deleting the previous generation's flipped
		// filter now leaves no datapath gap. (Port of upstream #1047.)
		if err := run(func() error { return netlink.FilterDel(&flipped) }); err != nil &&
			!errors.Is(err, unix.ENOENT) && !errors.Is(err, unix.ESRCH) {
			log.WithError(err).Warn("failed to delete the previous generation's flipped filter")
		}
	}
	cleanup := func() error {
		err := run(func() error { return netlink.FilterDel(filter) })
		if err != nil && (!ignoreNotExistOnDel || !os.IsNotExist(err)) {
			return common.Errf("FilterDel(%v:%v): %w", ifname, filter.Name, err)
		}
		return nil
	}
	if registerByKey {
		c.registerFilterDeferLocked(filter.FilterAttrs, cleanup)
	} else {
		c.deferFuncs = append(c.deferFuncs, cleanup)
	}
	return nil
}

// bindLan automatically configures kernel parameters and bind to lan interface `ifname`.
// bindLan supports lazy-bind if interface `ifname` is not found.
// bindLan supports rebinding when the interface `ifname` is detected in the future.
func (c *controlPlaneCore) bindLan(ifname string, autoConfigKernelParameter bool) {
	initlinkCallback := func(link netlink.Link) {
		if link.Attrs().Name == HostVethName {
			return
		}
		if autoConfigKernelParameter {
			SetSendRedirects(link.Attrs().Name, "0")
			SetForwarding(link.Attrs().Name, "1")
		}
		if err := c._bindLan(link.Attrs().Name); err != nil {
			log.Errorf("bindLan: %v", err)
		}
	}
	newlinkCallback := func(link netlink.Link) {
		if link.Attrs().Name == HostVethName {
			return
		}
		log.Warnf("New link creation of '%v' is detected. Bind LAN program to it.", link.Attrs().Name)
		if !c.useTCX {
			if err := addQdiscLink(link); err != nil {
				log.Errorf("addQdisc: %v", err)
				return
			}
		}
		initlinkCallback(link)
	}
	dellinkCallback := func(link netlink.Link) {
		if link.Attrs().Name == HostVethName {
			return
		}
		if c.useTCX {
			c.detachTcxForIfindex(link.Attrs().Index)
		}
		log.Warnf("Link deletion of '%v' is detected. Bind LAN program to it once it is re-created.", link.Attrs().Name)
	}
	c.ifmgr.RegisterWithPattern(ifname, initlinkCallback, newlinkCallback, dellinkCallback)
}

func (c *controlPlaneCore) _bindLan(ifname string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	select {
	case <-c.closed.Done():
		return nil
	default:
	}
	log.Infof("Bind to LAN: %v", ifname)

	link, err := netlink.LinkByName(ifname)
	if err != nil {
		return err
	}
	if err = CheckIpforward(ifname); err != nil {
		return err
	}
	if err = CheckSendRedirects(ifname); err != nil {
		return err
	}
	linkHdrLen := linkHdrLenFromLink(link)
	if c.useTCX {
		inProg := c.bpf.bpfPrograms.LanIngressL3
		egProg := c.bpf.bpfPrograms.LanEgressL3
		if linkHdrLen > 0 {
			inProg = c.bpf.bpfPrograms.LanIngressL2
			egProg = c.bpf.bpfPrograms.LanEgressL2
		}
		ifindex := link.Attrs().Index
		if err := c.attachTcxLocked(ifname, ifindex, tcxRoleLanIngress, ebpf.AttachTCXIngress, inProg, ciliumLink.Tail(), nil); err != nil {
			return err
		}
		// Keep lan_egress before wan_egress on shared LAN+WAN interfaces,
		// checking live links first and unconsumed stale pins on cold start.
		var egAnchor ciliumLink.Anchor = ciliumLink.Tail()
		wanSlot := tcxSlotKey{ifindex: ifindex, role: tcxRoleWanEgress}
		if wan, ok := c.tcxLinks[wanSlot]; ok && wan.link != nil {
			egAnchor = ciliumLink.BeforeLink(wan.link)
		} else if !c.isReload {
			if stale, ok := c.peekStaleTcxPinLocked(wanSlot, ebpf.AttachTCXEgress); ok && stale.link != nil {
				egAnchor = ciliumLink.BeforeLink(stale.link)
			}
		}
		if err := c.attachTcxLocked(ifname, ifindex, tcxRoleLanEgress, ebpf.AttachTCXEgress, egProg, egAnchor, nil); err != nil {
			return err
		}
		if !c.isReload {
			deleteLegacyClsactHandles(ifindex, netlink.HANDLE_MIN_INGRESS, 0x2023, 2, []uint16{0b100, 0b101}, nil)
			deleteLegacyClsactHandles(ifindex, netlink.HANDLE_MIN_EGRESS, 0x2023, 1, []uint16{0b010, 0b011}, nil)
		}
		return nil
	}
	_ = addQdiscLink(link)

	// Insert filters.
	filterIngress := &netlink.BpfFilter{
		FilterAttrs: netlink.FilterAttrs{
			LinkIndex: link.Attrs().Index,
			Parent:    netlink.HANDLE_MIN_INGRESS,
			Handle:    netlink.MakeHandle(0x2023, 0b100+uint16(c.flip)),
			Protocol:  unix.ETH_P_ALL,
			// Priority should be behind of WAN's
			Priority: 2,
		},
		Name:         consts.AppName + "_lan_ingress",
		DirectAction: true,
	}
	if linkHdrLen > 0 {
		filterIngress.Fd = c.bpf.bpfPrograms.LanIngressL2.FD()
		filterIngress.Name += "_l2"
	} else {
		filterIngress.Fd = c.bpf.bpfPrograms.LanIngressL3.FD()
		filterIngress.Name += "_l3"
	}
	if err := c.attachBpfFilter(ifname, filterIngress, nil, true, false); err != nil {
		return err
	}

	filterEgress := &netlink.BpfFilter{
		FilterAttrs: netlink.FilterAttrs{
			LinkIndex: link.Attrs().Index,
			Parent:    netlink.HANDLE_MIN_EGRESS,
			Handle:    netlink.MakeHandle(0x2023, 0b010+uint16(c.flip)),
			Protocol:  unix.ETH_P_ALL,
			// Priority should be front of WAN's
			Priority: 1,
		},
		Name:         consts.AppName + "_lan_egress",
		DirectAction: true,
	}
	if linkHdrLen > 0 {
		filterEgress.Fd = c.bpf.bpfPrograms.LanEgressL2.FD()
		filterEgress.Name += "_l2"
	} else {
		filterEgress.Fd = c.bpf.bpfPrograms.LanEgressL3.FD()
		filterEgress.Name += "_l3"
	}
	return c.attachBpfFilter(ifname, filterEgress, nil, true, false)
}

func (c *controlPlaneCore) setupSkPidMonitor() error {
	/// Set-up SrcPidMapper.
	/// Attach programs to support pname routing.
	// Get the first-mounted cgroupv2 path.
	cgroupPath, err := detectCgroupPath()
	if err != nil {
		return err
	}
	// Bind cg programs
	type cgProg struct {
		Name   string
		Prog   *ebpf.Program
		Attach ebpf.AttachType
	}
	cgProgs := []cgProg{
		{Name: "sock_create", Prog: c.bpf.TproxyWanCgSockCreate, Attach: ebpf.AttachCGroupInetSockCreate},
		{Name: "connect4", Prog: c.bpf.TproxyWanCgConnect4, Attach: ebpf.AttachCGroupInet4Connect},
		{Name: "connect6", Prog: c.bpf.TproxyWanCgConnect6, Attach: ebpf.AttachCGroupInet6Connect},
		{Name: "sendmsg4", Prog: c.bpf.TproxyWanCgSendmsg4, Attach: ebpf.AttachCGroupUDP4Sendmsg},
		{Name: "sendmsg6", Prog: c.bpf.TproxyWanCgSendmsg6, Attach: ebpf.AttachCGroupUDP6Sendmsg},
	}
	for _, prog := range cgProgs {
		attached, err := ciliumLink.AttachCgroup(ciliumLink.CgroupOptions{
			Path:    cgroupPath,
			Attach:  prog.Attach,
			Program: prog.Prog,
		})
		if err != nil {
			return common.Wrap(err, "AttachCgroup: %v", prog.Prog.String())
		}
		// Name the exact hook in the teardown error: a stale blanket
		// "inet6Bind.Close()" wrap points at a program that does not
		// exist, and six of those leave the failing hook unidentifiable.
		// (Port of kdae 79cb5c07.)
		c.deferFuncs = append(c.deferFuncs, func() error {
			return common.Wrap(attached.Close(), "cgroup detach %v", prog.Name)
		})
	}
	return nil
}

func (c *controlPlaneCore) setupTcpPassiveSockOps() error {
	if c == nil || c.bpf == nil || c.bpf.TproxyTcpPassive == nil {
		return nil
	}
	if GetDaeNetns().NetnsCookie() == 0 {
		return nil
	}
	cgroupPath, err := detectCgroupPath()
	if err != nil {
		return err
	}
	attached, err := ciliumLink.AttachCgroup(ciliumLink.CgroupOptions{
		Path:    cgroupPath,
		Attach:  ebpf.AttachCGroupSockOps,
		Program: c.bpf.TproxyTcpPassive,
	})
	if err != nil {
		return common.Wrap(err, "AttachCgroup: %v", c.bpf.TproxyTcpPassive.String())
	}
	c.tcpBindingAttached.Store(true)
	c.deferFuncs = append(c.deferFuncs, func() error {
		c.tcpBindingAttached.Store(false)
		return common.Wrap(attached.Close(), "cgroup detach tcp_passive_sockops")
	})
	return nil
}

func (c *controlPlaneCore) setupExitHandler() (err error) {
	if exitHandlerClose != nil {
		exitHandlerClose()
	}
	link, err := ciliumLink.Tracepoint("sched", "sched_process_exit", c.bpf.HandleExit, nil)
	if err != nil {
		return common.Errf("Tracepoint: %w", err)
	}
	exitHandlerClose = link.Close
	return nil
}

// bindWan supports lazy-bind if interface `ifname` is not found.
// bindWan supports rebinding when the interface `ifname` is detected in the future.
func (c *controlPlaneCore) bindWan(ifname string) {
	initlinkCallback := func(link netlink.Link) {
		if link.Attrs().Name == HostVethName {
			return
		}
		if err := c._bindWan(link.Attrs().Name); err != nil {
			log.Errorf("bindWan: %v", err)
		}
	}
	newlinkCallback := func(link netlink.Link) {
		if link.Attrs().Name == HostVethName {
			return
		}
		log.Warnf("New link creation of '%v' is detected. Bind WAN program to it.", link.Attrs().Name)
		if !c.useTCX {
			if err := addQdiscLink(link); err != nil {
				log.Errorf("addQdisc: %v", err)
				return
			}
		}
		initlinkCallback(link)
	}
	dellinkCallback := func(link netlink.Link) {
		if link.Attrs().Name == HostVethName {
			return
		}
		if c.useTCX {
			c.detachTcxForIfindex(link.Attrs().Index)
		}
		log.Warnf("Link deletion of '%v' is detected. Bind WAN program to it once it is re-created.", link.Attrs().Name)
	}
	c.ifmgr.RegisterWithPattern(ifname, initlinkCallback, newlinkCallback, dellinkCallback)
}

func (c *controlPlaneCore) _bindWan(ifname string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	select {
	case <-c.closed.Done():
		return nil
	default:
	}
	log.Infof("Bind to WAN: %v", ifname)
	link, err := netlink.LinkByName(ifname)
	if err != nil {
		return err
	}
	if link.Attrs().Index == consts.LoopbackIfIndex {
		return common.Errf("cannot bind to loopback interface")
	}
	linkHdrLen := linkHdrLenFromLink(link)
	if c.useTCX {
		egProg := c.bpf.bpfPrograms.TproxyWanEgressL3
		if linkHdrLen > 0 {
			egProg = c.bpf.bpfPrograms.TproxyWanEgressL2
		}
		ifindex := link.Attrs().Index
		if err := c.attachTcxLocked(ifname, ifindex, tcxRoleWanEgress, ebpf.AttachTCXEgress, egProg, ciliumLink.Tail(), nil); err != nil {
			return err
		}
		if !c.isReload {
			deleteLegacyClsactHandles(ifindex, netlink.HANDLE_MIN_EGRESS, 0x2023, 2, []uint16{0b100, 0b101}, nil)
			deleteLegacyClsactHandles(ifindex, netlink.HANDLE_MIN_INGRESS, 0x2023, 1, []uint16{0b010, 0b011}, nil)
		}
		return nil
	}
	_ = addQdiscLink(link)

	/// Set-up WAN ingress/egress TC programs.
	// Insert TC filters
	filterEgress := &netlink.BpfFilter{
		FilterAttrs: netlink.FilterAttrs{
			LinkIndex: link.Attrs().Index,
			Parent:    netlink.HANDLE_MIN_EGRESS,
			Handle:    netlink.MakeHandle(0x2023, 0b100+uint16(c.flip)),
			Protocol:  unix.ETH_P_ALL,
			Priority:  2,
		},
		Name:         consts.AppName + "_wan_egress",
		DirectAction: true,
	}
	if linkHdrLen > 0 {
		filterEgress.Fd = c.bpf.bpfPrograms.TproxyWanEgressL2.FD()
		filterEgress.Name += "_l2"
	} else {
		filterEgress.Fd = c.bpf.bpfPrograms.TproxyWanEgressL3.FD()
		filterEgress.Name += "_l3"
	}
	if err := c.attachBpfFilter(ifname, filterEgress, nil, true, true); err != nil {
		return err
	}

	// Clean up any legacy wan_ingress filters (both flip slots) left behind by
	// older versions. The wan_ingress hook was a no-op that paid a full
	// bpf_skb_pull_data + L2/L3/L4 parse on 100% of WAN download packets.
	for _, flipHandle := range [...]uint16{0b010, 0b011} {
		_ = netlink.FilterDel(&netlink.BpfFilter{
			FilterAttrs: netlink.FilterAttrs{
				LinkIndex: link.Attrs().Index,
				Parent:    netlink.HANDLE_MIN_INGRESS,
				Handle:    netlink.MakeHandle(0x2023, flipHandle),
				Protocol:  unix.ETH_P_ALL,
				Priority:  1,
			},
		})
	}

	return nil
}

func (c *controlPlaneCore) bindDaens() (err error) {
	daens := GetDaeNetns()
	if err = daens.Setup(); err != nil {
		return err
	}
	peer := daens.Dae0Peer()
	if peer == nil {
		return common.Errf("dae0 peer link not initialized")
	}

	// tproxy_dae0peer_ingress@eth0 at dae netns
	daens.With(func() error {
		var err error
		if peer.Type() != "netkit" {
			err = netlink.LinkSetTxQLen(peer, 1000)
		}
		if err == nil && !c.useTCX {
			err = addQdiscLink(peer)
		}
		return err
	})
	dae0 := daens.Dae0()
	if c.useTCX {
		c.mu.Lock()
		defer c.mu.Unlock()
		if err = c.attachTcxLocked(peer.Attrs().Name, peer.Attrs().Index, tcxRoleDae0PeerIngress, ebpf.AttachTCXIngress, c.bpf.bpfPrograms.TproxyDae0peerIngress, ciliumLink.Tail(), daens.With); err != nil {
			return err
		}
		if err = c.attachTcxLocked(dae0.Attrs().Name, dae0.Attrs().Index, tcxRoleDae0Ingress, ebpf.AttachTCXIngress, c.bpf.bpfPrograms.TproxyDae0Ingress, ciliumLink.Tail(), nil); err != nil {
			return err
		}
		if !c.isReload {
			deleteLegacyClsactHandles(peer.Attrs().Index, netlink.HANDLE_MIN_INGRESS, 0x2022, 0, []uint16{0b010, 0b011}, daens.With)
			deleteLegacyClsactHandles(dae0.Attrs().Index, netlink.HANDLE_MIN_INGRESS, 0x2022, 0, []uint16{0b010, 0b011}, nil)
		}
		return nil
	}
	filterDae0peerIngress := &netlink.BpfFilter{
		FilterAttrs: netlink.FilterAttrs{
			LinkIndex: peer.Attrs().Index,
			Parent:    netlink.HANDLE_MIN_INGRESS,
			Handle:    netlink.MakeHandle(0x2022, 0b010+uint16(c.flip)),
			Protocol:  unix.ETH_P_ALL,
			Priority:  0,
		},
		Fd:           c.bpf.bpfPrograms.TproxyDae0peerIngress.FD(),
		Name:         consts.AppName + "_dae0peer_ingress",
		DirectAction: true,
	}
	if err = c.attachBpfFilter(peer.Attrs().Name, filterDae0peerIngress, daens.With, false, true); err != nil {
		return err
	}

	// tproxy_dae0_ingress@dae0 at host netns
	_ = addQdiscLink(dae0)
	filterDae0Ingress := &netlink.BpfFilter{
		FilterAttrs: netlink.FilterAttrs{
			LinkIndex: dae0.Attrs().Index,
			Parent:    netlink.HANDLE_MIN_INGRESS,
			Handle:    netlink.MakeHandle(0x2022, 0b010+uint16(c.flip)),
			Protocol:  unix.ETH_P_ALL,
			Priority:  0,
		},
		Fd:           c.bpf.bpfPrograms.TproxyDae0Ingress.FD(),
		Name:         consts.AppName + "_dae0_ingress",
		DirectAction: true,
	}
	return c.attachBpfFilter(dae0.Attrs().Name, filterDae0Ingress, nil, false, true)
}

func getBit(bitmap []uint32, index int) uint32 {
	return bitmap[index/32] >> (index % 32) & 1
}

func setBit(bitmap []uint32, index int) {
	bitmap[index/32] |= 1 << (index % 32)
}

// domainMapOps is a test hook for observing BPF domain_bump_map and
// domain_routing_map mutations without loading real kernel eBPF maps.
type domainMapOps struct {
	updateBump    func(key [4]uint32, val bpfDomainRouting) error
	deleteBump    func(key [4]uint32) error
	updateRouting func(key [4]uint32, val bpfDomainRouting) error
	deleteRouting func(key [4]uint32) error
}

// domainStateLastExt holds the full 1024-bit last-pushed bitmaps only when
// domainBitLength > 64. Configs with <= 64 domain rules keep both cached
// bitmaps inline in domainState as uint64 fields.
type domainStateLastExt struct {
	lastBump    bpfDomainRouting
	lastRouting bpfDomainRouting
}

// domainState tracks the per-rule match counts for a single IP. It is the
// sole source of truth for the two eBPF maps (domain_bump_map and
// domain_routing_map): every mutation recomputes both bitmaps from this
// struct and pushes non-zero changes (or deletes entries that became all-zero)
// so user space and BPF stay in sync while saving both Go heap and BPF map
// capacity.
type domainState struct {
	// matched[i] = number of currently cached domains for this IP whose
	// match bitmap has rule i set. Lazily allocated only when total > 1 with
	// a non-zero bitmap or when bitLength > 64.
	matched []uint32
	// lastExt is lazily allocated only when bitLength > 64.
	lastExt *domainStateLastExt
	// singleBits stores the first 64 rule bits inline by value when
	// matched == nil && total == 1 && bitLength <= 64 (zero heap allocs,
	// zero pointer aliasing with caller buffers).
	singleBits uint64
	// Cached last-pushed eBPF bitmaps (low 64 bits) when bitLength <= 64.
	lastBump64    uint64
	lastRouting64 uint64
	// total = number of currently cached domains for this IP.
	total        uint32
	bitLength    uint16
	bumpInBpf    bool
	routingInBpf bool
}

func packBitmap64(bitmap *[32]uint32, bitLength int) uint64 {
	if bitLength <= 0 {
		return 0
	}
	v := uint64(bitmap[0]) | (uint64(bitmap[1]) << 32)
	if bitLength < 64 {
		v &= (uint64(1) << uint(bitLength)) - 1
	}
	return v
}

func packBpfRouting64(b *bpfDomainRouting) uint64 {
	return uint64(b.Bitmap[0]) | (uint64(b.Bitmap[1]) << 32)
}

func isBpfDomainRoutingZero(b *bpfDomainRouting) bool {
	for _, w := range b.Bitmap {
		if w != 0 {
			return false
		}
	}
	return true
}

func (s *domainState) effectiveBitLength() int {
	if len(s.matched) > 0 {
		return len(s.matched)
	}
	return int(s.bitLength)
}

func (s *domainState) ensureMatched() {
	if s.matched != nil {
		return
	}
	n := max(int(s.bitLength), 1)
	s.matched = make([]uint32, n)
	if bits64 := s.singleBits; bits64 != 0 {
		for bits64 != 0 {
			idx := bits.TrailingZeros64(bits64)
			if idx < n {
				s.matched[idx] = 1
			}
			bits64 &= bits64 - 1
		}
		s.singleBits = 0
	}
}

// add applies a domain's match bitmap to the per-IP state. An all-zero bitmap
// still increments total (it does not touch matched), which is what keeps the
// domain_routing_map invariant (matched[i] == total) correct.
func (s *domainState) add(bitmap *[32]uint32) {
	if s.matched == nil {
		n := int(s.bitLength)
		if n > 0 && n <= 64 {
			b64 := packBitmap64(bitmap, n)
			if s.total == 0 {
				s.total = 1
				s.singleBits = b64
				return
			}
			if s.singleBits == 0 && b64 == 0 {
				s.total++
				return
			}
		}
		s.ensureMatched()
	}
	s.total++
	n := len(s.matched)
	for w, word := range bitmap {
		base := w * 32
		if base >= n {
			break
		}
		for word != 0 {
			bit := bits.TrailingZeros32(word)
			idx := base + bit
			if idx < n {
				s.matched[idx]++
			}
			word &= word - 1
		}
	}
}

// remove undoes add for the same bitmap.
func (s *domainState) remove(bitmap *[32]uint32) {
	if s.matched == nil {
		s.total--
		if s.total == 0 {
			s.singleBits = 0
		}
		return
	}
	s.total--
	n := len(s.matched)
	for w, word := range bitmap {
		base := w * 32
		if base >= n {
			break
		}
		for word != 0 {
			bit := bits.TrailingZeros32(word)
			idx := base + bit
			if idx < n {
				s.matched[idx]--
			}
			word &= word - 1
		}
	}
}

// computeDomainBitmaps derives the two eBPF bitmaps from the per-IP domain
// state s.
//
// Invariants exposed to BPF:
//
//	domain_bump_map[ip]    bit i = (matched[i] > 0)            // any cached
//	                                                           // domain matches
//	domain_routing_map[ip] bit i = (matched[i] == total)       // all cached
//	                                                           // domains match
//
// matched[i] counts the cached domains for this IP whose match bitmap has rule
// i set; total counts ALL cached domains for this IP (including those whose
// bitmap is entirely zero). The routing bit therefore requires every cached
// domain to match rule i — a single non-matching domain clears it.
func computeDomainBitmaps(s *domainState) (bump, routing bpfDomainRouting) {
	if consts.MaxMatchSetLen/32 != len(bump.Bitmap) {
		panic("domain bitmap length not sync with kern program")
	}
	if s.matched == nil {
		if s.total == 1 && s.singleBits != 0 {
			lo := uint32(s.singleBits)
			hi := uint32(s.singleBits >> 32)
			bump.Bitmap[0], bump.Bitmap[1] = lo, hi
			routing.Bitmap[0], routing.Bitmap[1] = lo, hi
		}
		return bump, routing
	}
	for i := range s.matched {
		if s.matched[i] == 0 {
			continue
		}
		setBit(bump.Bitmap[:], i)
		if s.matched[i] == s.total {
			setBit(routing.Bitmap[:], i)
		}
	}
	return bump, routing
}

func (c *controlPlaneCore) updateDomainBumpMap(key [4]uint32, val bpfDomainRouting) error {
	if c.domainMapOps != nil {
		return c.domainMapOps.updateBump(key, val)
	}
	c.domainKeyScratch = key
	c.domainValScratch = val
	err := c.bpf.DomainBumpMap.Update(unsafe.Pointer(&c.domainKeyScratch), unsafe.Pointer(&c.domainValScratch), ebpf.UpdateAny)
	runtime.KeepAlive(c)
	return err
}

func (c *controlPlaneCore) deleteDomainBumpMap(key [4]uint32) error {
	if c.domainMapOps != nil {
		return c.domainMapOps.deleteBump(key)
	}
	c.domainKeyScratch = key
	err := c.bpf.DomainBumpMap.Delete(unsafe.Pointer(&c.domainKeyScratch))
	runtime.KeepAlive(c)
	if err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return err
	}
	return nil
}

func (c *controlPlaneCore) updateDomainRoutingMap(key [4]uint32, val bpfDomainRouting) error {
	if c.domainMapOps != nil {
		return c.domainMapOps.updateRouting(key, val)
	}
	c.domainKeyScratch = key
	c.domainValScratch = val
	err := c.bpf.DomainRoutingMap.Update(unsafe.Pointer(&c.domainKeyScratch), unsafe.Pointer(&c.domainValScratch), ebpf.UpdateAny)
	runtime.KeepAlive(c)
	return err
}

func (c *controlPlaneCore) deleteDomainRoutingMap(key [4]uint32) error {
	if c.domainMapOps != nil {
		return c.domainMapOps.deleteRouting(key)
	}
	c.domainKeyScratch = key
	err := c.bpf.DomainRoutingMap.Delete(unsafe.Pointer(&c.domainKeyScratch))
	runtime.KeepAlive(c)
	if err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return err
	}
	return nil
}

func (c *controlPlaneCore) flushDomainSlot64(
	key [4]uint32,
	isBump bool,
	val bpfDomainRouting,
	inBpf *bool,
	last *uint64,
) error {
	bits64 := packBpfRouting64(&val)
	if bits64 == 0 {
		if *inBpf {
			var err error
			if isBump {
				err = c.deleteDomainBumpMap(key)
			} else {
				err = c.deleteDomainRoutingMap(key)
			}
			if err != nil {
				return err
			}
			*inBpf = false
			*last = 0
		}
		return nil
	}
	if !*inBpf || bits64 != *last {
		var err error
		if isBump {
			err = c.updateDomainBumpMap(key, val)
		} else {
			err = c.updateDomainRoutingMap(key, val)
		}
		if err != nil {
			return err
		}
		*inBpf = true
		*last = bits64
	}
	return nil
}

func (c *controlPlaneCore) flushDomainSlotWide(
	key [4]uint32,
	isBump bool,
	val bpfDomainRouting,
	inBpf *bool,
	lastExt **domainStateLastExt,
) error {
	var lastField *bpfDomainRouting
	if *lastExt != nil {
		if isBump {
			lastField = &(*lastExt).lastBump
		} else {
			lastField = &(*lastExt).lastRouting
		}
	}
	if isBpfDomainRoutingZero(&val) {
		if *inBpf {
			var err error
			if isBump {
				err = c.deleteDomainBumpMap(key)
			} else {
				err = c.deleteDomainRoutingMap(key)
			}
			if err != nil {
				return err
			}
			*inBpf = false
			if lastField != nil {
				*lastField = bpfDomainRouting{}
			}
		}
		return nil
	}
	if !*inBpf || lastField == nil || val != *lastField {
		var err error
		if isBump {
			err = c.updateDomainBumpMap(key, val)
		} else {
			err = c.updateDomainRoutingMap(key, val)
		}
		if err != nil {
			return err
		}
		if *lastExt == nil {
			*lastExt = &domainStateLastExt{}
		}
		if isBump {
			(*lastExt).lastBump = val
		} else {
			(*lastExt).lastRouting = val
		}
		*inBpf = true
	}
	return nil
}

// flushDomainState pushes the bitmaps derived from s to the eBPF maps for ip.
// Because an absent entry in domain_bump_map / domain_routing_map is
// semantically identical to an all-zero bitmap in tproxy.c (and faster, via
// negative lookup flags), all-zero entries are never inserted and entries that
// become all-zero are deleted from BPF while total remains tracked in Go.
func (c *controlPlaneCore) flushDomainState(ip netip.Addr, s *domainState) error {
	bump, routing := computeDomainBitmaps(s)
	wide := s.effectiveBitLength() > 64
	if !wide {
		bump64, routing64 := packBpfRouting64(&bump), packBpfRouting64(&routing)
		bumpNoop := (bump64 == 0 && !s.bumpInBpf) || (s.bumpInBpf && bump64 == s.lastBump64)
		routingNoop := (routing64 == 0 && !s.routingInBpf) || (s.routingInBpf && routing64 == s.lastRouting64)
		if bumpNoop && routingNoop {
			return nil
		}
	}

	ip = ip.Unmap()
	ip6 := ip.As16()
	key := common.Ipv6ByteSliceToUint32Array(ip6[:])

	if !wide {
		if err := c.flushDomainSlot64(key, true, bump, &s.bumpInBpf, &s.lastBump64); err != nil {
			return err
		}
		return c.flushDomainSlot64(key, false, routing, &s.routingInBpf, &s.lastRouting64)
	}
	if err := c.flushDomainSlotWide(key, true, bump, &s.bumpInBpf, &s.lastExt); err != nil {
		return err
	}
	return c.flushDomainSlotWide(key, false, routing, &s.routingInBpf, &s.lastExt)
}

// deleteDomainState removes ip from whichever eBPF maps currently hold it.
func (c *controlPlaneCore) deleteDomainState(ip netip.Addr, s *domainState) error {
	if s != nil && !s.bumpInBpf && !s.routingInBpf {
		return nil
	}
	ip = ip.Unmap()
	ip6 := ip.As16()
	key := common.Ipv6ByteSliceToUint32Array(ip6[:])
	if s == nil || s.bumpInBpf {
		if err := c.deleteDomainBumpMap(key); err != nil {
			return err
		}
		if s != nil {
			s.bumpInBpf = false
		}
	}
	if s == nil || s.routingInBpf {
		if err := c.deleteDomainRoutingMap(key); err != nil {
			return err
		}
		if s != nil {
			s.routingInBpf = false
		}
	}
	return nil
}

// ClearDomainStates removes every (ip, bitmap) entry from the eBPF maps and
// drops the domainState structs. Used to rebuild the domain state from
// scratch (e.g. on routing reload).
func (c *controlPlaneCore) ClearDomainStates() error {
	c.domainStateMu.Lock()
	defer c.domainStateMu.Unlock()
	for ip, s := range c.domainStates {
		if err := c.deleteDomainState(ip, s); err != nil {
			return err
		}
	}
	c.domainStates = make(map[netip.Addr]*domainState)
	return nil
}

// reconcileDomainMapsAfterReload wipes any stale entries left in the shared
// BPF domain maps by the previous ControlPlane during reload cutover, then
// resets BPF tracking flags and re-flushes any domainStates already recorded on
// this core.
func (c *controlPlaneCore) reconcileDomainMapsAfterReload() error {
	c.domainStateMu.Lock()
	defer c.domainStateMu.Unlock()
	var errs []error
	if c.domainMapOps == nil && c.bpf != nil && c.bpf.DomainRoutingMap != nil && c.bpf.DomainBumpMap != nil {
		if failed, err := wipeDomainMaps(c.bpf.DomainRoutingMap, c.bpf.DomainBumpMap); failed > 0 {
			errs = append(errs, common.Errf("wipe %d stale domain map entries: %w", failed, err))
		}
	}
	for ip, s := range c.domainStates {
		s.bumpInBpf = false
		s.routingInBpf = false
		s.lastBump64 = 0
		s.lastRouting64 = 0
		if s.lastExt != nil {
			s.lastExt.lastBump = bpfDomainRouting{}
			s.lastExt.lastRouting = bpfDomainRouting{}
		}
		if err := c.flushDomainState(ip, s); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// BatchNewDomain registers a new (ip, domain) mapping discovered via DNS.
// domainBitmap describes which routing rules the domain matches.
func (c *controlPlaneCore) BatchNewDomain(ip netip.Addr, domainBitmap *[32]uint32) error {
	ip = ip.Unmap()
	c.domainStateMu.Lock()
	defer c.domainStateMu.Unlock()

	s, ok := c.domainStates[ip]
	if !ok {
		s = c.newDomainState()
		c.domainStates[ip] = s
	}
	s.add(domainBitmap)
	return c.flushDomainState(ip, s)
}

// setDomainBitLength updates the per-IP domainState slice length under
// domainStateMu so concurrent BatchNewDomain calls never race on it.
func (c *controlPlaneCore) setDomainBitLength(n int) {
	c.domainStateMu.Lock()
	c.domainBitLength = n
	c.domainStateMu.Unlock()
}

// newDomainState creates a compact domainState sized for the current
// domainBitLength. matched is allocated lazily only when >1 domains share an IP
// with at least one matching rule (or when domainBitLength > 64).
func (c *controlPlaneCore) newDomainState() *domainState {
	n := max(c.domainBitLength, 1)
	return &domainState{bitLength: uint16(min(n, consts.MaxMatchSetLen))}
}

// BatchRemoveDomain unregisters a previously registered (ip, domain) mapping.
// domainBitmap MUST be the same bitmap passed to BatchNewDomain for this
// (ip, domain) pair. When the last cached domain for ip is removed, ip is
// also evicted from the eBPF maps.
func (c *controlPlaneCore) BatchRemoveDomain(ip netip.Addr, domainBitmap *[32]uint32) error {
	ip = ip.Unmap()
	c.domainStateMu.Lock()
	defer c.domainStateMu.Unlock()

	s, ok := c.domainStates[ip]
	if !ok {
		return nil
	}
	s.remove(domainBitmap)
	if s.total == 0 {
		delete(c.domainStates, ip)
		return c.deleteDomainState(ip, s)
	}
	return c.flushDomainState(ip, s)
}

// HasDomainForIP reports whether ip currently has at least one DNS-resolved
// domain registered in the kernel domain routing state.
func (c *controlPlaneCore) HasDomainForIP(ip netip.Addr) bool {
	if c == nil {
		return false
	}
	ip = ip.Unmap()
	c.domainStateMu.RLock()
	_, ok := c.domainStates[ip]
	c.domainStateMu.RUnlock()
	return ok
}

func (c *controlPlaneCore) registerFilterDeferLocked(attrs netlink.FilterAttrs, fn func() error) {
	if c.filterDefers == nil {
		c.filterDefers = make(map[filterDeferKey]func() error)
	}
	c.filterDefers[filterDeferKey{
		linkIndex: attrs.LinkIndex,
		parent:    attrs.Parent,
		handle:    attrs.Handle,
	}] = fn
}

// EjectBpf will resect bpf from destroying life-cycle of control plane core.
func (c *controlPlaneCore) EjectBpf() *bpfState {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.bpfEjected && len(c.deferFuncs) > 0 {
		c.deferFuncs = c.deferFuncs[1:]
	}
	c.bpfEjected = true
	return c.bpf
}

// InjectBpf will inject bpf back.
func (c *controlPlaneCore) InjectBpf(bpf *bpfState) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.bpfEjected {
		c.bpfEjected = false
		c.deferFuncs = append([]func() error{bpf.Close}, c.deferFuncs...)
	}
}

func (c *controlPlaneCore) isBpfEjected() bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	ejected := c.bpfEjected
	c.mu.Unlock()
	return ejected
}
