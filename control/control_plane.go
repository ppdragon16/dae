/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"hash/maphash"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/features"
	"github.com/cilium/ebpf/rlimit"
	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/assets"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/common/subscription"
	"github.com/daeuniverse/dae/component/dns"
	"github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/dae/component/routing"
	"github.com/daeuniverse/dae/config"
	"github.com/daeuniverse/dae/pkg/config_parser"
	internal "github.com/daeuniverse/dae/pkg/ebpf_internal"
	D "github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/pool"
	"github.com/daeuniverse/outbound/protocol/direct"
	"golang.org/x/sys/unix"

	"github.com/daeuniverse/outbound/transport/grpc"
	"github.com/daeuniverse/quic-go"
	log "github.com/sirupsen/logrus"
)

var (
	LogFileDir string
)

type dnsRouteCacheKey struct {
	upstream *dns.Upstream
	src      netip.Addr
}

type ControlPlane struct {
	core       *controlPlaneCore
	deferFuncs []func() error
	listenIp   string

	// no need mutex for outbounds.
	outbounds              []*outbound.DialerGroup
	noConnectivityOutbound consts.OutboundIndex
	inConnections          sync.Map

	dnsController *DnsController

	routingMatcher *RoutingMatcher

	ctx    context.Context
	cancel context.CancelFunc

	wanInterface []string
	lanInterface []string

	dialTargetOverride bool
	rerouteMode        consts.RerouteMode
	sniffingTimeout    time.Duration
	sniffVerifyMode    consts.SniffVerifyMode
	udpSniffPorts      []uint16
	tproxyPortProtect  bool

	trafficLogger *TrafficLogger

	outboundRedirects     map[consts.OutboundIndex]consts.OutboundIndex
	muOutboundRedirects   sync.RWMutex
	dnsRouteCache         *common.TimeWheelCache[dnsRouteCacheKey, consts.OutboundIndex]
	dnsRoutingResultCache *common.TimeWheelCache[netip.Addr, *bpfRoutingResult]

	udpTaskPool *UdpTaskPool[AddrPortPair, emitParam]

	bpfMapJanitor bpfMapJanitor

	// Subscription update support.
	cfgFile                        string
	subscriptionDir                string
	subscriptionAutoUpdateInterval time.Duration
	lastSubHash                    uint64
	subHash                        maphash.Hash
	config                         *config.ConfigTrimmed
	inuseDialers                   []*dialer.Dialer
	muUpdateSub                    sync.Mutex
	UpdatingSub                    atomic.Bool

	// DNS update support.
	UpdatingDns atomic.Bool
	muUpdateDns sync.Mutex

	// Routing update support.
	UpdatingRouting atomic.Bool
	muUpdateRouting sync.Mutex
}

// TODO: 统一 Outbound 中的DNS解析器
// TODO: Hy2 的 mark 支持
// TODO: HandlePkt HandleConn 分割 Route 和 Dial
func NewControlPlane(
	_bpf any,
	tagToNodeList map[string][]string,
	groups []config.Group,
	routingA *config.Routing,
	global *config.Global,
	dnsConfig *config.Dns,
	externGeoDataDirs []string,
) (*ControlPlane, error) {
	// TODO: Some users reported that enabling GSO on the client wgrpcould affect the performance of watching YouTube, so we disabled it by default.
	if _, ok := os.LookupEnv("QUIC_GO_DISABLE_GSO"); !ok {
		os.Setenv("QUIC_GO_DISABLE_GSO", "1")
	}

	var err error

	kernelVersion, e := internal.KernelVersion()
	if e != nil {
		return nil, common.Errf("failed to get kernel version: %w", e)
	}
	/// Check linux kernel requirements.
	// Check version from high to low to reduce the number of user upgrading kernel.
	if err := features.HaveProgramHelper(ebpf.SchedCLS, asm.FnLoop); err != nil {
		return nil, common.Errf("%w: your kernel version %v does not support bpf_loop (needed by routing); expect >=%v; upgrade your kernel and try again",
			err,
			kernelVersion.String(),
			consts.BpfLoopFeatureVersion.String())
	}
	if requirement := consts.ChecksumFeatureVersion; kernelVersion.Less(requirement) {
		return nil, common.Errf("your kernel version %v does not support checksum related features; expect >=%v; upgrade your kernel and try again",
			kernelVersion.String(),
			requirement.String())
	}
	if requirement := consts.BpfTimerFeatureVersion; len(global.WanInterface) > 0 && kernelVersion.Less(requirement) {
		return nil, common.Errf("your kernel version %v does not support bind to WAN; expect >=%v; remove wan_interface in config file and try again",
			kernelVersion.String(),
			requirement.String())
	}
	if requirement := consts.SkAssignFeatureVersion; len(global.LanInterface) > 0 && kernelVersion.Less(requirement) {
		return nil, common.Errf("your kernel version %v does not support bind to LAN; expect >=%v; remove lan_interface in config file and try again",
			kernelVersion.String(),
			requirement.String())
	}
	if kernelVersion.Less(consts.BasicFeatureVersion) {
		return nil, common.Errf("your kernel version %v does not satisfy basic requirement; expect >=%v",
			kernelVersion.String(),
			consts.BasicFeatureVersion.String())
	}

	var deferFuncs []func() error

	/// Allow the current process to lock memory for eBPF resources.
	if err = rlimit.RemoveMemlock(); err != nil {
		return nil, common.Errf("rlimit.RemoveMemlock:%v", err)
	}

	/// Init DaeNetns.
	InitDaeNetns()
	if err = InitSysctlManager(); err != nil {
		return nil, err
	}

	if err = GetDaeNetns().Setup(); err != nil {
		return nil, common.Errf("failed to setup dae netns: %w", err)
	}
	pinPath := filepath.Join(consts.BpfPinRoot, consts.AppName)
	if err = os.MkdirAll(pinPath, 0755); err != nil && !os.IsExist(err) {
		if os.IsNotExist(err) {
			log.Warnln("Perhaps you are in a container environment (such as lxc). If so, please use higher virtualization (kvm/qemu).")
		}
		return nil, err
	}

	/// Load pre-compiled programs and maps into the kernel.
	if _bpf == nil {
		log.Infof("Loading eBPF programs and maps into the kernel...")
		log.Infof("The loading process takes about 120MB free memory, which will be released after loading. Insufficient memory will cause loading failure.")
	}
	//var bpf bpfObjects
	var ProgramOptions = ebpf.ProgramOptions{
		KernelTypes: nil,
	}
	if log.IsLevelEnabled(log.PanicLevel) {
		ProgramOptions.LogLevel = ebpf.LogLevelBranch | ebpf.LogLevelStats
		// ProgramOptions.LogLevel = ebpf.LogLevelInstruction | ebpf.LogLevelStats
	}
	collectionOpts := &ebpf.CollectionOptions{
		Maps: ebpf.MapOptions{
			PinPath: pinPath,
		},
		Programs: ProgramOptions,
	}
	var bpf *bpfState
	if _bpf != nil {
		if s, ok := _bpf.(*bpfState); ok {
			bpf = s
		} else {
			return nil, common.Errf("unexpected bpf type: %T", _bpf)
		}
	} else {
		bpf = &bpfState{bpfObjects: new(bpfObjects)}
		if err = fullLoadBpfObjects(bpf.bpfObjects, &loadBpfOptions{
			PinPath:             pinPath,
			BigEndianTproxyPort: uint32(common.Htons(global.TproxyPort)),
			TproxyReuseport:     global.TproxyReuseport,
			SoMarkFromDae:       global.SoMarkFromDae,
			CollectionOptions:   collectionOpts,
			KernelVersion:       &kernelVersion,
		}); err != nil {
			err = common.Wrap(err, "load eBPF objects")
			if log.IsLevelEnabled(log.PanicLevel) {
				log.Panicf("%+v", err)
			}
			return nil, err
		}
	}
	log.Infof("Loaded eBPF programs and maps")
	core := newControlPlaneCore(
		bpf,
		&kernelVersion,
		_bpf != nil,
	)
	defer func() {
		if err != nil {
			// Flip back.
			core.Flip()
			_ = core.Close()
		}
	}()

	common.InitMetrics()
	startBufferPoolMetrics()
	if os.Getenv("DAE_BUFFER_TRACK_STACK") == "1" {
		pool.EnableTrackingStack.Store(true)
		log.Warnln("Buffer pool stack tracking enabled (DAE_BUFFER_TRACK_STACK=1). This records a stack on every GetBuffer/PutBuffer and is for leak diagnosis only.")
	}

	/// DialerGroups (outbounds).
	if global.AllowInsecure {
		log.Warnln("AllowInsecure is enabled, but it is not recommended. Please make sure you have to turn it on.")
	}
	option := dialer.NewGlobalOption(global.Trim())

	consts.VerifyRerouteMode(string(global.RerouteMode))
	consts.VerifySniffVerifyMode(string(global.SniffVerifyMode))

	/// Init DialerGroups.
	var noConnectivityOutbound consts.OutboundIndex
	switch global.NoConnectivityBehavior {
	case "direct":
		noConnectivityOutbound = consts.OutboundDirect
	case "block":
		noConnectivityOutbound = consts.OutboundBlock
	default:
		return nil, common.Errf("invalid no_connectivity_behavior: %v", global.NoConnectivityBehavior)
	}

	_direct, directProperty := D.NewDirectDialer(&option.ExtraOption)
	direct := dialer.NewDialer(_direct, option, &dialer.Property{Property: *directProperty}, false)
	_block, blockProperty := D.NewBlockDialer(&option.ExtraOption, func() { /*Dialer Outbound*/ })
	block := dialer.NewDialer(_block, option, &dialer.Property{Property: *blockProperty}, false)
	outbounds := []*outbound.DialerGroup{
		outbound.NewDialerGroup(option, consts.OutboundDirect.String(),
			[]*dialer.Dialer{direct}, []*dialer.Annotation{{}},
			dialer.DialerSelectionPolicy{
				Policy:     consts.DialerSelectionPolicy_Fixed,
				FixedIndex: 0,
			}, nil),
		outbound.NewDialerGroup(option, consts.OutboundBlock.String(),
			[]*dialer.Dialer{block}, []*dialer.Annotation{{}},
			dialer.DialerSelectionPolicy{
				Policy:     consts.DialerSelectionPolicy_Fixed,
				FixedIndex: 0,
			}, nil),
	}

	// Filter out groups.
	// FIXME: Ugly code here: reset the grpc client cache manually. Meek
	// needs no manual reset: each dialer owns its HTTP transport, so a
	// reload picks up fresh transports automatically.
	grpc.CleanGlobalClientConnectionCache()

	dialerSet := outbound.NewDialerSetFromLinks(option, tagToNodeList)
	groupNameRedirects := make(map[string]string)
	for _, group := range groups {
		// Handle redirect: if group has redirect config, ignore filter/policy and use direct dialer with fixed(0).
		if len(group.Redirect) > 0 && group.Name != group.Redirect {
			groupNameRedirects[group.Name] = group.Redirect
			id := uint8(len(outbounds))
			dialerGroup := outbound.NewDialerGroup(
				option,
				group.Name,
				[]*dialer.Dialer{direct},
				[]*dialer.Annotation{{}},
				dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed},
				core.outboundAliveChangeCallback(id, group.Name, global.NoConnectivityTrySniff, noConnectivityOutbound),
			)
			outbounds = append(outbounds, dialerGroup)
			continue
		}
		// Parse policy.
		policy, err := dialer.NewDialerSelectionPolicyFromGroupParam(&group)
		if err != nil {
			return nil, common.Errf("failed to create group %v: %w", group.Name, err)
		}
		// Filter nodes with user given filters.
		dialers, annos, err := dialerSet.FilterAndAnnotate(group.Filter, group.FilterAnnotation, group.NextHop)
		if err != nil {
			return nil, common.Errf(`failed to create group "%v": %w`, group.Name, err)
		}
		// Convert node links to dialers.
		log.Infof(`Group "%v" node list:`, group.Name)
		for _, d := range dialers {
			log.Infoln("\t" + d.Name)
		}
		if len(dialers) == 0 {
			log.Infoln("\t<Empty>")
		}
		groupOption, err := ParseGroupOverrideOption(group, *global.Trim())
		finalOption := option
		if err == nil && groupOption != nil {
			newDialers := make([]*dialer.Dialer, 0)
			for _, d := range dialers {
				newDialer := d.Clone()
				newDialer.GlobalOption = groupOption
				newDialers = append(newDialers, newDialer)
			}
			log.Infof(`Group "%v"'s check option has been override.`, group.Name)
			dialers = newDialers
			finalOption = groupOption
		}
		id := uint8(len(outbounds))
		// Create dialer group and append it to outbounds.
		dialerGroup := outbound.NewDialerGroup(finalOption, group.Name, dialers, annos, *policy,
			core.outboundAliveChangeCallback(id, group.Name, global.NoConnectivityTrySniff, noConnectivityOutbound))
		outbounds = append(outbounds, dialerGroup)
	}
	for fromName, toName := range groupNameRedirects {
		fromIdx, _ := OutboundIndexByName(outbounds, fromName)
		toIdx, _ := OutboundIndexByName(outbounds, toName)
		log.Infof("Outbound redirect: %v (%v) -> %v (%v)", fromName, fromIdx, toName, toIdx)
	}

	// Generate outboundName2Id from outbounds.
	if len(outbounds) > int(consts.OutboundUserDefinedMax) {
		return nil, common.Errf("too many outbounds")
	}
	outboundName2Id := make(map[string]uint8)
	for i, o := range outbounds {
		if _, exist := outboundName2Id[o.Name]; exist {
			return nil, common.Errf("duplicated outbound name: %v", o.Name)
		}
		outboundName2Id[o.Name] = uint8(i)
	}

	/// Node Connectivity Check.
	for _, g := range outbounds {
		deferFuncs = append(deferFuncs, g.Close)
		// Skip connectivity check for redirect groups (they use direct dialer as forwarding).
		if _, isRedirect := groupNameRedirects[g.Name]; isRedirect {
			continue
		}
		for _, d := range g.Dialers {
			// We only activate check of nodes that have a group.
			d.ActivateCheck()
		}
	}

	// Collect all in-use dialers from groups for shutdown cleanup. A dialer may
	// belong to multiple groups (shared via DialerSet memoization), so dedupe to
	// avoid closing the same dialer more than once at shutdown or update-sub.
	inuseDialers := make([]*dialer.Dialer, 0)
	seenDialers := make(map[*dialer.Dialer]bool)
	for _, g := range outbounds {
		for _, d := range g.Dialers {
			if !seenDialers[d] {
				seenDialers[d] = true
				inuseDialers = append(inuseDialers, d)
			}
		}
	}

	/// Routing.
	// Apply rules optimizers.
	locationFinder := assets.NewLocationFinder(externGeoDataDirs)
	var rules []*config_parser.RoutingRule
	if rules, err = routing.ApplyRulesOptimizers(routingA.Rules,
		&routing.AliasOptimizer{},
		&routing.DatReaderOptimizer{LocationFinder: locationFinder},
		&routing.MergeAndSortRulesOptimizer{},
		&routing.DeduplicateParamsOptimizer{},
	); err != nil {
		return nil, common.Errf("ApplyRulesOptimizers error:\n%w", err)
	}
	routingA.Rules = nil // Release.
	if log.IsLevelEnabled(log.DebugLevel) {
		var debugBuilder strings.Builder
		for _, rule := range rules {
			debugBuilder.WriteString(rule.String(true, false, false))
			debugBuilder.WriteByte('\n')
		}
		log.Debugf("RoutingA:\n%vfallback: %v\n", debugBuilder.String(), routingA.Fallback)
	}
	// Parse rules and build.
	builder, err := NewRoutingMatcherBuilder(rules, outboundName2Id, bpf, routingA.Fallback, core.ifmgr)
	if err != nil {
		return nil, common.Errf("NewRoutingMatcherBuilder: %w", err)
	}
	if err = builder.BuildKernspace(); err != nil {
		return nil, common.Errf("RoutingMatcherBuilder.BuildKernspace: %w", err)
	}
	routingMatcher, err := builder.BuildUserspace()
	if err != nil {
		return nil, common.Errf("RoutingMatcherBuilder.BuildUserspace: %w", err)
	}
	core.domainBitLength = builder.DomainBitLength()

	// Release temporary allocations from rule processing to avoid memory spike.
	runtime.GC()

	var trafficLogger *TrafficLogger
	if global.EnableTrafficLog {
		trafficLogger, err = NewTrafficLogger(filepath.Join(LogFileDir, "traffic.log"), 5*time.Minute)
		if err != nil {
			return nil, common.Errf("NewTrafficLogger: %w", err)
		}
	}

	// New control plane.
	ctx, cancel := context.WithCancel(context.Background())
	plane := &ControlPlane{
		core:                   core,
		deferFuncs:             deferFuncs,
		listenIp:               "::",
		outbounds:              outbounds,
		noConnectivityOutbound: noConnectivityOutbound,
		dnsController:          nil,
		routingMatcher:         routingMatcher,
		ctx:                    ctx,
		cancel:                 cancel,
		lanInterface:           global.LanInterface,
		wanInterface:           global.WanInterface,
		dialTargetOverride:     global.DialTargetOverride,
		rerouteMode:            global.RerouteMode,
		sniffVerifyMode:        global.SniffVerifyMode,
		sniffingTimeout:        global.SniffingTimeout,
		udpSniffPorts:          convertUdpSniffPorts(global.UdpSniffPorts),
		tproxyPortProtect:      global.TproxyPortProtect,
		trafficLogger:          trafficLogger,

		dnsRouteCache:         common.NewTimeWheelCache[dnsRouteCacheKey, consts.OutboundIndex](1*time.Hour, 5*time.Second, nil),
		dnsRoutingResultCache: common.NewTimeWheelCache[netip.Addr, *bpfRoutingResult](1*time.Hour, 5*time.Second, nil),
		udpTaskPool:           NewUdpTaskPool[AddrPortPair, emitParam](AddrPortPairHash),

		bpfMapJanitor: newBpfMapJanitor(func() *bpfObjects { return core.bpf.bpfObjects }),

		subscriptionAutoUpdateInterval: global.SubscriptionAutoUpdateInterval,
	}
	plane.inuseDialers = inuseDialers
	plane.lastSubHash = plane.subStateHash(tagToNodeList, groups)
	if err := plane.rebuildOutboundRedirects(groups); err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			cancel()
		}
	}()

	/// DNS upstream.
	dnsUpstream, err := dns.New(dnsConfig, &dns.NewOption{
		LocationFinder:          locationFinder,
		UpstreamReadyCallback:   plane.cacheDnsUpstream,
		UpstreamResolverNetwork: "udp",
	}, outboundName2Id)
	if err != nil {
		return nil, err
	}
	// Init immediately to avoid DNS leaking in the very beginning because param control_plane_dns_routing will
	// be set in callback.
	if err = dnsUpstream.CheckUpstreamsFormat(); err != nil {
		return nil, err
	}
	/// Dns controller.
	fixedDomainTtl, err := ParseFixedDomainTtl(dnsConfig.FixedDomainTtl)
	if err != nil {
		return nil, err
	}
	UdpPoolSize = dnsConfig.UdpPoolSize
	UdpPoolTtl = dnsConfig.UdpPoolTtl
	TcpPoolSize = dnsConfig.TcpPoolSize
	TcpPoolTtl = dnsConfig.TcpPoolTtl
	if plane.dnsController, err = NewDnsController(dnsUpstream, &DnsControllerOption{
		MatchBitmap: func(fqdn string, bitmap []uint32) {
			plane.routingMatcher.domainMatcher.MatchDomainBitmapInplace(fqdn, bitmap)
		},
		NewLookupCache: func(ip netip.Addr, domainBitmap *[32]uint32) error {
			// Write mappings into eBPF map:
			// IP record (from dns lookup) -> domain routing
			if err := core.BatchNewDomain(ip, domainBitmap); err != nil {
				return common.Wrap(err, "BatchNewDomain")
			}
			return nil
		},
		LookupCacheTimeout: func(ip netip.Addr, domainBitmap *[32]uint32) error {
			if err := core.BatchRemoveDomain(ip, domainBitmap); err != nil {
				return common.Wrap(err, "BatchRemoveDomain")
			}
			return nil
		},
		ClearLookupCache: func() error {
			return core.ClearDomainStates()
		},
		BestDialerChooser: plane.chooseBestDnsDialer,
		IpVersionPrefer:   dnsConfig.IpVersionPrefer,
		FixedDomainTtl:    fixedDomainTtl,
		MinSniffingTtl:    dnsConfig.MinSniffingTtl,
		EnableCache:       dnsConfig.EnableCache,
		EcsDefault:        dnsConfig.Ecs,
		SniffVerifyMode:   plane.sniffVerifyMode,
	}); err != nil {
		return nil, err
	}
	// Use an indirect closure so that when the DNS controller is
	// hot-swapped (UpdateDns), the deferred Close targets the
	// currently active controller rather than the initial one.
	plane.deferFuncs = append(deferFuncs, func() error {
		return plane.dnsController.Close()
	})
	// 规则改变不会使得记录失效, 因为程序仍会访问那个域名, 但我们需要保留记录的条目以便 GC
	if _bpf != nil {
		if failed, err := wipeDomainMaps(core.bpf.DomainRoutingMap, core.bpf.DomainBumpMap); failed > 0 {
			log.WithError(err).Warnf("could not wipe %d domain-routing map entries; stale entries keep matching the previous rule set until the DNS cache rebuilds them", failed)
		}
	}

	// Wait for that all of the referenced outbounds have tcp4 dialer alive.
	outBoundsToWait := make(map[consts.OutboundIndex]bool)
	for _, rule := range builder.rules {
		outbound := consts.OutboundIndex(rule.Outbound)
		if outbound >= consts.OutboundUserDefinedMin &&
			outbound <= consts.OutboundUserDefinedMax {
			if outbound2, isRedirect := plane.outboundRedirects[outbound]; isRedirect {
				outbound = outbound2
			}
			outBoundsToWait[outbound] = true
		}
	}
	retryCount := 0
	for retryCount < 30 {
		for _, g := range outbounds {
			outboundIndex := consts.OutboundIndex(outboundName2Id[g.Name])
			if _, ok := outBoundsToWait[outboundIndex]; !ok {
				continue
			}
			if _, err := g.Select(common.NETWORK_TCP4); err == nil {
				delete(outBoundsToWait, outboundIndex)
			}
		}
		if len(outBoundsToWait) == 0 {
			break
		}
		time.Sleep(1 * time.Second)
		retryCount++
	}
	if len(outBoundsToWait) > 0 {
		log.Warnf("Outbounds failed to become ready: %v", outBoundsToWait)
	}

	log.Infof("Initialization is completed. Start to Proxying...")
	for i, g := range outbounds {
		if consts.OutboundIndex(i).IsReserved() {
			continue
		}
		g.PrintLatency()
	}

	/// Bind to links. Binding should be advance of dialerGroups to avoid un-routable old connection.
	if err = core.setupExitHandler(); err != nil {
		return nil, common.Errf("failed to setup exit handler: %w", err)
	}
	// Bind to LAN
	if len(global.LanInterface) > 0 {
		if global.AutoConfigKernelParameter {
			_ = SetIpv4forward("1")
			_ = setForwarding("all", consts.IpVersionStr_6, "1")
		}
		global.LanInterface = common.Deduplicate(global.LanInterface)
		for _, ifname := range global.LanInterface {
			core.bindLan(ifname, global.AutoConfigKernelParameter)
		}
	}
	// Bind to WAN
	if len(global.WanInterface) > 0 {
		if err = core.setupSkPidMonitor(); err != nil {
			log.Warnf("%+v", common.Wrap(err, "cgroup2 is not enabled; pname routing cannot be used"))
		}
		for _, ifname := range global.WanInterface {
			if len(global.LanInterface) > 0 {
				// FIXME: Code is not elegant here.
				// bindLan setting conf.ipv6.all.forwarding=1 suppresses accept_ra=1,
				// thus we set it 2 as a workaround.
				// See https://sysctl-explorer.net/net/ipv6/accept_ra/ for more information.
				if global.AutoConfigKernelParameter {
					acceptRa := sysctl.Keyf("net.ipv6.conf.%v.accept_ra", ifname)
					val, _ := acceptRa.Get()
					if val == "1" {
						_ = acceptRa.Set("2", false)
					}
				}
			}
			core.bindWan(ifname, global.AutoConfigKernelParameter)
		}
	}
	// Bind to dae0 and dae0peer
	if err = core.bindDaens(); err != nil {
		return nil, common.Errf("bindDaens: %w", err)
	}

	// Automatic subscription updates: an interval of 0 (the default) keeps the
	// manual `dae update sub` flow as the only trigger.
	if plane.subscriptionAutoUpdateInterval > 0 {
		go plane.autoUpdateSubscriptions(plane.ctx)
	}

	return plane, nil
}

func (c *ControlPlane) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	writer := bufio.NewWriter(w)
	defer writer.Flush()

	parts := strings.Split(r.URL.Path, "/")
	cmd := parts[1]
	params := parts[2:]

	switch cmd {
	case "gc":
		runtime.GC()
		fmt.Fprintf(writer, "OK\n")
	case "free":
		debug.FreeOSMemory()
		fmt.Fprintf(writer, "OK\n")
	case "redirect":
		if r.Method == "GET" {
			if len(params) > 0 {
				http.Error(w, fmt.Sprintf("GET redirect shouldn't have parameters: %v", params), http.StatusBadRequest)
				return
			}
			c.muOutboundRedirects.RLock()
			for i, dg := range c.outbounds {
				if index, exists := c.outboundRedirects[consts.OutboundIndex(i)]; exists {
					fmt.Fprintf(writer, "- %s -> %s\n", dg.Name, c.outbounds[index].Name)
				} else {
					fmt.Fprintf(writer, "- %s\n", dg.Name)
				}
			}
			c.muOutboundRedirects.RUnlock()
			return
		}
		if r.Method == "PUT" {
			if len(params) != 1 {
				http.Error(w, fmt.Sprintf("PUT redirect should have 1 parameter, but got: %v", params), http.StatusBadRequest)
				return
			}
			body, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, "failed to read body", http.StatusBadRequest)
				return
			}
			defer r.Body.Close()
			from, err1 := OutboundIndexByName(c.outbounds, params[0])
			to, err2 := OutboundIndexByName(c.outbounds, string(body))
			if err1 != nil || err2 != nil {
				http.Error(w, "outbound not found", http.StatusNotFound)
				return
			}
			c.muOutboundRedirects.Lock()
			if from == to {
				delete(c.outboundRedirects, from)
			} else {
				c.outboundRedirects[from] = to
			}
			c.muOutboundRedirects.Unlock()

			// Sync eBPF so redirect to direct/block happens in kernel space.
			if err := c.syncRedirectToEbpf(from, to); err != nil {
				log.Warnf("Failed to sync eBPF redirect for %v -> %v: %v", from, to, err)
			}
			fmt.Fprintf(writer, "OK\n")
		}
	case "priority":
		if r.Method == "GET" {
			if len(params) > 0 {
				http.Error(w, fmt.Sprintf("GET priority shouldn't have parameters: %v", params), http.StatusBadRequest)
				return
			}
			for _, dg := range c.outbounds {
				fmt.Fprintf(writer, "*** Outbound '%s':\n", dg.Name)
				for _, d := range dg.Dialers {
					anno := dg.GetAnnotation(d)
					fmt.Fprintf(writer, "-   [%s] %s: %d;%v\n", d.SubscriptionTag, d.Name, anno.Priority, anno.ConditionalPriority)
				}
			}
			return
		}
		if r.Method == "PUT" {
			outbound := ""
			subtag := ""
			dialerName := ""
			for _, param := range params {
				k, v, _ := strings.Cut(param, ":")
				switch k {
				case "outbound":
					outbound = v
				case "subtag":
					subtag = v
				case "dialer":
					dialerName = v
				}
			}
			for _, dg := range c.outbounds {
				if dg.Name == outbound {
					if len(dialerName) == 0 && len(subtag) == 0 {
						http.Error(w, "dialer name and subtag cannot be both empty", http.StatusBadRequest)
						return
					}
					body, err := io.ReadAll(r.Body)
					if err != nil {
						http.Error(w, "failed to read body", http.StatusBadRequest)
						return
					}
					defer r.Body.Close()
					pri, condPris, err := dialer.ParsePriority(string(body))
					if err != nil {
						http.Error(w, fmt.Sprintf("failed to parse priority string: %v", body), http.StatusBadRequest)
						return
					}
					var found bool
					for _, d := range dg.Dialers {
						if (len(dialerName) == 0 || strings.Contains(d.Name, dialerName)) && (len(subtag) == 0 || d.SubscriptionTag == subtag) {
							anno := dg.GetAnnotation(d)
							anno.Priority = pri
							anno.ConditionalPriority = condPris
							found = true
						}
					}
					if found {
						fmt.Fprintf(writer, "OK\n")
					} else {
						http.Error(w, fmt.Sprintf("Dialer '%s' with subtag '%s' not found in outbound '%s'", dialerName, subtag, outbound), http.StatusNotFound)
					}
					return
				}
			}
			fmt.Fprintf(writer, "Outbound '%s' not found\n", outbound)
		}
	case "lookup":
		if r.Method != http.MethodGet {
			http.Error(w, "GET method required", http.StatusMethodNotAllowed)
			return
		}
		if len(params) != 1 || params[0] == "" {
			http.Error(w, "lookup requires 1 IP parameter: /lookup/<ip>", http.StatusBadRequest)
			return
		}
		addr, err := netip.ParseAddr(params[0])
		if err != nil {
			http.Error(w, fmt.Sprintf("invalid IP %q: %v", params[0], err), http.StatusBadRequest)
			return
		}
		infos := c.dnsController.LookupDomainsByIP(addr)
		if len(infos) == 0 {
			http.Error(w, fmt.Sprintf("no domain found for IP %v", addr), http.StatusNotFound)
			return
		}
		for _, info := range infos {
			fmt.Fprintf(writer, "%s:\n", info.QName)
			fmt.Fprintf(writer, "  ttl: %v\n", info.TTL)
		}
	case "static":
		if len(params) == 0 {
			// GET /static - list all static entries
			if r.Method == "GET" {
				entries := c.dnsController.GetStaticEntries()
				for name, entry := range entries {
					fmt.Fprintf(writer, "%s:\n", name)
					if len(entry.A) > 0 {
						fmt.Fprintf(writer, "  a: %v\n", entry.A)
					}
					if len(entry.AAAA) > 0 {
						fmt.Fprintf(writer, "  aaaa: %v\n", entry.AAAA)
					}
					if len(entry.TXT) > 0 {
						fmt.Fprintf(writer, "  txt: %v\n", entry.TXT)
					}
					fmt.Fprintf(writer, "  ttl: %v\n", entry.TTL)
				}
				return
			}
			http.Error(w, "GET or DELETE method required", http.StatusMethodNotAllowed)
			return
		}
		staticName := params[0]
		switch r.Method {
		case "GET":
			// GET /static/{name} - get specific entry
			entry, ok := c.dnsController.GetStaticEntry(staticName)
			if !ok {
				http.Error(w, fmt.Sprintf("static entry %q not found", staticName), http.StatusNotFound)
				return
			}
			if len(entry.A) > 0 {
				fmt.Fprintf(writer, "a: %v\n", entry.A)
			}
			if len(entry.AAAA) > 0 {
				fmt.Fprintf(writer, "aaaa: %v\n", entry.AAAA)
			}
			if len(entry.TXT) > 0 {
				fmt.Fprintf(writer, "txt: %v\n", entry.TXT)
			}
			fmt.Fprintf(writer, "ttl: %v\n", entry.TTL)
			return
		case "PUT":
			// PUT /static/{name} - add/update entry
			body, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, "failed to read body", http.StatusBadRequest)
				return
			}
			defer r.Body.Close()
			// Parse body as config.DnsStaticEntry
			// Format: a: 1.2.3.4\naaaa: ::1\ntxt: hello
			entry, err := parseStaticEntry(string(body))
			if err != nil {
				http.Error(w, fmt.Sprintf("failed to parse static entry: %v", err), http.StatusBadRequest)
				return
			}
			if err := c.dnsController.UpdateStaticEntry(staticName, entry); err != nil {
				http.Error(w, fmt.Sprintf("failed to add static entry: %v", err), http.StatusInternalServerError)
				return
			}
			fmt.Fprintf(writer, "OK\n")
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	case "buffer":
		if r.Method != http.MethodGet {
			http.Error(w, "GET method required", http.StatusMethodNotAllowed)
			return
		}
		if len(params) > 0 {
			if params[0] == "quic" {
				showQuicBufferStats(writer)
				return
			}
			showBufferTraces(writer, params[0])
			return
		}
		var stats pool.StatsSnapshot
		pool.PoolStats(&stats)
		tw := tabwriter.NewWriter(writer, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "CLASS\tGETS\tPUTS\tRING\tPOOL\tALLOC\tDEMOTE\tHIT%\tRING%\tOCC/MAX")
		var (
			totalGets, totalPuts, totalRing, totalPool, totalAlloc, totalDemoted uint64
			totalOcc, totalBytes                                                 int
		)
		active := 0
		for i, s := range stats {
			if s.Gets == 0 && s.Occupancy == 0 {
				continue
			}
			active++
			class := 1 << i
			fmt.Fprintf(tw, "%s\t%d\t%d\t%d\t%d\t%d\t%d\t%.1f\t%.1f\t%d/%d\n",
				formatClassSize(class), s.Gets, s.Puts, s.RingHit, s.PoolHit, s.Alloc, s.Demoted,
				s.HitRate()*100, s.RingHitRate()*100, s.Occupancy, s.Max)
			totalGets += s.Gets
			totalPuts += s.Puts
			totalRing += s.RingHit
			totalPool += s.PoolHit
			totalAlloc += s.Alloc
			totalDemoted += s.Demoted
			totalOcc += s.Occupancy
			totalBytes += s.Occupancy * class
		}
		if active == 0 {
			fmt.Fprintf(writer, "no pooled buffers\n")
			return
		}
		var totalHit, totalRingRate float64
		if totalGets > 0 {
			totalHit = float64(totalGets-totalAlloc) / float64(totalGets) * 100
			totalRingRate = float64(totalRing) / float64(totalGets) * 100
		}
		fmt.Fprintf(tw, "TOTAL\t%d\t%d\t%d\t%d\t%d\t%d\t%.1f\t%.1f\t%d\n",
			totalGets, totalPuts, totalRing, totalPool, totalAlloc, totalDemoted, totalHit, totalRingRate, totalOcc)
		tw.Flush()
		fmt.Fprintf(writer, "retained: %d buffers, %s\n", totalOcc, formatBytes(totalBytes))
	default:
		http.NotFound(w, r)
	}
}

// publishProcessGauges refreshes the slow-moving process gauges (heap, stack,
// RSS, memory limit, retained buffer bytes). Called by the 10s sampler. Traffic
// totals are excluded on purpose -- see handleMetrics.
func (c *ControlPlane) publishProcessGauges() {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	common.Metrics.StackInuse.With0().Set(int64(ms.StackInuse) / 1024)
	common.Metrics.HeapInuse.With0().Set(int64(ms.HeapInuse) / 1024)
	common.Metrics.HeapIdle.With0().Set(int64(ms.HeapIdle) / 1024)
	common.Metrics.HeapReleased.With0().Set(int64(ms.HeapReleased) / 1024)
	if rss, err := common.ReadRSSKb(); err == nil {
		common.Metrics.RssKb.With0().Set(rss)
	}
	common.Metrics.MemLimit.With0().Set(debug.SetMemoryLimit(-1))

	var stats pool.StatsSnapshot
	pool.PoolStats(&stats)
	var retained int64
	for i, s := range stats {
		retained += int64(s.Occupancy) << uint(i)
	}
	common.Metrics.BufferRetained.With0().Set(retained)

	// Traffic totals are deliberately NOT published here: /api/metrics refreshes
	// them at scrape time, because a 1s dashboard poll diffs consecutive samples
	// and a value frozen for this 10s interval would read zero most of the time.
}

// formatClassSize renders a power-of-two class size compactly (e.g. "4K", "64K").
func formatClassSize(size int) string {
	if size < 1<<10 {
		return fmt.Sprintf("%dB", size)
	}
	return fmt.Sprintf("%dK", size>>10)
}

// formatBytes renders a byte count with a binary unit suffix.
func formatBytes(n int) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1fMiB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1fKiB", float64(n)/(1<<10))
	default:
		return fmt.Sprintf("%dB", n)
	}
}

// showQuicBufferStats writes the quic-go GC-surviving buffer pool counters:
// normal packet buffers, large (GSO) packet buffers, and pooled addresses.
func showQuicBufferStats(w io.Writer) {
	buffer, large, addr := quic.PacketBufferPoolStats()
	pools := []struct {
		name string
		s    quic.PoolStats
	}{
		{"buffer", buffer},
		{"large", large},
		{"addr", addr},
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tGETS\tPUTS\tINFLIGHT\tRING\tPOOL\tALLOC\tDEMOTE\tHIT%\tRING%\tOCC/MAX")
	var (
		totalGets, totalPuts, totalInFlight, totalRing, totalPool, totalAlloc, totalDemoted uint64
		totalOcc, totalBytes                                                                int
	)
	for _, p := range pools {
		fmt.Fprintf(tw, "%s\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%.1f\t%.1f\t%d/%d\n",
			p.name, p.s.Gets, p.s.Puts, p.s.InFlight(), p.s.RingHit, p.s.PoolHit, p.s.Alloc, p.s.Demoted,
			p.s.HitRate()*100, p.s.RingHitRate()*100, p.s.Occupancy, p.s.Max)
		totalGets += p.s.Gets
		totalPuts += p.s.Puts
		totalInFlight += p.s.InFlight()
		totalRing += p.s.RingHit
		totalPool += p.s.PoolHit
		totalAlloc += p.s.Alloc
		totalDemoted += p.s.Demoted
		totalOcc += p.s.Occupancy
		totalBytes += p.s.Occupancy * p.s.ByteSize
	}
	var totalHit, totalRingRate float64
	if totalGets > 0 {
		totalHit = float64(totalGets-totalAlloc) / float64(totalGets) * 100
		totalRingRate = float64(totalRing) / float64(totalGets) * 100
	}
	fmt.Fprintf(tw, "TOTAL\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%.1f\t%.1f\t%d\n",
		totalGets, totalPuts, totalInFlight, totalRing, totalPool, totalAlloc, totalDemoted, totalHit, totalRingRate, totalOcc)
	tw.Flush()
	fmt.Fprintf(w, "retained: %d buffers, %s\n", totalOcc, formatBytes(totalBytes))
}

// parseClassSize parses a compact class size like "1K", "4K", "512B" or "256"
// into a byte count.
func parseClassSize(s string) (int, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, false
	}
	mult := 1
	upper := strings.ToUpper(s)
	switch {
	case strings.HasSuffix(upper, "K"):
		mult = 1 << 10
		s = s[:len(s)-1]
	case strings.HasSuffix(upper, "B"):
		s = s[:len(s)-1]
	}
	n, err := strconv.Atoi(s)
	if err != nil || n <= 0 {
		return 0, false
	}
	return n * mult, true
}

// showBufferTraces writes the leaked-buffer caller stacks for one size class,
// as reported by pool.PoolStackTrace. Requires pool.EnableTrackingStack to have
// been set while the buffers were acquired.
func showBufferTraces(w io.Writer, class string) {
	size, ok := parseClassSize(class)
	if !ok {
		fmt.Fprintf(w, "invalid class: %q\n", class)
		return
	}
	gets, puts := pool.PoolStackTrace(size)
	if len(gets) == 0 && len(puts) == 0 {
		fmt.Fprintf(w, "no tracked buffers for class %s (tracking off or none recorded)\n", formatClassSize(size))
		return
	}
	left := traceColumn("GET", gets)
	right := traceColumn("PUT", puts)
	width := 0
	for _, l := range left {
		if len(l) > width {
			width = len(l)
		}
	}
	for i := 0; i < max(len(left), len(right)); i++ {
		var l, r string
		if i < len(left) {
			l = left[i]
		}
		if i < len(right) {
			r = right[i]
		}
		if r == "" {
			fmt.Fprintf(w, "%s\n", l)
		} else {
			fmt.Fprintf(w, "%-*s  %s\n", width, l, r)
		}
	}
}

// traceColumn renders one list of caller stacks as lines: a header, then each
// entry's count followed by its indented stack frames.
func traceColumn(header string, entries []pool.StackTraceEntry) []string {
	lines := []string{header}
	if len(entries) == 0 {
		return append(lines, "(none)")
	}
	for _, e := range entries {
		lines = append(lines, fmt.Sprintf("%d x", e.Count))
		for frame := range strings.SplitSeq(e.Stack, "\n") {
			lines = append(lines, "  "+frame)
		}
	}
	return lines
}

// parseStaticEntry parses body content into config.DnsStaticEntry.
// Format: a: 1.2.3.4
//
//	aaaa: ::1
//	txt: hello
//	ttl: 60
func parseStaticEntry(body string) (*config.DnsStaticEntry, error) {
	entry := &config.DnsStaticEntry{}
	lines := strings.SplitSeq(body, "\n")
	for line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		key, value, _ := strings.Cut(line, ":")
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		switch key {
		case "a":
			entry.A = append(entry.A, value)
		case "aaaa":
			entry.AAAA = append(entry.AAAA, value)
		case "txt":
			entry.TXT = append(entry.TXT, value)
		case "ttl":
			ttl, err := strconv.ParseUint(value, 10, 32)
			if err != nil {
				return nil, fmt.Errorf("invalid ttl: %v", err)
			}
			entry.TTL = uint32(ttl)
		}
	}
	return entry, nil
}

func ParseFixedDomainTtl(ks []config.KeyableString) (map[string]int, error) {
	m := make(map[string]int)
	for _, k := range ks {
		key, value, _ := strings.Cut(string(k), ":")
		key = common.CanonicalName(strings.TrimSpace(key))
		ttl, err := strconv.ParseInt(strings.TrimSpace(value), 0, strconv.IntSize)
		if err != nil {
			// Name the entry: with several fixed_domain_ttl lines the bare
			// parser error does not tell the user which one is broken.
			return nil, common.Errf("failed to parse ttl of entry %q: %v", string(k), err)
		}
		// The TTL becomes a cache deadline via time.Duration(ttl) *
		// time.Second. Zero or negative values expire the entry immediately
		// (nonsense for a "fixed TTL"), and values beyond MaxInt32 seconds
		// overflow the Duration on 64-bit builds to a deadline in the past,
		// silently un-caching the domain the operator pinned. Reject both at
		// parse time: MaxInt32 seconds (~68 years) is beyond any sane fixed
		// TTL while staying Duration-safe on every build.
		// (Port of kdae 21aad88a, upstream #1124.)
		if ttl <= 0 || ttl > math.MaxInt32 {
			return nil, common.Errf("invalid ttl %d of entry %q: must be 1..%d seconds", ttl, string(k), int64(math.MaxInt32))
		}
		m[key] = int(ttl)
	}
	return m, nil
}

func convertUdpSniffPorts(ports []string) []uint16 {
	result := make([]uint16, 0, len(ports))
	for _, p := range ports {
		if p == "" {
			continue
		}
		n, err := strconv.ParseUint(p, 10, 16)
		if err != nil {
			log.Warnf("invalid udp_sniff_ports value %q: %v", p, err)
			continue
		}
		result = append(result, uint16(n))
	}
	return result
}

func ParseGroupOverrideOption(group config.Group, global config.GlobalTrimmed) (*dialer.GlobalOption, error) {
	result := global
	changed := false
	// if group.TcpCheckUrl != nil {
	// 	result.TcpCheckUrl = group.TcpCheckUrl
	// 	changed = true
	// }
	// if group.TcpCheckHttpMethod != "" {
	// 	result.TcpCheckHttpMethod = group.TcpCheckHttpMethod
	// 	changed = true
	// }
	if group.UdpCheckDns != nil {
		result.UdpCheckDns = group.UdpCheckDns
		changed = true
	}
	if group.CheckInterval != 0 {
		result.CheckInterval = group.CheckInterval
		changed = true
	}
	if group.CheckTolerance != 0 {
		result.CheckTolerance = group.CheckTolerance
		changed = true
	}
	if changed {
		option := dialer.NewGlobalOption(&result)
		return option, nil
	}
	return nil, nil
}

// EjectBpf will resect bpf from destroying life-cycle of control plane.
func (c *ControlPlane) EjectBpf() *bpfState {
	return c.core.EjectBpf()
}
func (c *ControlPlane) InjectBpf(bpf *bpfState) {
	c.core.InjectBpf(bpf)
}

// SetConfigState stores config-derived state for subscription updates.
func (c *ControlPlane) SetConfigState(cfgFile, subscriptionDir string, conf *config.Config) {
	c.cfgFile = cfgFile
	c.subscriptionDir = subscriptionDir
	c.config = conf.Trim()
}

func (c *ControlPlane) cacheDnsUpstream(dnsUpstream *dns.Upstream) {
	/// Updates dns cache to support domain routing for hostname of dns_upstream.
	fqdn := common.CanonicalName(dnsUpstream.Hostname)
	var ips []netip.Addr

	if dnsUpstream.Ip4.IsValid() {
		ips = append(ips, dnsUpstream.Ip4)

	}

	if dnsUpstream.Ip6.IsValid() {
		ips = append(ips, dnsUpstream.Ip6)

	}
	c.dnsController.MaybeUpdateLookupCache(fqdn, ips, time.Hour*24*365*10) // Ten years later.
}

// verified 返回 domain 是不是 dst 的域名
// shouldReroute 返回 Kernel 是否有可能没有正确 Route
// SniffVerifyMode_Loose 在这个域名存在时, 通过认证
// SniffVerifyMode_Strict 在这个域名尝试过对应的 DNS 解析时, 通过认证
func (c *ControlPlane) VerifySniff(outbound consts.OutboundIndex, dst netip.AddrPort, domain string, src netip.AddrPort, routingResult *bpfRoutingResult) (verified bool, shouldRerouteFunc func() bool) {
	if domain == "" {
		return
	}
	fqdn := common.CanonicalName(domain)
	qHash := c.dnsController.QnameHash(fqdn)
	ipHash := QnameIpHash(qHash, dst.Addr())
	_, wentThroughKernelDomainRules := c.dnsController.coreIpDomainCache.Get(ipHash)
	if wentThroughKernelDomainRules {
		shouldRerouteFunc = func() bool { return false }
	} else {
		shouldRerouteFunc = func() bool {
			return !c.dnsController.isDomainBitmapAllZero(fqdn, nil)
		}
	}

	switch c.sniffVerifyMode {
	case consts.SniffVerifyMode_None:
		verified = true
	case consts.SniffVerifyMode_Strict:
		verified = wentThroughKernelDomainRules
		if !verified {
			_, verified = c.dnsController.sniffDomainCache.Get(ipHash)
		}
	case consts.SniffVerifyMode_Loose:
		verified = wentThroughKernelDomainRules
		if !verified {
			_, hasIpForDomain := c.dnsController.sniffDomainCache.Get(qHash)
			// Slow path: trigger real DNS query through DAE pipeline.
			verified = hasIpForDomain || c.dnsController.ResolveForVerification(fqdn, src, routingResult)
		}
	}
	return
}

type Listener struct {
	tcpListener net.Listener
	packetConn  net.PacketConn
	// Extra sockets of the tproxy_reuseport listener pool. Empty when the
	// pool size is 1 (default).
	extraTcpListeners []net.Listener
	extraPacketConns  []net.PacketConn
	port              uint16
}

func (l *Listener) Close() error {
	var (
		err  error
		err2 error
	)
	if err, err2 = l.tcpListener.Close(), l.packetConn.Close(); err2 != nil {
		if err == nil {
			err = err2
		} else {
			err = common.Errf("%w: %v", err, err2)
		}
	}
	for _, tl := range l.extraTcpListeners {
		if e := tl.Close(); e != nil && err == nil {
			err = e
		}
	}
	for _, pc := range l.extraPacketConns {
		if e := pc.Close(); e != nil && err == nil {
			err = e
		}
	}
	return err
}

func (c *ControlPlane) Serve(readyChan chan<- bool, listener *Listener) (err error) {
	sentReady := false
	defer func() {
		if !sentReady {
			readyChan <- false
		}
	}()
	/// Serve.
	// TCP listener pool: even keys 2*i are TCP slots, odd keys 2*i+1 are UDP
	// slots (see listen_socket_map). Slot 0 keeps the legacy ZeroKey/OneKey.
	tcpFile, err := listener.tcpListener.(*net.TCPListener).File()
	if err != nil {
		return common.Errf("failed to retrieve copy of the underlying TCP connection file")
	}
	c.deferFuncs = append(c.deferFuncs, func() error {
		return tcpFile.Close()
	})
	if err := c.core.bpf.ListenSocketMap.Update(consts.ZeroKey, uint64(tcpFile.Fd()), ebpf.UpdateAny); err != nil {
		return err
	}
	for i, l := range listener.extraTcpListeners {
		f, err := l.(*net.TCPListener).File()
		if err != nil {
			return common.Errf("failed to retrieve copy of the underlying TCP connection file")
		}
		c.deferFuncs = append(c.deferFuncs, func() error {
			return f.Close()
		})
		key := consts.ParamKey(2 * (i + 1))
		if err := c.core.bpf.ListenSocketMap.Update(key, uint64(f.Fd()), ebpf.UpdateAny); err != nil {
			return err
		}
	}
	// UDP socket.
	udpConn := listener.packetConn.(*net.UDPConn)
	udpConn.SetDeadline(time.Time{})
	udpFile, err := udpConn.File()
	if err != nil {
		return common.Errf("failed to retrieve copy of the underlying UDP connection file")
	}
	c.deferFuncs = append(c.deferFuncs, func() error {
		udpConn.SetDeadline(time.Unix(0, 1)) // unblock ReadMsgUDPAddrPort
		return udpFile.Close()
	})
	if err := c.core.bpf.ListenSocketMap.Update(consts.OneKey, uint64(udpFile.Fd()), ebpf.UpdateAny); err != nil {
		return err
	}
	for i, pc := range listener.extraPacketConns {
		uc := pc.(*net.UDPConn)
		uc.SetDeadline(time.Time{})
		f, err := uc.File()
		if err != nil {
			return common.Errf("failed to retrieve copy of the underlying UDP connection file")
		}
		c.deferFuncs = append(c.deferFuncs, func() error {
			uc.SetDeadline(time.Unix(0, 1)) // unblock ReadMsgUDPAddrPort
			return f.Close()
		})
		key := consts.ParamKey(2*(i+1) + 1)
		if err := c.core.bpf.ListenSocketMap.Update(key, uint64(f.Fd()), ebpf.UpdateAny); err != nil {
			return err
		}
	}

	sentReady = true
	readyChan <- true
	// Reports process gauges every 10 seconds: runtime heap/stack, RSS, the Go
	// soft memory limit, the bytes still held by the buffer pools, and the
	// traffic totals. Publishing them here (instead of per request) keeps
	// /api/metrics a single cheap fetch for dashboards: ReadMemStats stops the
	// world, and the traffic totals are just two atomic loads.
	common.Metrics.MemLimit.With0().Set(debug.SetMemoryLimit(-1))
	tickerMem := time.NewTicker(10 * time.Second)
	go func() {
		defer tickerMem.Stop()
		for {
			select {
			case <-tickerMem.C:
				c.publishProcessGauges()
			case <-c.ctx.Done():
				return
			}
		}
	}()
	for _, l := range append([]net.Listener{listener.tcpListener}, listener.extraTcpListeners...) {
		go c.loopTcp(l)
	}

	DefaultAnyfromPool = NewAnyfromPool()
	go DefaultAnyfromPool.Start(c.ctx)

	udpTaskChan := c.startUdpWorkers(100)
	udpConns := make([]*net.UDPConn, 0, len(listener.extraPacketConns)+1)
	udpConns = append(udpConns, udpConn)
	for _, pc := range listener.extraPacketConns {
		uc := pc.(*net.UDPConn)
		uc.SetDeadline(time.Time{})
		udpConns = append(udpConns, uc)
	}
	for _, uc := range udpConns {
		go c.loopUdp(uc, udpTaskChan)
	}

	c.bpfMapJanitor.Start(c.ctx)
	// Datapath events (bounded-map write failures) are pushed over the event
	// ring buffer; this control plane reacts to them while it is serving. The
	// reader itself follows the bpf state, so a hot reload keeps it alive.
	setDatapathEventSink(&datapathEventSink{owner: c, janitor: &c.bpfMapJanitor})
	startDatapathEventConsumer(c.core.bpf)

	<-c.ctx.Done()
	return nil
}

func (c *ControlPlane) loopTcp(tcpListener net.Listener) {
	for {
		select {
		case <-c.ctx.Done():
			return
		default:
		}
		lconn, err := tcpListener.Accept()
		if err != nil {
			if !strings.Contains(err.Error(), "use of closed network connection") {
				log.Errorf("%+v", common.Wrap(err, "Error when accept"))
			}
			break
		}
		go func(lconn net.Conn) {
			c.inConnections.Store(lconn, struct{}{})
			// Unconditional close on the way out: handleConn itself only
			// closes lconn via the deferred sniffer, which is registered
			// when sniffing is enabled. On every early-error path (dial
			// failure, not-alive discard, no-alive-dialer routing error)
			// with sniffing disabled, nothing used to close lconn — the
			// client socket stayed ESTABLISHED and the browser spun
			// forever on a connection nobody would ever serve or reset.
			defer lconn.Close()
			defer c.inConnections.Delete(lconn)
			if err := c.handleConn(lconn); err != nil && c.ctx.Err() == nil {
				if log.IsLevelEnabled(log.ErrorLevel) {
					log.Errorf("%+v", common.Wrap(err, "handleConn"))
				}
			}
		}(lconn)
	}
}

type udpRoutineParam struct {
	buf []byte
	src netip.AddrPort
	dst netip.AddrPort
}

// shouldBypassUdpOrdering reports whether a UDP packet destined to dstPort
// should skip the per-flow ordered queue. Latency/drop-sensitive request-
// response protocols (DNS, STUN, SIP/RTP) and QUIC (443/8443, which is
// reorder-immune at the protocol layer) bypass ordering; all other traffic —
// game flows in particular — is preserved in per-flow FIFO order.
func shouldBypassUdpOrdering(dstPort uint16) bool {
	switch dstPort {
	case 53, 123, 3478, 443, 8443: // DNS, NTP, STUN, QUIC
		return true
	}
	// VoIP media (RTP 5004-5060) and signaling (SIP 5060).
	return dstPort >= 5004 && dstPort <= 5060
}

var udpRoutineParamPool = sync.Pool{
	New: func() any { return &udpRoutineParam{} },
}

func obtainUdpRoutineParam(udpConn *net.UDPConn) (param *udpRoutineParam, err error) {
	param = udpRoutineParamPool.Get().(*udpRoutineParam)
	param.buf = pool.GetBuffer(consts.EthernetMtu)
	oobBuf := pool.GetBuffer(128)
	defer pool.PutBuffer(oobBuf)
	n, oobn, _, src, err := udpConn.ReadMsgUDPAddrPort(param.buf, oobBuf)
	if err != nil {
		pool.PutBuffer(param.buf)
		recycleUdpRoutineParam(param)
		return nil, err
	}
	param.src = src
	param.buf = param.buf[:n]
	// Resolve the original destination (tproxy) up front so the caller can
	// decide whether this flow needs ordering before handing the packet off.
	// oobBuf is only needed for this resolution, so release it here.
	param.dst = RetrieveOriginalDest(oobBuf[:oobn])
	if param.dst.IsValid() {
		param.src = common.ConvergeAddrPort(param.src)
		param.dst = common.ConvergeAddrPort(param.dst)
	} else {
		log.Errorf("Invalid dst from oob: %v, cap: %d", oobBuf[:oobn], cap(oobBuf))
	}
	return param, nil
}

func recycleUdpRoutineParam(param *udpRoutineParam) {
	param.buf = nil
	udpRoutineParamPool.Put(param)
}

func (c *ControlPlane) loopUdp(udpConn *net.UDPConn, udpTaskChan chan *udpRoutineParam) {
	for {
		select {
		case <-c.ctx.Done():
			return
		default:
		}
		param, err := obtainUdpRoutineParam(udpConn)
		if err != nil {
			if !strings.Contains(err.Error(), "use of closed network connection") {
				if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
					log.Errorf("ReadMsgUDPAddrPort failed: %v", err)
				}
			}
			break
		}
		if !param.dst.IsValid() {
			// Malformed oob: drop the packet and keep reading.
			pool.PutBuffer(param.buf)
			recycleUdpRoutineParam(param)
			continue
		}
		if shouldBypassUdpOrdering(param.dst.Port()) {
			// Latency-sensitive / reorder-immune traffic (DNS, STUN, VoIP,
			// QUIC): hand off to the unordered worker pool.
			select {
			case udpTaskChan <- param:
			case <-c.ctx.Done():
				pool.PutBuffer(param.buf)
				recycleUdpRoutineParam(param)
			}
		} else {
			// Ordering-sensitive traffic (e.g. games): emit from the serial
			// read loop so same-(src,dst) packets enter the per-flow queue in
			// arrival order, preserving FIFO up to handlePkt.
			emitTask := obtainUdpEmitTask(param.src, param.dst, param.buf, c)
			if !c.udpTaskPool.EmitTask(AddrPortPair{Src: param.src, Dst: param.dst}, emitTask) {
				recycleUdpEmitTask(emitTask)
			}
			recycleUdpRoutineParam(param)
		}
	}
}

func (c *ControlPlane) startUdpWorkers(workerCount int) chan *udpRoutineParam {
	udpTaskChan := make(chan *udpRoutineParam, 10240)
	for range workerCount {
		go func(cp *ControlPlane, ch chan *udpRoutineParam) {
			for {
				select {
				case <-cp.ctx.Done():
					return
				case p, ok := <-ch:
					if !ok {
						return
					}
					cp.udpRoutine(p)
				}
			}
		}(c, udpTaskChan)
	}
	return udpTaskChan
}

func (c *ControlPlane) udpRoutine(param *udpRoutineParam) {
	defer recycleUdpRoutineParam(param)
	dst := param.dst
	src := param.src
	data := param.buf
	/// Handle DNS
	// To keep consistency with kernel program, we only sniff DNS request sent to 53.
	if dst.Port() == 53 {
		var routingResult *bpfRoutingResult
		var ok bool
		if routingResult, ok = c.dnsRoutingResultCache.Get(src.Addr()); !ok {
			// Don't use ObtainBpfRoutingResult() because it would be saved in cache.
			// A missing routing result fails open for DNS: see
			// resolveUdpDnsRoutingResult. Dropping here used to kill every DNS
			// query — static/local entries included — whenever the dataplane
			// failed to record a flow.
			var cacheable bool
			routingResult, cacheable = resolveUdpDnsRoutingResult(c.core.RetrieveUDPRoutingResult, src, dst)
			if !cacheable {
				logDnsRoutingMissThrottled(src, dst)
			} else {
				c.dnsRoutingResultCache.Save(src.Addr(), routingResult)
			}
		}
		if routingResult.Must == 0 {
			dq := ObtainDnsRequest(src, dst, routingResult, false)
			handled := c.dnsController.Handle(data, dq)
			if handled {
				RecycleDnsRequest(dq)
				pool.PutBuffer(data)
				return
			}
			RecycleDnsRequest(dq)
		}
	}

	// Unordered path (bypassed ordering): handle the packet directly.
	if e := c.handlePkt(data, src, dst); e != nil && c.ctx.Err() == nil {
		if log.IsLevelEnabled(log.ErrorLevel) {
			log.Errorf("%+v", common.Wrap(e, "handlePkt"))
		}
	}
	pool.PutBuffer(data)
}

type emitParam struct {
	AddrPortPair
	data []byte
	c    *ControlPlane
}

var udpEmitTaskPool = sync.Pool{
	New: func() any { return &UdpTask[emitParam]{} },
}

func udpEmitTaskFunc(t *UdpTask[emitParam]) {
	p := &t.param
	defer recycleUdpEmitTask(t)
	if e := p.c.handlePkt(p.data, p.Src, p.Dst); e != nil && p.c.ctx.Err() == nil {
		if log.IsLevelEnabled(log.ErrorLevel) {
			log.Errorf("%+v", common.Wrap(e, "handlePkt"))
		}
	}
}

func obtainUdpEmitTask(src, dst netip.AddrPort, data []byte, c *ControlPlane) *UdpTask[emitParam] {
	t := udpEmitTaskPool.Get().(*UdpTask[emitParam])
	t.param.Src = src
	t.param.Dst = dst
	t.param.data = data
	t.param.c = c
	t.exec = udpEmitTaskFunc
	return t
}

func recycleUdpEmitTask(t *UdpTask[emitParam]) {
	pool.PutBuffer(t.param.data)
	t.param.data = nil
	t.exec = nil
	udpEmitTaskPool.Put(t)
}

func (c *ControlPlane) ListenAndServe(readyChan chan<- bool, port uint16, reuseport uint8) (listener *Listener, err error) {
	if reuseport == 0 {
		reuseport = 1
	}
	// Listen.
	// Dual-stack tproxy listener. The eBPF datapath assigns every packet of
	// one l4 protocol to a single listener socket (listen_socket_map keys by
	// l4proto, not by family), so that socket must accept both address
	// families: an IPv6 socket with IPV6_V6ONLY=0 also takes IPv4 (as
	// v4-mapped) connections, which is exactly what upstream does with its
	// explicit tcp4+tcp6 pair collapsed into one socket. With a v4-only
	// listener, IPv6 flows were tproxied into daens and then starved — the
	// kernel never found a socket to deliver them to, and the client saw
	// endless SYN retransmits.
	var listenConfig = net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			if err := dialer.TproxyControl(c); err != nil {
				return err
			}
			// IPV6_V6ONLY does not exist on a genuine IPv4 socket; that is
			// the v4-only fallback below, so the error is deliberately
			// ignored.
			_ = c.Control(func(fd uintptr) {
				_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_V6ONLY, 0)
			})
			return nil
		},
	}
	if reuseport > 1 {
		// Every socket of a reuseport group must set SO_REUSEPORT before
		// bind, with identical effective socket options.
		baseControl := listenConfig.Control
		listenConfig.Control = func(network, address string, c syscall.RawConn) error {
			if err := baseControl(network, address, c); err != nil {
				return err
			}
			var sockOptErr error
			if err := c.Control(func(fd uintptr) {
				if err := unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1); err != nil {
					sockOptErr = fmt.Errorf("error setting SO_REUSEPORT socket option: %w", err)
				}
			}); err != nil {
				return err
			}
			return sockOptErr
		}
	}
	listenAddr := net.JoinHostPort(c.listenIp, strconv.Itoa(int(port)))
	v4ListenAddr := net.JoinHostPort("0.0.0.0", strconv.Itoa(int(port)))
	tcpListeners := make([]net.Listener, 0, int(reuseport))
	packetConns := make([]net.PacketConn, 0, int(reuseport))
	cleanup := func() {
		for _, l := range tcpListeners {
			_ = l.Close()
		}
		for _, pc := range packetConns {
			_ = pc.Close()
		}
	}
	for i := 0; i < int(reuseport); i++ {
		tcpListener, err := listenConfig.Listen(context.TODO(), "tcp6", listenAddr)
		if err != nil {
			// No IPv6 support on this host: fall back to a v4-only socket.
			tcpListener, err = listenConfig.Listen(context.TODO(), "tcp", v4ListenAddr)
			if err != nil {
				cleanup()
				return nil, common.Errf("listenTCP: %w", err)
			}
		}
		tcpListeners = append(tcpListeners, tcpListener)
		packetConn, err := listenConfig.ListenPacket(context.TODO(), "udp6", listenAddr)
		if err != nil {
			packetConn, err = listenConfig.ListenPacket(context.TODO(), "udp", v4ListenAddr)
			if err != nil {
				_ = tcpListener.Close()
				cleanup()
				return nil, common.Errf("listenUDP: %w", err)
			}
		}
		packetConns = append(packetConns, packetConn)
	}
	listener = &Listener{
		tcpListener:       tcpListeners[0],
		packetConn:        packetConns[0],
		extraTcpListeners: tcpListeners[1:],
		extraPacketConns:  packetConns[1:],
		port:              port,
	}
	defer func() {
		if err != nil {
			_ = listener.Close()
		}
	}()

	// Serve
	if err = c.Serve(readyChan, listener); err != nil {
		return nil, common.Errf("failed to serve: %w", err)
	}

	return listener, nil
}

func (c *ControlPlane) chooseBestDnsDialer(
	req *dnsRequest,
	dnsUpstream *dns.Upstream,
	outArg *dialArgument,
) error {
	if dnsUpstream.Scheme == dns.UpstreamScheme_Static {
		// Makes dummy dial argument to avoid panic (e.g. when priting logs).
		outArg.networkType = common.IndexToNetworkType(0)
		outArg.Outbound = c.outbounds[0]
		outArg.Dialer = c.outbounds[0].Dialers[0]
		return nil
	}
	/// Choose the best l4proto+ipversion dialer, and change taregt DNS to the best ipversion DNS upstream for DNS request.
	// Get available ipversions and l4protos for DNS upstream.
	var (
		l4proto      consts.L4ProtoStr
		ipversion    consts.IpVersionStr
		bestDialer   *dialer.Dialer
		bestOutbound *outbound.DialerGroup
		bestTarget   netip.AddrPort
		// dialMark     uint32
	)
	var routeKey dnsRouteCacheKey
	if !dnsUpstream.IsAsIs {
		// AsIs's upstream instance is dynamic, so it doesn't support route cache.
		routeKey.upstream = dnsUpstream
		routeKey.src = req.Src.Addr()
	}
	// Get the min latency path.
	var networkType *common.NetworkType
	for i := 3; i >= 0; i-- {
		networkType = common.IndexToNetworkType(i)
		if !dnsUpstream.IsNetworkSupported(networkType) {
			continue
		}
		var dAddr netip.Addr
		ver := networkType.IpVersion
		proto := networkType.L4Proto
		switch ver {
		case consts.IpVersionStr_4:
			dAddr = dnsUpstream.Ip4
		case consts.IpVersionStr_6:
			dAddr = dnsUpstream.Ip6
		default:
			return common.Errf("unexpected ipversion: %v", ver)
		}
		outboundIndex := dnsUpstream.Outbound
		if outboundIndex < consts.OutboundUserDefinedMin || outboundIndex > consts.OutboundUserDefinedMax {
			var ok bool
			if routeKey.upstream != nil {
				outboundIndex, ok = c.dnsRouteCache.Get(routeKey)
			}
			if !ok {
				var err error
				// TODO: Mark
				outboundIndex, _, _, err = c.Route(req.Src, netip.AddrPortFrom(dAddr, dnsUpstream.Port), dnsUpstream.Hostname, proto.ToL4ProtoType(), req.routingResult)
				if err != nil {
					return err
				}
				if int(outboundIndex) >= len(c.outbounds) {
					return common.Errf("bad outbound index: %v", outboundIndex)
				}
				if routeKey.upstream != nil {
					c.dnsRouteCache.Save(routeKey, outboundIndex)
				}
			}
		}
		// Handles outbound redirects
		c.muOutboundRedirects.RLock()
		redirected, exists := c.outboundRedirects[outboundIndex]
		c.muOutboundRedirects.RUnlock()
		if exists {
			outboundIndex = redirected
		}
		dialerGroup := c.outbounds[outboundIndex]
		// DNS always dial IP.
		d, err := dialerGroup.Select(networkType)
		if err != nil {
			continue
		}
		bestDialer = d
		bestOutbound = dialerGroup
		l4proto = proto
		ipversion = ver
		// dialMark = mark
		break
	}

	if bestDialer == nil {
		return common.Errf("no proper dialer for DNS upstream: %v", dnsUpstream.String())
	}
	switch ipversion {
	case consts.IpVersionStr_4:
		bestTarget = netip.AddrPortFrom(dnsUpstream.Ip4, dnsUpstream.Port)
	case consts.IpVersionStr_6:
		bestTarget = netip.AddrPortFrom(dnsUpstream.Ip6, dnsUpstream.Port)
	}
	if log.IsLevelEnabled(log.TraceLevel) {
		log.WithFields(log.Fields{
			"upstream": dnsUpstream.String(),
			"choose":   string(l4proto) + "+" + string(ipversion),
			"use":      bestTarget.String(),
			"outbound": bestOutbound.Name,
			"dialer":   bestDialer.Name,
		}).Traceln("Choose DNS path")
	}
	outArg.networkType = networkType
	outArg.Dialer = bestDialer
	outArg.Outbound = bestOutbound
	outArg.Target = bestTarget
	// outArg.mark = dialMark
	return nil
}

// UpdateSubscriptions re-fetches subscriptions and hot-swaps dialers
// in existing DialerGroups without rebuilding routing or BPF state.

// subStateHash hashes the subscription-derived state: the sorted set of
// (tag, node link) pairs plus the group configs (filter/annotation/options).
// Two states with equal hashes hot-swap dialers into identical replacements —
// nothing observable changes — so UpdateSubscriptions skips the swap when the
// hashes match. maphash is seeded once per process and Reset between calls
// (sequential use under muUpdateSub), and a 64-bit collision between two
// different states is ~2^-64: even if one happened, the cost is a skipped
// update that the next round retries.
func (c *ControlPlane) subStateHash(tagToNodeList map[string][]string, groups []config.Group) uint64 {
	// Entries are combined additively, which is commutative and associative:
	// the hash is independent of map iteration order and of node order within
	// a tag, with no sorting pass at all. Addition also keeps multiplicity —
	// a duplicated node link changes the sum, so {A, A} differs from {A}.
	var sum uint64
	for tag, nodes := range tagToNodeList {
		for _, n := range nodes {
			c.subHash.Reset()
			c.subHash.WriteString(tag)
			c.subHash.WriteByte(0)
			c.subHash.WriteString(n)
			sum += c.subHash.Sum64()
		}
	}
	c.subHash.Reset()
	hashGroupConfigs(&c.subHash, groups)
	sum += c.subHash.Sum64()
	return sum
}

// hashGroupConfigs hashes the group configs by VALUE. The structs contain
// pointers ([]*Function, []*Param) freshly allocated by every config
// reparse, so %+v (which prints addresses) would produce a different hash
// for an identical config and defeat the unchanged check. Every field is
// therefore reduced to its deterministic string form: Function and Param go
// through their lossless MarshalString, and Policy is normalized to a
// function list first.
func hashGroupConfigs(h *maphash.Hash, groups []config.Group) {
	for _, g := range groups {
		fmt.Fprintf(h, "%s\x00%s\x00%s\x00", g.Name, g.Redirect, g.NextHop)
		fmt.Fprintf(h, "%d\x00%d\x00", g.CheckInterval, g.CheckTolerance)
		for _, d := range g.UdpCheckDns {
			h.WriteString(d)
			h.WriteByte(0)
		}
		if g.Policy != nil {
			for _, f := range config.FunctionListOrStringToFunctionList(g.Policy) {
				h.WriteString(f.MarshalString(true, true, true))
				h.WriteByte(0)
			}
		}
		for _, subrules := range g.Filter {
			for _, f := range subrules {
				h.WriteString(f.MarshalString(true, true, true))
				h.WriteByte(0)
			}
		}
		for _, subrules := range g.FilterAnnotation {
			for _, p := range subrules {
				hashParam(h, p)
			}
		}
		h.WriteByte(0)
	}
}

func hashParam(h *maphash.Hash, p *config_parser.Param) {
	fmt.Fprintf(h, "%s\x00%s\x00", p.Key, p.Val)
	for _, f := range p.AndFunctions {
		h.WriteString(f.MarshalString(true, true, true))
		h.WriteByte(0)
	}
	for _, sub := range p.Annotation {
		hashParam(h, sub)
		h.WriteByte(0)
	}
}

// autoUpdateSubscriptions periodically re-runs UpdateSubscriptions. A round
// whose resolved state matches the last applied one is skipped by the compare
// inside UpdateSubscriptions, so an unchanged subscription costs one fetch and
// one parse — no dialer swap, no connectivity-check churn.
func (c *ControlPlane) autoUpdateSubscriptions(ctx context.Context) {
	var t *time.Timer
	var ok bool
	for {
		if t, ok = common.SleepOrDone(ctx.Done(), c.subscriptionAutoUpdateInterval, t); !ok {
			return
		}
		if err := c.UpdateSubscriptions(); err != nil {
			log.WithError(err).Errorln("[update-sub] automatic subscription update failed")
		}
	}
}

func (c *ControlPlane) UpdateSubscriptions() error {
	c.muUpdateSub.Lock()
	defer c.muUpdateSub.Unlock()

	if c.config == nil {
		return fmt.Errorf("control plane not initialized for subscription updates")
	}

	log.Warnln("[update-sub] Starting subscription update...")

	// Phase 0: Re-read group/node/subscription definitions from config file.
	// Allows filter/policy/annotation edits without full reload.
	newGroups, newNodes, newSubs, err := c.reparseDynamicSections()
	if err != nil {
		return fmt.Errorf("re-reading config failed (use SIGUSR1 for full reload): %w", err)
	}
	if err := validateGroupStructure(c.config.Group, newGroups); err != nil {
		return fmt.Errorf("group structure changed, use SIGUSR1 for full reload: %w", err)
	}
	c.config.Group = newGroups
	c.config.Node = newNodes
	c.config.Sub = newSubs

	if err := c.rebuildOutboundRedirects(newGroups); err != nil {
		return fmt.Errorf("redirect update failed: %w", err)
	}

	// Phase 1: Re-resolve subscriptions.
	log.Infoln("[update-sub] Phase 1: re-resolving subscriptions...")
	client := http.Client{
		Transport: &http.Transport{
			// One-shot re-resolve, run per update trigger: without
			// CloseIdleConnections the abandoned keep-alive connection would
			// keep its fd and read/write loop goroutines alive forever.
			IdleConnTimeout: 90 * time.Second,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return direct.Direct.DialContext(ctx, "tcp", addr)
			},
		},
		Timeout: 30 * time.Second,
	}
	defer client.CloseIdleConnections()
	nodeStrs := make([]string, len(c.config.Node))
	for i, n := range c.config.Node {
		nodeStrs[i] = string(n)
	}
	subStrs := make([]string, len(c.config.Sub))
	for i, s := range c.config.Sub {
		subStrs[i] = string(s)
	}
	newTagToNodeList := subscription.ResolveAllSubscriptions(&client, c.subscriptionDir, nodeStrs, subStrs)
	if len(newTagToNodeList) == 0 {
		return fmt.Errorf("no nodes resolved from any subscription")
	}

	// Skip the swap when the resolved state (node links per tag plus group
	// configs) is identical to the last applied one: an unchanged
	// subscription must not reset connectivity-check state for every dialer.
	// The hash is committed only after the phases below complete, so a
	// failed round retries on the next trigger.
	hash := c.subStateHash(newTagToNodeList, c.config.Group)
	if hash == c.lastSubHash {
		log.Infoln("[update-sub] subscriptions unchanged; skipping dialer swap")
		return nil
	}

	// Phase 2: Build new DialerSet from fresh data.
	log.Infoln("[update-sub] Phase 2: building new dialer set...")
	option := dialer.NewGlobalOption(c.config.Global)
	newDialerSet := outbound.NewDialerSetFromLinks(option, newTagToNodeList)

	// Phase 3: For each user-defined outbound group, re-filter and swap dialers.
	log.Infoln("[update-sub] Phase 3: hot-swapping dialers in groups...")
	// discardedDialers accumulates dialers the swap recycled away so they can be
	// closed in Phase 4 (otherwise their underlying connections leak).
	var discardedDialers []*dialer.Dialer

	groupCfgIdx := 0
	for i := int(consts.OutboundUserDefinedMin); i < len(c.outbounds); i++ {
		group := c.outbounds[i]

		if groupCfgIdx >= len(c.config.Group) {
			log.Warnf("[update-sub] Group index %d exceeds config groups; skipping %s", groupCfgIdx, group.Name)
			groupCfgIdx++
			continue
		}
		groupCfg := c.config.Group[groupCfgIdx]
		groupCfgIdx++

		// Skip redirect groups — they don't have subscription nodes.
		if len(groupCfg.Redirect) > 0 && groupCfg.Name != groupCfg.Redirect {
			continue
		}

		// Re-filter nodes using the stored group config against fresh nodes.
		newDialers, newAnnos, err := newDialerSet.FilterAndAnnotate(
			groupCfg.Filter, groupCfg.FilterAnnotation, groupCfg.NextHop)
		if err != nil {
			return fmt.Errorf("group %q: %w", group.Name, err)
		}

		// Apply group-level option override if any.
		var groupOpt *dialer.GlobalOption
		if groupCfg.UdpCheckDns != nil || groupCfg.CheckInterval != 0 || groupCfg.CheckTolerance != 0 {
			groupOpt, err = ParseGroupOverrideOption(groupCfg, *c.config.Global)
			if err != nil {
				return fmt.Errorf("group %q: %w", group.Name, err)
			}
		}
		if groupOpt != nil {
			for j, d := range newDialers {
				cloned := d.Clone()
				cloned.GlobalOption = groupOpt
				newDialers[j] = cloned
			}
		}

		// Log updated node list.
		log.Infof("[update-sub] Group %q updated node list:", group.Name)
		for _, d := range newDialers {
			log.Infoln("\t" + d.Name)
		}
		if len(newDialers) == 0 {
			log.Infoln("\t<Empty>")
		}

		// Hot-swap dialers in the group. ReplaceDialers returns the new dialers
		// it recycled away (superseded by the old instance, which is kept to
		// preserve established connections); collect them for cleanup.
		discardedDialers = append(discardedDialers, group.ReplaceDialers(newDialers, newAnnos)...)
	}

	// Phase 4: Cleanup.
	log.Infoln("[update-sub] Phase 4: closing discarded dialers...")
	// Build current in-use set from all group dialers.
	newInuse := make(map[*dialer.Dialer]bool)
	for _, g := range c.outbounds {
		for _, d := range g.Dialers {
			newInuse[d] = true
		}
	}
	// Close dialers no longer referenced by any group. This covers both old
	// dialers carried over from the previous generation and fresh dialers this
	// update built but which ReplaceDialers recycled away. A shared dialer may
	// be reported once per group, so dedupe to avoid double Close/Disconnect.
	closedDialers := make(map[*dialer.Dialer]bool)
	for _, d := range c.inuseDialers {
		if !newInuse[d] && !closedDialers[d] {
			closedDialers[d] = true
			d.Close()
		}
	}
	for _, d := range discardedDialers {
		if !newInuse[d] && !closedDialers[d] {
			closedDialers[d] = true
			d.Close()
		}
	}

	// Clear connectivity check metrics — orphaned stale entries from removed dialers.
	// Fresh metrics will be set by the ReactivateCheck goroutines.
	common.Metrics.CheckLatency.Reset()
	common.Metrics.CheckMovingLatency.Reset()
	common.Metrics.CheckSelectLatency.Reset()
	common.Metrics.DialerSelectIndex.Reset()

	// Update the in-use dialer list and activate checks.
	c.inuseDialers = make([]*dialer.Dialer, 0, len(newInuse))
	for d := range newInuse {
		c.inuseDialers = append(c.inuseDialers, d)
		d.ReactivateCheck()
	}

	log.Warnln("[update-sub] Subscription update completed successfully")
	c.lastSubHash = hash
	runtime.GC()
	return nil
}

// reparseDynamicSections re-reads the config file and extracts group, node,
// and subscription sections — the parts that change between subscription updates.
func (c *ControlPlane) reparseDynamicSections() (groups []config.Group, nodes, subs []config.KeyableString, err error) {
	data, err := os.ReadFile(c.cfgFile)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to read config file: %w", err)
	}
	sections, err := config_parser.Parse(string(data))
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to parse config file: %w", err)
	}
	for _, sec := range sections {
		switch sec.Name {
		case "group":
			if err := config.SectionParser(reflect.ValueOf(&groups), sec); err != nil {
				return nil, nil, nil, fmt.Errorf("failed to parse group section: %w", err)
			}
		case "node":
			if err := config.SectionParser(reflect.ValueOf(&nodes), sec); err != nil {
				return nil, nil, nil, fmt.Errorf("failed to parse node section: %w", err)
			}
		case "subscription":
			if err := config.SectionParser(reflect.ValueOf(&subs), sec); err != nil {
				return nil, nil, nil, fmt.Errorf("failed to parse subscription section: %w", err)
			}
		}
	}
	if groups == nil {
		return nil, nil, nil, fmt.Errorf("group section not found in config")
	}
	return groups, nodes, subs, nil
}

// validateGroupStructure ensures the new group layout is compatible with
// the existing outbounds. Name and count must match.
func validateGroupStructure(oldGroups, newGroups []config.Group) error {
	if len(newGroups) != len(oldGroups) {
		return fmt.Errorf("group count changed (%d -> %d)", len(oldGroups), len(newGroups))
	}
	for i := range newGroups {
		old := &oldGroups[i]
		new_ := &newGroups[i]
		if old.Name != new_.Name {
			return fmt.Errorf("group name changed at index %d (%q -> %q)", i, old.Name, new_.Name)
		}
		oldIsRedirect := old.Redirect != ""
		newIsRedirect := new_.Redirect != ""
		if oldIsRedirect != newIsRedirect {
			return fmt.Errorf("group %q redirect nature changed; use SIGUSR1 for full reload", old.Name)
		}
	}
	return nil
}

// rebuildOutboundRedirects rebuilds the redirect lookup map from config groups.
func (c *ControlPlane) rebuildOutboundRedirects(groups []config.Group) error {
	redirects := make(map[consts.OutboundIndex]consts.OutboundIndex)
	for _, g := range groups {
		if g.Redirect == "" || g.Name == g.Redirect {
			continue
		}
		fromIdx, err := OutboundIndexByName(c.outbounds, g.Name)
		if err != nil {
			return fmt.Errorf("redirect source %q: %w", g.Name, err)
		}
		toIdx, err := OutboundIndexByName(c.outbounds, g.Redirect)
		if err != nil {
			return fmt.Errorf("redirect target %q: %w", g.Redirect, err)
		}
		redirects[fromIdx] = toIdx
	}
	c.muOutboundRedirects.Lock()
	c.outboundRedirects = redirects
	c.muOutboundRedirects.Unlock()

	// Sync eBPF outbound_connectivity_map for kernel-space short-circuit.
	for fromIdx, toIdx := range redirects {
		if err := c.syncRedirectToEbpf(fromIdx, toIdx); err != nil {
			return err
		}
	}
	return nil
}

// syncRedirectToEbpf updates the eBPF outbound_connectivity_map so the kernel
// program can short-circuit traffic for fromIdx. When toIdx is OutboundDirect
// or OutboundBlock, all (l4proto × ipversion) combinations are set to force
// direct/block in kernel space. Otherwise value 0 is written, restoring normal
// userspace handling.
func (c *ControlPlane) syncRedirectToEbpf(fromIdx, toIdx consts.OutboundIndex) error {
	if fromIdx == consts.OutboundDirect || fromIdx == consts.OutboundBlock {
		return fmt.Errorf("cannot redirect from reserved outbound index %d", fromIdx)
	}
	// 0: go control plane
	// 1: direct
	// 2: block
	value := uint32(0)
	if toIdx == consts.OutboundDirect || toIdx == consts.OutboundBlock {
		value = uint32(toIdx) + 1
	}
	for i := range 4 {
		networkType := common.IndexToNetworkType(i)
		key := bpfOutboundConnectivityQuery{
			Outbound:  uint8(fromIdx),
			L4proto:   networkType.L4Proto.ToL4Proto(),
			Ipversion: networkType.IpVersion.ToIpVersion(),
		}
		if err := c.core.bpf.OutboundConnectivityMap.Update(key, value, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("outbound %v l4=%v ipv=%v: %w", fromIdx, networkType.L4Proto, networkType.IpVersion, err)
		}
	}
	return nil
}

// reparseDnsSection re-reads and merges the config file, then extracts
// only the dns section via SectionParser to avoid allocating the full
// Config (which includes multi-MB routing tables).
func (c *ControlPlane) reparseDnsSection() (*config.Dns, error) {
	merger := config.NewMerger(c.cfgFile)
	sections, _, err := merger.Merge()
	if err != nil {
		return nil, fmt.Errorf("failed to merge config: %w", err)
	}
	for _, sec := range sections {
		if sec.Name == "dns" {
			var dnsCfg config.Dns
			if err := config.SectionParser(reflect.ValueOf(&dnsCfg), sec); err != nil {
				return nil, fmt.Errorf("failed to parse dns section: %w", err)
			}
			config.ApplyEmptyDnsDefaults(&dnsCfg)
			return &dnsCfg, nil
		}
	}
	return nil, fmt.Errorf("dns section not found in config")
}

// UpdateDns re-reads the dns section from the config file and hot-swaps
// the DNS controller without affecting routing, dialers, or established
// connections. DNS response cache is preserved; only the request routing
// matcher and upstream definitions are rebuilt.
func (c *ControlPlane) UpdateDns() error {
	c.muUpdateDns.Lock()
	defer c.muUpdateDns.Unlock()

	log.Warnln("[update-dns] Starting DNS update...")

	// Phase 0: Re-read dns section from config file.
	dnsCfg, err := c.reparseDnsSection()
	if err != nil {
		return fmt.Errorf("re-reading dns config failed: %w", err)
	}

	// Phase 1: Build new DNS upstream routing.
	outboundName2Id := c.buildOutboundName2Id()
	dnsUpstream, err := dns.New(dnsCfg, &dns.NewOption{
		LocationFinder:          assets.NewLocationFinder([]string{filepath.Dir(c.cfgFile)}),
		UpstreamReadyCallback:   c.cacheDnsUpstream,
		UpstreamResolverNetwork: "udp",
	}, outboundName2Id)
	if err != nil {
		return fmt.Errorf("building DNS upstream routing failed: %w", err)
	}
	if err = dnsUpstream.CheckUpstreamsFormat(); err != nil {
		return fmt.Errorf("DNS upstream format check failed: %w", err)
	}

	// Phase 2: Update package-level pool globals.
	fixedDomainTtl, err := ParseFixedDomainTtl(dnsCfg.FixedDomainTtl)
	if err != nil {
		return fmt.Errorf("parsing fixed domain TTLs: %w", err)
	}
	UdpPoolSize = dnsCfg.UdpPoolSize
	UdpPoolTtl = dnsCfg.UdpPoolTtl
	TcpPoolSize = dnsCfg.TcpPoolSize
	TcpPoolTtl = dnsCfg.TcpPoolTtl

	// Phase 3: Build new DnsController with callbacks wired to the
	// ControlPlane's routing matcher and core — these do not change
	// during a DNS-only update.
	newController, err := NewDnsController(dnsUpstream, &DnsControllerOption{
		MatchBitmap: func(fqdn string, bitmap []uint32) {
			c.routingMatcher.domainMatcher.MatchDomainBitmapInplace(fqdn, bitmap)
		},
		NewLookupCache: func(ip netip.Addr, domainBitmap *[32]uint32) error {
			if err := c.core.BatchNewDomain(ip, domainBitmap); err != nil {
				return common.Wrap(err, "BatchNewDomain")
			}
			return nil
		},
		LookupCacheTimeout: func(ip netip.Addr, domainBitmap *[32]uint32) error {
			if err := c.core.BatchRemoveDomain(ip, domainBitmap); err != nil {
				return common.Wrap(err, "BatchRemoveDomain")
			}
			return nil
		},
		ClearLookupCache: func() error {
			return c.core.ClearDomainStates()
		},
		BestDialerChooser: c.chooseBestDnsDialer,
		IpVersionPrefer:   dnsCfg.IpVersionPrefer,
		FixedDomainTtl:    fixedDomainTtl,
		MinSniffingTtl:    dnsCfg.MinSniffingTtl,
		EnableCache:       dnsCfg.EnableCache,
		EcsDefault:        dnsCfg.Ecs,
		SniffVerifyMode:   c.sniffVerifyMode,
	})
	if err != nil {
		return fmt.Errorf("building new DnsController: %w", err)
	}

	// Phase 4: Hot-swap the DNS controller. Transfer domain cache
	// state from the old controller to keep BPF domain maps in sync.
	oldController := c.dnsController
	c.dnsController = newController

	// Phase 5: Transfer domain state so BPF entries remain managed,
	// then close old controller (forwarders, request cache).
	if oldController != nil {
		oldController.TransferDomainState(newController)
		oldController.Close()
		oldController = nil
	}

	log.Warnln("[update-dns] DNS update completed successfully")
	runtime.GC()
	return nil
}

// buildOutboundName2Id reconstructs the outbound name→index mapping from
// the ControlPlane's outbound groups. Used during hot routing updates.
func (c *ControlPlane) buildOutboundName2Id() map[string]uint8 {
	m := make(map[string]uint8, len(c.outbounds))
	for i, g := range c.outbounds {
		m[g.Name] = uint8(i)
	}
	return m
}

// reparseRoutingSection re-reads and merges the config file, then extracts
// only the routing section via SectionParser to avoid allocating the full
// Config (which includes multi-MB routing tables).
func (c *ControlPlane) reparseRoutingSection() (*config.Routing, error) {
	merger := config.NewMerger(c.cfgFile)
	sections, _, err := merger.Merge()
	if err != nil {
		return nil, fmt.Errorf("failed to merge config: %w", err)
	}
	for _, sec := range sections {
		if sec.Name == "routing" {
			var routingCfg config.Routing
			if err := config.SectionParser(reflect.ValueOf(&routingCfg), sec); err != nil {
				return nil, fmt.Errorf("failed to parse routing section: %w", err)
			}
			config.ApplyMustOutboundRewrite(&routingCfg)
			return &routingCfg, nil
		}
	}
	return nil, fmt.Errorf("routing section not found in config")
}

// UpdateRouting re-reads the routing section from the config file and
// applies new rules in-place without closing dialers or disrupting
// established connections. It mirrors UpdateSubscriptions in spirit:
// only the routing layer is swapped; BPF objects, dialers, and DNS
// state are preserved.
func (c *ControlPlane) UpdateRouting() error {
	c.muUpdateRouting.Lock()
	defer c.muUpdateRouting.Unlock()

	log.Warnln("[update-routing] Starting routing update...")

	// Phase 0: Re-read routing section from config file.
	routingCfg, err := c.reparseRoutingSection()
	if err != nil {
		return fmt.Errorf("re-reading routing config failed: %w", err)
	}

	// Phase 1: Apply rules optimizers (same pipeline as full reload).
	rules, err := routing.ApplyRulesOptimizers(routingCfg.Rules,
		&routing.AliasOptimizer{},
		&routing.DatReaderOptimizer{LocationFinder: assets.NewLocationFinder([]string{filepath.Dir(c.cfgFile)})},
		&routing.MergeAndSortRulesOptimizer{},
		&routing.DeduplicateParamsOptimizer{},
	)
	if err != nil {
		return fmt.Errorf("ApplyRulesOptimizers: %w", err)
	}

	// Phase 2: Build userspace matcher (no kernel side effects).
	outboundName2Id := c.buildOutboundName2Id()
	builder, err := NewRoutingMatcherBuilder(rules, outboundName2Id, c.core.bpf, routingCfg.Fallback, c.core.ifmgr)
	if err != nil {
		return fmt.Errorf("NewRoutingMatcherBuilder: %w", err)
	}
	newRoutingMatcher, err := builder.BuildUserspace()
	if err != nil {
		return fmt.Errorf("BuildUserspace: %w", err)
	}
	c.core.domainBitLength = builder.DomainBitLength()

	// Phase 3: Build kernel space — overwrites RoutingMap + LpmArrayMap
	// + RoutingMetaMap in-place inside the shared BPF object. Existing
	// routing_tuples_map entries are untouched so established flows
	// continue with their cached decisions.
	if err = builder.BuildKernspace(); err != nil {
		return fmt.Errorf("BuildKernspace: %w", err)
	}

	// Phase 4: Atomic swap of userspace routing matcher.
	oldRoutingMatcher := c.routingMatcher
	c.routingMatcher = newRoutingMatcher
	if oldRoutingMatcher != nil {
		oldRoutingMatcher.Release()
	}

	// Phase 5: Replay DNS domain bitmaps through the new matcher.
	// The MatchBitmap callback reads c.routingMatcher dynamically, so
	// after the swap above it already uses the new domain matcher.
	if c.dnsController != nil {
		c.dnsController.ReplayDomainBitmaps(func(fqdn string, bitmap []uint32) {
			c.routingMatcher.domainMatcher.MatchDomainBitmapInplace(fqdn, bitmap)
		})
	}

	// Phase 6: Clear routing-dependent ephemeral caches.
	c.dnsRouteCache.Close()
	c.dnsRouteCache = common.NewTimeWheelCache[dnsRouteCacheKey, consts.OutboundIndex](1*time.Hour, 5*time.Second, nil)

	log.Warnln("[update-routing] Routing update completed successfully")
	runtime.GC()
	return nil
}

func (c *ControlPlane) AbortConnections() (err error) {
	var errs []error
	c.inConnections.Range(func(key, value any) bool {
		if err = key.(net.Conn).Close(); err != nil {
			errs = append(errs, err)
		}
		return true
	})
	return errors.Join(errs...)
}

func (c *ControlPlane) Close() (err error) {
	c.dnsRouteCache.Close()
	c.dnsRoutingResultCache.Close()

	// Stop janitor before cancel (so BPF maps are still valid during cleanup).
	c.bpfMapJanitor.Stop()
	// Stop reacting to datapath events; a successor installed by a hot reload
	// keeps its own registration.
	clearDatapathEventSink(c)

	// Invoke defer funcs in reverse order.
	for _, v := range slices.Backward(c.deferFuncs) {
		if e := v(); e != nil {
			// Combine errors.
			if err != nil {
				err = common.Errf("%w; %v", err, e)
			} else {
				err = e
			}
		}
	}
	for _, d := range c.inuseDialers {
		if e := d.Close(); e != nil {
			if err != nil {
				err = common.Errf("%w; %v", err, e)
			} else {
				err = e
			}
		}
	}
	c.cancel()
	if e := c.core.Close(); e != nil {
		if err != nil {
			err = common.Errf("%w; %v", err, e)
		} else {
			err = e
		}
	}
	return
}

// wipeDomainMaps removes every entry from the DNS-derived domain maps.
//
// A rule change invalidates all of their bitmaps: the entries are rebuilt from
// the DNS cache, but until then a stale one keeps matching the previous rule
// set. Report what the wipe could not remove -- including an iteration error,
// which leaves the rest untouched -- so a systematic failure cannot look like an
// already-empty map. (Same principle as kdae 875a4b23/4893a72f: a fallback that
// silently does nothing is worse than one that says so.)
func wipeDomainMaps(maps ...*ebpf.Map) (failed int, firstErr error) {
	var key [4]uint32
	var val bpfDomainRouting
	for _, m := range maps {
		iter := m.Iterate()
		for iter.Next(&key, &val) {
			if err := m.Delete(&key); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
				failed++
				if firstErr == nil {
					firstErr = err
				}
			}
		}
		if err := iter.Err(); err != nil {
			failed++
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	return failed, firstErr
}
