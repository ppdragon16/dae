/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"context"
	"errors"
	"fmt"
	"hash/maphash"
	"math"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"runtime/debug"
	"runtime/metrics"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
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
	"github.com/daeuniverse/outbound/common/tlscert"
	D "github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/pool"
	"github.com/daeuniverse/outbound/protocol/direct"
	"golang.org/x/sys/unix"

	log "github.com/daeuniverse/dae/pkg/logger"
	"github.com/daeuniverse/outbound/transport/grpc"
)

var (
	LogFileDir string
)

type dnsRouteCacheKey struct {
	upstream  *dns.Upstream
	src       netip.Addr
	pname     [16]uint8
	l4proto   consts.L4ProtoStr
	ipversion consts.IpVersionStr
}

type dnsRoutingResultCacheKey struct {
	src netip.Addr
	dst netip.Addr
}

// retiredOutboundCooldown keeps a removed outbound id reserved after
// RoutingMap stops referencing it, covering passive TCP sockets already
// queued in daens whose tcp_socket_binding_map SK_STORAGE cannot be
// scanned via RoutingTuplesMap.
const retiredOutboundCooldown = 60 * time.Second

type retiredOutbound struct {
	retiredAt      time.Time
	routingPending bool
}

// outboundTable is an immutable snapshot of the live outbound layout. Topology
// updates publish a new table; readers load it once and never observe a
// half-applied slice.
type outboundTable struct {
	groups  []*outbound.DialerGroup // indexed by stable OutboundIndex; nil = free slot
	order   []consts.OutboundIndex  // live outbounds in config declaration order
	name2ID map[string]uint8
	viaDeps map[consts.OutboundIndex][]consts.OutboundIndex
	// retired holds the ids of removed user outbounds whose cached routing
	// results or queued tcp_socket_binding_map entries may still name them.
	// The map reserves those ids (no group object or name is retained);
	// reclaimRetiredOutbounds releases an id only after RoutingMap no longer
	// emits it, retiredOutboundCooldown has elapsed, an RCU grace period ran,
	// and no RoutingTuplesMap entry references it.
	retired map[consts.OutboundIndex]retiredOutbound
}

// isRetired reports whether id was removed and is still reserved for cached
// routing results.
func (t *outboundTable) isRetired(id consts.OutboundIndex) bool {
	if t == nil {
		return false
	}
	_, ok := t.retired[id]
	return ok
}

func (c *ControlPlane) outboundTable() *outboundTable {
	if t := c.outbounds.Load(); t != nil {
		return t
	}
	return &outboundTable{}
}

func (c *ControlPlane) outboundGroups() []*outbound.DialerGroup {
	return c.outboundTable().groups
}

const inConnShards = 32

type inConnShard struct {
	mu sync.Mutex
	m  map[net.Conn]struct{}
	_  [48]byte
}

// inConnSet tracks accepted TCP connections across cache-line-padded shards
// for shutdown abort, avoiding write-heavy sync.Map key boxing and node allocs.
type inConnSet struct {
	shards [inConnShards]inConnShard
	seq    atomic.Uint64
}

func (s *inConnSet) add(conn net.Conn) uint64 {
	idx := s.seq.Add(1) & (inConnShards - 1)
	sh := &s.shards[idx]
	sh.mu.Lock()
	if sh.m == nil {
		sh.m = make(map[net.Conn]struct{})
	}
	sh.m[conn] = struct{}{}
	sh.mu.Unlock()
	return idx
}

func (s *inConnSet) remove(idx uint64, conn net.Conn) {
	sh := &s.shards[idx]
	sh.mu.Lock()
	delete(sh.m, conn)
	sh.mu.Unlock()
}

// tcpResetDrainDelay gives the kernel a brief window to flush TCP RST frames
// sent by SO_LINGER(0) closes through dae0_ingress/redirect_track before
// detaching TC hooks and tearing down daens.
var tcpResetDrainDelay = 50 * time.Millisecond

func closeConnWithRST(c net.Conn) (lingerSet bool, err error) {
	if c == nil {
		return false, nil
	}
	if tc, ok := c.(interface{ SetLinger(int) error }); ok {
		lingerSet = tc.SetLinger(0) == nil
	}
	return lingerSet, c.Close()
}

func (s *inConnSet) abortAllWithRST() (int, error) {
	var conns []net.Conn
	for i := range inConnShards {
		sh := &s.shards[i]
		sh.mu.Lock()
		for c := range sh.m {
			conns = append(conns, c)
		}
		clear(sh.m)
		sh.mu.Unlock()
	}
	aborted := 0
	var errs []error
	for _, c := range conns {
		lingerSet, err := closeConnWithRST(c)
		if err == nil || (lingerSet && errors.Is(err, net.ErrClosed)) {
			aborted++
			continue
		}
		if errors.Is(err, net.ErrClosed) {
			continue
		}
		errs = append(errs, err)
	}
	return aborted, errors.Join(errs...)
}

type ControlPlane struct {
	core       *controlPlaneCore
	deferFuncs []func() error
	listenIp   string

	// outbounds is published atomically so topology changes (update-sub adding,
	// removing or reordering groups) can swap in a fresh table while the hot
	// path keeps reading it without a lock. groups is indexed by stable
	// OutboundIndex; a removed user group leaves a nil hole until its id is
	// reused, direct/block always occupy 0 and 1. order lists the live
	// outbounds in config declaration order (direct, block, then configured
	// groups) for display/API iteration, since ids no longer follow config order.
	outbounds      atomic.Pointer[outboundTable]
	groupDefHashes map[string]uint64
	inConnections  inConnSet
	// retiredDialers are wrappers no group references any more but whose
	// existing connections are still draining (see Dialer.Retire). They close
	// themselves when idle; plane shutdown closes whatever is left.
	retiredDialers sync.Map

	dnsController atomic.Pointer[DnsController]
	// appliedDnsConfig/appliedRoutingConfig are the last DNS/routing configs
	// installed by a hot update. They let the cmd layer keep its diff snapshot
	// in sync without re-reading the config file. Nil until the first hot
	// update of that section.
	appliedDnsConfig     *config.Dns
	appliedRoutingConfig *config.Routing

	routingMatcher atomic.Pointer[RoutingMatcher]
	// The explain endpoint reports the rule that decided a flow. The matcher
	// frees the rule AST after building, so the rendered rule texts, the
	// fallback text and a generation counter are published alongside each
	// matcher build; a reader takes all three under muUpdateRouting, which is
	// the same mutex updateRouting holds while swapping the matcher.
	routingRuleTexts    atomic.Pointer[[]string]
	routingFallbackText atomic.Pointer[string]
	routingGeneration   atomic.Uint32

	ctx    context.Context
	cancel context.CancelFunc

	wanInterface []string
	lanInterface []string

	runtimeStore *runtimeConfigStore
	// trafficLogger is swapped atomically so enable_traffic_log can change
	// without restarting the plane.
	trafficLogger atomic.Pointer[TrafficLogger]
	// globalConfig is the last applied full global section, used to reject
	// changes to fields that are not hot-updatable (and keep reload rollback
	// consistent).
	globalConfig config.Global

	outboundRedirects     map[consts.OutboundIndex]consts.OutboundIndex
	outboundRedirectsSnap atomic.Pointer[outboundRedirectTable]
	muOutboundRedirects   sync.RWMutex
	dnsRouteCache         atomic.Pointer[common.TimeWheelCache[dnsRouteCacheKey, consts.OutboundIndex]]
	dnsRoutingResultCache atomic.Pointer[common.TimeWheelCache[dnsRoutingResultCacheKey, *bpfRoutingResult]]

	udpTaskPool *UdpTaskPool[AddrPortPair, emitParam]

	bpfMapJanitor bpfMapJanitor
	// loopMu/loopsClosed serialize loopWg.Add in Serve() against loopWg.Wait
	// in close() so a concurrent Close() can never race WaitGroup.Add/Wait.
	loopMu      sync.Mutex
	loopsClosed bool
	listener    *Listener
	// loopWg tracks loopTcp and loopUdp goroutines so Close() waits for all
	// accept/read loops to exit before returning (essential on SIGUSR1 hot
	// reload where listeners are reused by the successor plane).
	loopWg sync.WaitGroup
	// metricsReconcileMu serializes DNS controller publication with the
	// metrics janitor's keep-set calculation. Without it, a janitor holding an
	// old controller could prune series belonging to a just-published new DNS
	// configuration.
	metricsReconcileMu sync.Mutex
	// outboundMetricsMu serializes outbound-table publication (including the
	// retire/close handoff that follows it) with the metrics janitor's
	// outbound and dialer keep-set calculation. Otherwise a janitor holding an
	// old table snapshot could prune a just-created dialer's series.
	outboundMetricsMu sync.Mutex
	// dnsMetricsKeepScratch is reused by the janitor under metricsReconcileMu
	// so the 30s reconcile does not allocate a fresh label-set map each pass.
	dnsMetricsKeepScratch map[string]struct{}
	// outboundMetricsKeepScratch is owned by the metrics janitor goroutine and
	// reused while pruning series for retired outbounds.
	outboundMetricsKeepScratch map[string]struct{}
	// dialerMetricsKeepScratch is likewise janitor-owned and reused while
	// pruning series for closed dialer wrappers.
	dialerMetricsKeepScratch map[string]struct{}
	// metricsJanitorWg tracks the metrics janitor goroutine so Close() waits
	// for its current reconcile pass before a hot-reload successor starts.
	metricsJanitorWg sync.WaitGroup
	// closeOnce/closeErr make Close idempotent; a plane can be closed by a
	// reload and again by the deferred shutdown path.
	closeOnce sync.Once
	closeErr  error
	closed    atomic.Bool

	// autoSubMu serializes starting/stopping the autoUpdateSubscriptions loop
	// across hot reloads (rollback-safe) and Close().
	autoSubMu     sync.Mutex
	autoSubCancel context.CancelFunc
	autoSubDone   chan struct{}

	// Subscription update support.
	cfgFile string
	// filterLines maps an outbound to the canonical text of each of its config
	// `filter:` lines. The control API compares it with the file before rewriting a
	// priority annotation, which is keyed by line index. Stored as a snapshot on
	// the plane (not on DialerGroup): reload replaces the map wholesale, so nothing
	// outlives the group it describes.
	filterLines                 atomic.Pointer[map[string][]string]
	subscriptionDir             string
	subscriptionIntervalChanged chan struct{}
	lastSubHash                 uint64
	subHash                     maphash.Hash
	// resolvedLinks holds the links selected by the live groups, so a global
	// transport update can rebuild dialers without fetching subscriptions again.
	// Unused resolved nodes are intentionally not retained. Guarded by muUpdateSub.
	resolvedLinks map[string][]string

	// dynEntries/dynFP cache the inputs of the last successful dynamic-sections
	// parse: the files the merge read and a fingerprint of their contents. When
	// an update finds them unchanged it reuses the parsed Group/Node/Sub
	// already held by config instead of re-running the grammar parse, which
	// allocates on the order of 20 MB for a small config and runs every
	// subscription update. Guarded by muUpdateSub.
	dynEntries  []string
	dynFP       uint64
	dynFPValid  bool
	config      *config.ConfigTrimmed
	muUpdateSub sync.Mutex

	// UpdatingHot serializes all SIGHUP-triggered hot updates (sub, internal
	// static-DNS reload, geo, smart, all) before the progress file is written,
	// preventing overlapping or raw SIGHUP signals from clobbering progress.
	UpdatingHot atomic.Bool

	// DNS update support.
	muUpdateDns sync.Mutex

	// Routing update support.
	muUpdateRouting sync.Mutex

	// Global update support.
	muUpdateGlobal sync.Mutex

	// API update support (owned by the cmd layer, guarded here alongside the
	// other update operations).
	UpdatingApi atomic.Bool

	// tcpUserTimeoutInherited is true when TCP_USER_TIMEOUT was successfully
	// configured on every listening TCP socket (Linux inherits icsk_user_timeout
	// to accepted sockets via inet_csk_clone_lock), avoiding a per-accept
	// setsockopt syscall in handleConn.
	tcpUserTimeoutInherited atomic.Bool

	// nowFn is an optional test clock hook for outbound retirement cooldowns.
	nowFn func() time.Time
}

func (c *ControlPlane) now() time.Time {
	if c != nil && c.nowFn != nil {
		return c.nowFn()
	}
	return time.Now()
}

// globalRuntime is the hot-updatable portion of global read on the data path.
// It is published as one immutable snapshot so a connection sees a consistent
// set of values across a global update.
type globalRuntime struct {
	dialTargetOverride bool
	rerouteMode        consts.RerouteMode
	sniffingTimeout    time.Duration
	sniffVerifyMode    consts.SniffVerifyMode
	udpSniffPorts      []uint16
	// noConnectivityOutbound/noConnectivityTrySniff are consumed by the
	// alive-change callbacks of existing groups; callbacks keep a pointer to the
	// shared store so a hot update reaches groups created long ago.
	noConnectivityOutbound         consts.OutboundIndex
	noConnectivityTrySniff         bool
	subscriptionAutoUpdateInterval time.Duration
	// Check defaults read by dialer check loops and group selectors.
	checkOptions dialer.CheckOptions
}

type runtimeConfigStore struct {
	v atomic.Pointer[globalRuntime]
}

func (s *runtimeConfigStore) load() *globalRuntime {
	if s != nil {
		if g := s.v.Load(); g != nil {
			return g
		}
	}
	return &globalRuntime{}
}

func (s *runtimeConfigStore) store(g *globalRuntime) {
	if s != nil {
		s.v.Store(g)
	}
}

func (c *ControlPlane) runtimeConfig() *globalRuntime {
	return c.runtimeStore.load()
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
	globalSnapshot := *global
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
	succeeded := false
	var initCleanup []func()
	defer func() {
		if !succeeded {
			for i := len(initCleanup) - 1; i >= 0; i-- {
				initCleanup[i]()
			}
			for i := len(deferFuncs) - 1; i >= 0; i-- {
				_ = deferFuncs[i]()
			}
		}
	}()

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
		log.WithError(err).Warnf("Failed to create BPF pin dir %s; continuing without bpffs pinning (configureTCX will fall back as needed)", pinPath)
	}

	// Validate the crash policy before any datapath work: a typo must not be
	// discovered after the programs are attached.
	crashBehavior, err := consts.ParseCrashBehavior(global.UnexpectedExitBehavior)
	if err != nil {
		return nil, common.Wrap(err, "unexpected_exit_behavior")
	}

	/// Load pre-compiled programs and maps into the kernel.
	// On cold start (_bpf == nil), run fullLoadBpfObjects concurrently with
	// userspace initialization (dialer creation, initial connectivity probes,
	// geodata loading, and routing/DNS matcher compilation) and join right
	// before committing live BPF maps in BuildKernspace.
	if _bpf == nil {
		log.Infof("Loading eBPF programs and maps into the kernel...")
		log.Infof("The loading process takes about 120MB free memory, which will be released after loading. Insufficient memory will cause loading failure.")
	}
	var ProgramOptions = ebpf.ProgramOptions{
		KernelTypes: nil,
	}
	if os.Getenv("DAE_BPF_VERIFIER_LOG") == "1" {
		ProgramOptions.LogLevel = ebpf.LogLevelBranch | ebpf.LogLevelStats
	}
	collectionOpts := &ebpf.CollectionOptions{
		Maps: ebpf.MapOptions{
			PinPath: pinPath,
		},
		Programs: ProgramOptions,
	}
	type bpfLoadResult struct {
		bpf *bpfState
		err error
	}
	var (
		bpf       *bpfState
		ownedBpf  *bpfState
		bpfLoadCh chan bpfLoadResult
		bpfJoined bool
	)
	if _bpf != nil {
		if s, ok := _bpf.(*bpfState); ok {
			bpf = s
		} else {
			return nil, common.Errf("unexpected bpf type: %T", _bpf)
		}
		log.Infof("Loaded eBPF programs and maps")
	} else {
		bpfLoadCh = make(chan bpfLoadResult, 1)
		initCleanup = append(initCleanup, func() {
			if !bpfJoined {
				res := <-bpfLoadCh
				if res.bpf != nil {
					_ = res.bpf.Close()
				}
			} else if ownedBpf != nil {
				_ = ownedBpf.Close()
			}
		})
		loadOpts := &loadBpfOptions{
			PinPath:           pinPath,
			TproxyReuseport:   globalSnapshot.TproxyReuseport,
			SoMarkFromDae:     globalSnapshot.SoMarkFromDae,
			CollectionOptions: collectionOpts,
			KernelVersion:     &kernelVersion,
		}
		go func() {
			loaded := &bpfState{bpfObjects: new(bpfObjects)}
			if lerr := fullLoadBpfObjects(loaded.bpfObjects, loadOpts); lerr != nil {
				bpfLoadCh <- bpfLoadResult{err: lerr}
				return
			}
			bpfLoadCh <- bpfLoadResult{bpf: loaded}
		}()
	}
	core := newControlPlaneCore(
		bpf,
		&kernelVersion,
		_bpf != nil,
	)
	initCleanup = append(initCleanup, func() {
		// Flip back.
		core.Flip()
		_ = core.Close()
	})

	common.InitMetrics()
	if os.Getenv("DAE_BUFFER_TRACK_STACK") == "1" {
		pool.EnableTrackingStack.Store(true)
		log.Warnln("Buffer pool stack tracking enabled (DAE_BUFFER_TRACK_STACK=1). This records a stack on every GetBuffer/PutBuffer and is for leak diagnosis only.")
	}

	/// DialerGroups (outbounds).
	if global.AllowInsecure {
		log.Warnln("AllowInsecure is enabled, but it is not recommended. Please make sure you have to turn it on.")
	}
	consts.VerifyRerouteMode(string(global.RerouteMode))
	consts.VerifySniffVerifyMode(string(global.SniffVerifyMode))

	/// Init DialerGroups.
	runtimeSnapshot, err := newGlobalRuntime(global)
	if err != nil {
		return nil, err
	}
	runtimeStore := &runtimeConfigStore{}
	runtimeStore.store(runtimeSnapshot)
	option := dialer.NewGlobalOption(global.Trim())
	option.CheckOptionsProvider = &globalCheckOptionsProvider{store: runtimeStore}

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
	// Close every group and deduplicated dialer created during NewControlPlane
	// if initialization fails before succeeded = true (prevents leaking 2*N
	// connectivity-check goroutines and underlying proxy sessions on reload error).
	trackedDialers := make(map[*dialer.Dialer]struct{})
	trackDialer := func(d *dialer.Dialer) {
		if d != nil {
			trackedDialers[d] = struct{}{}
		}
	}
	initCleanup = append(initCleanup, func() {
		seen := make(map[*dialer.Dialer]struct{})
		closeDialer := func(d *dialer.Dialer) {
			if d == nil {
				return
			}
			if _, ok := seen[d]; ok {
				return
			}
			seen[d] = struct{}{}
			_ = d.Close()
		}
		for _, g := range outbounds {
			if g == nil {
				continue
			}
			_ = g.Close()
			for _, d := range g.DialersSnapshot() {
				closeDialer(d)
			}
		}
		for d := range trackedDialers {
			closeDialer(d)
		}
		closeDialer(direct)
		closeDialer(block)
	})

	// Validate group redirect and via targets and cycles before
	// constructing any dialers or groups.
	if err := ValidateOutboundGroupDAG(groups); err != nil {
		return nil, err
	}
	if global.CaPath != "" {
		if err := tlscert.ValidateCAFile(global.CaPath); err != nil {
			return nil, fmt.Errorf("invalid ca_path %q: %w", global.CaPath, err)
		}
	}

	// Construct the ControlPlane early so GroupDialers created while building
	// outbound groups can bind to plane.resolveOutboundGroup regardless of
	// group declaration order.
	ctx, cancel := context.WithCancel(context.Background())
	initCleanup = append(initCleanup, cancel)
	plane := &ControlPlane{
		core:                        core,
		deferFuncs:                  deferFuncs,
		listenIp:                    "::",
		runtimeStore:                runtimeStore,
		subscriptionIntervalChanged: make(chan struct{}, 1),
		ctx:                         ctx,
		cancel:                      cancel,
		lanInterface:                global.LanInterface,
		wanInterface:                global.WanInterface,
		globalConfig:                globalSnapshot,

		udpTaskPool: NewUdpTaskPool[AddrPortPair, emitParam](AddrPortPairHash),

		bpfMapJanitor: newBpfMapJanitor(func() *bpfObjects { return core.bpf.bpfObjects }),
	}

	// Filter out groups.
	// FIXME: Ugly code here: reset the grpc client cache manually. Meek
	// needs no manual reset: each dialer owns its HTTP transport, so a
	// reload picks up fresh transports automatically.
	grpc.CleanGlobalClientConnectionCache()

	// Per-outbound canonical `filter:` line text (the panel's write-back guard).
	filterLines := make(map[string][]string, len(groups))
	dialerSet := outbound.NewDialerSetFromLinks(option, tagToNodeList)
	dialerSet.SetGroupResolver(plane.resolveOutboundGroup)
	groupNameRedirects := make(map[string]string)
	readyNotify := make(chan struct{}, 1)
	for _, group := range groups {
		members, err := buildOutboundGroupMembers(group, dialerSet, option, direct, trackDialer)
		if err != nil {
			return nil, err
		}
		id := uint8(len(outbounds))
		var groupRef atomic.Pointer[outbound.DialerGroup]
		baseCb := core.outboundAliveChangeCallbackWithGuard(id, group.Name, runtimeStore, func() bool {
			cur := groupRef.Load()
			return cur != nil && cur.IsClosed()
		})
		dialerGroup := outbound.NewDialerGroup(
			members.option,
			group.Name,
			members.dialers,
			members.annotations,
			members.policy,
			func(alive bool, networkType *common.NetworkType) {
				if alive {
					select {
					case readyNotify <- struct{}{}:
					default:
					}
				}
				baseCb(alive, networkType)
				if alive {
					cur := groupRef.Load()
					if cur == nil || !cur.IsClosed() {
						plane.notifyViaDependents(consts.OutboundIndex(id))
					}
				}
			},
		)
		groupRef.Store(dialerGroup)
		if members.redirect {
			groupNameRedirects[group.Name] = group.Redirect
		} else {
			dialerGroup.SetAnnotationLines(ownerLineMap(members.dialers, members.ownerLineByProperty))
			filterLines[group.Name] = members.filterLines
		}
		outbounds = append(outbounds, dialerGroup)
	}
	// Close any base dialer wrapper that was cloned for a check-override group
	// and is not referenced by any live group, so its underlyingRefs count does
	// not remain pinned >= 1 forever.
	inUseDialers := make(map[*dialer.Dialer]struct{}, len(trackedDialers)+2)
	inUseDialers[direct] = struct{}{}
	inUseDialers[block] = struct{}{}
	for _, g := range outbounds {
		if g == nil {
			continue
		}
		for _, d := range g.DialersSnapshot() {
			inUseDialers[d] = struct{}{}
		}
	}
	for d := range trackedDialers {
		if _, ok := inUseDialers[d]; !ok {
			_ = d.Close()
			delete(trackedDialers, d)
		}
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

	// Validate redirect targets/cycles and publish the plane-local outbound
	// table and redirect snapshot BEFORE activating connectivity checks so
	// chained via dialers can resolve their upstream groups right away.
	// core.outboundRedirectsSnap stays untouched until cutover below.
	initialRedirects, err := buildOutboundRedirects(groups, outbounds)
	if err != nil {
		return nil, err
	}
	order := make([]consts.OutboundIndex, 0, len(outbounds))
	for i := range outbounds {
		order = append(order, consts.OutboundIndex(i))
	}
	viaDeps := buildViaDeps(groups, outboundName2Id)
	plane.outbounds.Store(&outboundTable{
		groups:  outbounds,
		order:   order,
		name2ID: outboundName2Id,
		viaDeps: viaDeps,
	})
	plane.outboundRedirectsSnap.Store(buildOutboundRedirectTable(initialRedirects))

	/// Node Connectivity Check.
	for _, g := range outbounds {
		// Skip connectivity check for redirect groups (they use direct dialer as forwarding).
		if _, isRedirect := groupNameRedirects[g.Name]; isRedirect {
			continue
		}
		for _, d := range g.Dialers {
			// We only activate check of nodes that have a group.
			d.ActivateCheck()
		}
	}

	/// Routing.
	// Share one DatReaderOptimizer across routing and DNS rule optimization so
	// geosite.dat/geoip.dat files are indexed and decoded only once per startup.
	locationFinder := assets.NewLocationFinder(externGeoDataDirs)
	datReader := &routing.DatReaderOptimizer{LocationFinder: locationFinder}
	var rules []*config_parser.RoutingRule
	if rules, err = routing.ApplyRulesOptimizers(routingA.Rules,
		&routing.AliasOptimizer{},
		datReader,
		&routing.MergeAndSortRulesOptimizer{},
		&routing.DeduplicateParamsOptimizer{},
	); err != nil {
		return nil, common.Errf("ApplyRulesOptimizers error:\n%w", err)
	}
	// Render the rules and the fallback for the explain endpoint before the AST
	// is released below: the matcher keeps only the compiled form.
	routingRuleTexts, routingFallbackText := routingTexts(rules, routingA.Fallback)
	routingA.Rules = nil // Release.
	if log.IsLevelEnabled(log.DebugLevel) {
		var debugBuilder strings.Builder
		for _, rule := range rules {
			debugBuilder.WriteString(rule.String(true, false, false))
			debugBuilder.WriteByte('\n')
		}
		log.Debugf("RoutingA:\n%vfallback: %v\n", debugBuilder.String(), routingA.Fallback)
	}
	// Parse rules and build userspace matcher first: every fallible userspace
	// validation (routing matcher, traffic logger, redirects, DNS upstreams,
	// DNS controller) must succeed BEFORE mutating live eBPF maps during a
	// SIGUSR1 reload.
	builder, err := NewRoutingMatcherBuilder(rules, outboundName2Id, bpf, routingA.Fallback, core.ifmgr)
	if err != nil {
		return nil, common.Errf("NewRoutingMatcherBuilder: %w", err)
	}
	routingMatcher, err := builder.BuildUserspace()
	if err != nil {
		return nil, common.Errf("RoutingMatcherBuilder.BuildUserspace: %w", err)
	}
	initCleanup = append(initCleanup, routingMatcher.Release)

	var trafficLogger *TrafficLogger
	if global.EnableTrafficLog {
		trafficLogger, err = NewTrafficLogger(filepath.Join(LogFileDir, "traffic.log"), 5*time.Minute)
		if err != nil {
			return nil, common.Errf("NewTrafficLogger: %w", err)
		}
		initCleanup = append(initCleanup, trafficLogger.Close)
	}

	// Attach runtime state to the control plane created before dialer init.
	plane.routingMatcher.Store(routingMatcher)
	dnsRouteCache := common.NewTimeWheelCache[dnsRouteCacheKey, consts.OutboundIndex](1*time.Hour, 5*time.Second, nil)
	initCleanup = append(initCleanup, func() { _ = dnsRouteCache.Close() })
	plane.dnsRouteCache.Store(dnsRouteCache)
	dnsRoutingResultCache := common.NewTimeWheelCache[dnsRoutingResultCacheKey, *bpfRoutingResult](1*time.Hour, 5*time.Second, nil)
	initCleanup = append(initCleanup, func() { _ = dnsRoutingResultCache.Close() })
	plane.dnsRoutingResultCache.Store(dnsRoutingResultCache)
	if trafficLogger != nil {
		plane.trafficLogger.Store(trafficLogger)
	}
	plane.resolvedLinks = dialerSet.SelectedLinks()
	plane.groupDefHashes = make(map[string]uint64, len(groups))
	for _, g := range groups {
		plane.groupDefHashes[g.Name] = groupDefinitionHash(g)
	}
	plane.publishRoutingTexts(routingRuleTexts, routingFallbackText)
	plane.filterLines.Store(&filterLines)
	plane.lastSubHash = plane.subStateHash(tagToNodeList, groups)

	/// DNS upstream.
	dnsUpstream, err := dns.New(dnsConfig, &dns.NewOption{
		LocationFinder:        locationFinder,
		DatReader:             datReader,
		UpstreamReadyCallback: plane.cacheDnsUpstream,
	}, outboundName2Id)
	// Release the shared geodata caches/AST now that both routing and DNS
	// matchers are compiled, then run one GC pass to keep startup RSS tight.
	datReader = nil
	if err != nil {
		return nil, err
	}
	runtime.GC()
	ownedDns := dnsUpstream
	initCleanup = append(initCleanup, func() {
		if ownedDns != nil {
			ownedDns.Release()
		}
	})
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
	setDnsPoolConfig(dnsConfig.UdpPoolSize, dnsConfig.UdpPoolTtl, dnsConfig.TcpPoolSize, dnsConfig.TcpPoolTtl)
	initialDnsController, err := NewDnsController(dnsUpstream, plane.buildDnsControllerOption(dnsConfig, fixedDomainTtl, runtimeSnapshot.sniffVerifyMode))
	if err != nil {
		return nil, err
	}
	ownedDns = nil
	initCleanup = append(initCleanup, func() { _ = initialDnsController.Close() })
	// Use an indirect closure so that when the DNS controller is
	// hot-swapped (UpdateDns), the deferred Close targets the
	// currently active controller rather than the initial one.
	plane.deferFuncs = append(deferFuncs, func() error {
		if dc := plane.dnsController.Load(); dc != nil {
			return dc.Close()
		}
		return nil
	})

	// Join concurrent eBPF loading on cold start, then publish crash/exit
	// state and commit live eBPF maps only after all userspace setup succeeded.
	if bpfLoadCh != nil {
		res := <-bpfLoadCh
		bpfJoined = true
		if res.err != nil {
			err = common.Wrap(res.err, "load eBPF objects")
			if log.IsLevelEnabled(log.PanicLevel) {
				log.Panicf("%+v", err)
			}
			return nil, err
		}
		bpf = res.bpf
		ownedBpf = bpf
		log.Infof("Loaded eBPF programs and maps")
	}
	// Publish the crash policy to the data path before anything can redirect:
	// on a reload the map is inherited from the running generation, so it has
	// to be rewritten from the new config every time, not only on a fresh load.
	if err = bpf.CrashBehaviorMap.Update(uint32(0), uint8(crashBehavior), ebpf.UpdateAny); err != nil {
		return nil, common.Wrap(err, "set unexpected_exit_behavior")
	}
	// exited_map is a two-state contract: 0 while an alive control plane owns
	// the datapath, 1 once sched_process_exit has seen it go away. The exit
	// tracepoint is the only writer of 1, and a fresh load starts from an empty
	// map, but state it explicitly so a reused map can never leave the datapath
	// in a crash mode after a restart. (Reload keeps the process, so a planned
	// reload never trips the tracepoint and needs no separate STOPPING state.)
	if err = bpf.ExitedMap.Update(uint32(0), uint8(0), ebpf.UpdateAny); err != nil {
		return nil, common.Wrap(err, "reset exited_map")
	}
	if _bpf == nil {
		// core now owns bpf; disarm ownedBpf to avoid double-close.
		core.attachLoadedBpf(bpf)
		ownedBpf = nil
		builder.bpf = bpf
	}

	if err = builder.BuildKernspace(); err != nil {
		if cleanup := builder.TakeIfnameCleanup(); cleanup != nil {
			cleanup()
		}
		return nil, common.Errf("RoutingMatcherBuilder.BuildKernspace: %w", err)
	}
	routingMatcher.SetCleanup(builder.TakeIfnameCleanup())
	core.setDomainBitLength(builder.DomainBitLength())

	core.connectivitySuppressed.Store(false)
	if err := plane.rebuildOutboundRedirects(groups); err != nil {
		return nil, err
	}
	if err := plane.refreshAllOutboundConnectivity(); err != nil {
		log.WithError(err).Warn("failed to refresh outbound connectivity during cutover")
	}
	if _bpf != nil {
		if err := core.clearUnusedOutboundConnectivity(len(outbounds)); err != nil {
			log.WithError(err).Warn("failed to clear stale outbound connectivity entries during reload")
		}
	}

	// 规则改变不会使得记录失效, 因为程序仍会访问那个域名, 但我们需要保留记录的条目以便 GC
	if _bpf != nil {
		if failed, err := wipeDomainMaps(core.bpf.DomainRoutingMap, core.bpf.DomainBumpMap); failed > 0 {
			log.WithError(err).Warnf("could not wipe %d domain-routing map entries; stale entries keep matching the previous rule set until the DNS cache rebuilds them", failed)
		}
	}
	plane.dnsController.Store(initialDnsController)

	// Wait for referenced outbounds to have at least one TCP dialer alive,
	// waking immediately on aliveChangeCallback instead of sleeping 1s per poll.
	outBoundsToWait := make(map[consts.OutboundIndex]bool)
	for _, rule := range builder.rules {
		outbound := consts.OutboundIndex(rule.Outbound)
		if outbound >= consts.OutboundUserDefinedMin &&
			outbound <= consts.OutboundUserDefinedMax {
			if outbound2, isRedirect := plane.lookupOutboundRedirect(outbound); isRedirect {
				outbound = outbound2
			}
			outBoundsToWait[outbound] = true
		}
	}
	if pending := waitForOutboundsReady(outbounds, outboundName2Id, outBoundsToWait, readyNotify, 30*time.Second); len(pending) > 0 {
		log.Warnf("Outbounds failed to become ready: %v", pending)
	}

	log.Infof("Initialization is completed. Start to Proxying...")
	for i, g := range outbounds {
		if consts.OutboundIndex(i).IsReserved() {
			continue
		}
		g.PrintLatency()
	}

	/// Bind to links. Binding should be advance of dialerGroups to avoid un-routable old connection.
	core.configureTCX(crashBehavior != consts.CrashBehavior_Bypass, pinPath)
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
					acceptRa := SysctlKeyf("net.ipv6.conf.%v.accept_ra", ifname)
					val, _ := acceptRa.Get()
					if val == "1" {
						_ = acceptRa.Set("2", false)
					}
				}
			}
			core.bindWan(ifname)
		}
	}
	// Attach root-cgroup sock_ops TCP binding whenever LAN or WAN is bound
	// (LAN-only mode also terminates TCP in daens; SIGUSR2 suspend leaves both
	// empty). Non-fatal: falls back to routing_tuples_map if unavailable or
	// blocked by a legacy sock_ops hook.
	if len(global.LanInterface) > 0 || len(global.WanInterface) > 0 {
		if err = core.setupTcpPassiveSockOps(); err != nil {
			log.Warnf("%+v", common.Wrap(err, "failed to attach sock_ops TCP binding; falling back to routing_tuples_map"))
		}
	}
	// Bind to dae0 and dae0peer
	if err = core.bindDaens(); err != nil {
		return nil, common.Errf("bindDaens: %w", err)
	}
	if !core.isReload {
		core.sweepStaleTcxPins()
	}

	// Automatic subscription updates: the loop stays alive with a disabled timer
	// when the interval is 0, so a later update-global can enable it without a
	// restart.
	plane.StartAutoUpdateSubscriptions()

	succeeded = true
	return plane, nil
}

// waitForOutboundsReady waits up to timeout for every referenced outbound in
// toWait to have a live TCP4 (or TCP6) dialer. Wakes immediately via
// readyNotify when any group's alive callback fires, avoiding the legacy 1s
// fixed sleep per poll.
func waitForOutboundsReady(
	outbounds []*outbound.DialerGroup,
	outboundName2Id map[string]uint8,
	toWait map[consts.OutboundIndex]bool,
	readyNotify <-chan struct{},
	timeout time.Duration,
) map[consts.OutboundIndex]bool {
	check := func() bool {
		for _, g := range outbounds {
			if g == nil {
				continue
			}
			outboundIndex := consts.OutboundIndex(outboundName2Id[g.Name])
			if !toWait[outboundIndex] {
				continue
			}
			if _, err := g.Select(common.NETWORK_TCP4); err == nil {
				delete(toWait, outboundIndex)
				continue
			}
			if _, err := g.Select(common.NETWORK_TCP6); err == nil {
				delete(toWait, outboundIndex)
			}
		}
		return len(toWait) == 0
	}

	if check() || timeout <= 0 {
		return toWait
	}

	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	// Short fallback poll handles edge cases where liveness changed without
	// invoking the group callback (e.g. direct/static groups).
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-readyNotify:
			if check() {
				return toWait
			}
		case <-ticker.C:
			if check() {
				return toWait
			}
		case <-deadline.C:
			check()
			return toWait
		}
	}
}

// publishProcessGauges refreshes the slow-moving process gauges (heap, stack,
// RSS, memory limit, retained buffer bytes). Called by the 10s sampler. Traffic
// totals are excluded on purpose -- see handleMetrics.
// Uses runtime/metrics.Read (lock-free, zero STW) instead of runtime.ReadMemStats.
func (c *ControlPlane) publishProcessGauges() {
	samples := [5]metrics.Sample{
		{Name: "/memory/classes/heap/stacks:bytes"},
		{Name: "/memory/classes/heap/objects:bytes"},
		{Name: "/memory/classes/heap/unused:bytes"},
		{Name: "/memory/classes/heap/free:bytes"},
		{Name: "/memory/classes/heap/released:bytes"},
	}
	metrics.Read(samples[:])
	val := func(s metrics.Sample) uint64 {
		if s.Value.Kind() == metrics.KindUint64 {
			return s.Value.Uint64()
		}
		return 0
	}
	stackInuse := val(samples[0])
	heapInuse := val(samples[1]) + val(samples[2])
	heapReleased := val(samples[4])
	heapIdle := val(samples[3]) + heapReleased

	common.Metrics.StackInuse.With0().Set(int64(stackInuse) / 1024)
	common.Metrics.HeapInuse.With0().Set(int64(heapInuse) / 1024)
	common.Metrics.HeapIdle.With0().Set(int64(heapIdle) / 1024)
	common.Metrics.HeapReleased.With0().Set(int64(heapReleased) / 1024)
	if rss, err := common.ReadRSSKb(); err == nil {
		common.Metrics.RssKb.With0().Set(rss)
	}
	common.Metrics.MemLimit.With0().Set(debug.SetMemoryLimit(-1))

	// Traffic totals are deliberately NOT published here: /api/metrics refreshes
	// them at scrape time, because a 1s dashboard poll diffs consecutive samples
	// and a value frozen for this 10s interval would read zero most of the time.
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

// newGlobalRuntime validates the fields needed by the data path and builds the
// immutable runtime snapshot used by both startup and hot updates.
func newGlobalRuntime(global *config.Global) (*globalRuntime, error) {
	var noConnectivityOutbound consts.OutboundIndex
	switch global.NoConnectivityBehavior {
	case "direct":
		noConnectivityOutbound = consts.OutboundDirect
	case "block":
		noConnectivityOutbound = consts.OutboundBlock
	default:
		return nil, common.Errf("invalid no_connectivity_behavior: %v", global.NoConnectivityBehavior)
	}
	return &globalRuntime{
		dialTargetOverride:             global.DialTargetOverride,
		rerouteMode:                    global.RerouteMode,
		sniffingTimeout:                global.SniffingTimeout,
		sniffVerifyMode:                global.SniffVerifyMode,
		udpSniffPorts:                  convertUdpSniffPorts(global.UdpSniffPorts),
		noConnectivityOutbound:         noConnectivityOutbound,
		noConnectivityTrySniff:         global.NoConnectivityTrySniff,
		subscriptionAutoUpdateInterval: global.SubscriptionAutoUpdateInterval,
		checkOptions: dialer.CheckOptions{
			UdpCheckDns:    slices.Clone(global.UdpCheckDns),
			CheckInterval:  global.CheckInterval,
			CheckTolerance: global.CheckTolerance,
		},
	}, nil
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

// EjectBpf will resect bpf from destroying life-cycle of control plane.
func (c *ControlPlane) EjectBpf() *bpfState {
	return c.core.EjectBpf()
}

// MarkDatapathExited records the control-plane exit in the datapath so the
// configured unexpected_exit_behavior takes effect before userspace finishes
// shutting down. The normal process-exit tracepoint writes the same state.
func (c *ControlPlane) MarkDatapathExited() error {
	if c == nil || c.core == nil || c.core.bpf == nil || c.core.bpf.ExitedMap == nil {
		return nil
	}
	return c.core.bpf.ExitedMap.Update(uint32(0), uint8(1), ebpf.UpdateAny)
}
func (c *ControlPlane) InjectBpf(bpf *bpfState) {
	c.core.InjectBpf(bpf)
}

// SetConfigState stores config-derived state for subscription updates.
// includes is the entry list readConfig used, so the first subscription update
// after a full load can reuse the sections that load already parsed instead of
// parsing them a second time; an empty list (e.g. the suspend config) leaves
// the cache unprimed.
func (c *ControlPlane) SetConfigState(cfgFile, subscriptionDir string, conf *config.Config, includes []string) {
	c.muUpdateSub.Lock()
	defer c.muUpdateSub.Unlock()

	c.cfgFile = cfgFile
	c.subscriptionDir = subscriptionDir
	c.config = conf.Trim()
	if len(includes) == 0 {
		c.dynEntries, c.dynFP, c.dynFPValid = nil, 0, false
		return
	}
	// The full load parsed group/node/subscription through the same
	// SectionParser and the config patches do not touch those sections, so the
	// values in conf are the ones reparseDynamicSections would produce.
	if c.dynFP, c.dynFPValid = config.Fingerprint(includes); c.dynFPValid {
		c.dynEntries = includes
	} else {
		c.dynEntries = nil
	}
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
	if dc := c.dnsController.Load(); dc != nil {
		dc.MaybeUpdateLookupCache(fqdn, ips, time.Hour*24*365*10) // Ten years later.
	}
}

// sniffVerifyState lazily evaluates whether a sniffed domain matches dst and
// whether the kernel may have missed a domain rule, without allocating closures
// or triggering blocking verification lookups unless the caller needs verified.
// SniffVerifyMode_Loose: passes when the domain exists in DNS.
// SniffVerifyMode_Strict: passes when the domain resolved to dst's IP.
type sniffVerifyState struct {
	dc                *DnsController
	mode              consts.SniffVerifyMode
	domain            string
	src, dst          netip.AddrPort
	routingResult     *bpfRoutingResult
	fqdn              string
	qHash, ipHash     HashKey
	wentThroughKernel bool
	lookupDone        bool
	verifiedDone      bool
	verified          bool
}

func (c *ControlPlane) newSniffVerifyState(
	mode consts.SniffVerifyMode,
	src, dst netip.AddrPort,
	domain string,
	routingResult *bpfRoutingResult,
) sniffVerifyState {
	var dc *DnsController
	if domain != "" {
		dc = c.dnsController.Load()
	}
	return sniffVerifyState{
		dc:            dc,
		mode:          mode,
		domain:        domain,
		src:           src,
		dst:           dst,
		routingResult: routingResult,
	}
}

func (s *sniffVerifyState) lookup() {
	if s.lookupDone {
		return
	}
	s.lookupDone = true
	s.fqdn = common.CanonicalName(s.domain)
	s.qHash = s.dc.QnameHash(s.fqdn)
	s.ipHash = QnameIpHash(s.qHash, s.dst.Addr())
	_, s.wentThroughKernel = s.dc.coreIpDomainCache.Get(s.ipHash)
}

func (s *sniffVerifyState) shouldReroute() bool {
	if s.dc == nil {
		return false
	}
	s.lookup()
	return !s.wentThroughKernel && !s.dc.isDomainBitmapAllZero(s.fqdn)
}

func (s *sniffVerifyState) isVerified() bool {
	if s.dc == nil {
		return false
	}
	if s.verifiedDone {
		return s.verified
	}
	s.verifiedDone = true
	if s.mode == consts.SniffVerifyMode_None {
		s.verified = true
		return true
	}
	s.lookup()
	switch s.mode {
	case consts.SniffVerifyMode_Strict:
		s.verified = s.wentThroughKernel
		if !s.verified {
			_, s.verified = s.dc.sniffDomainCache.Get(s.ipHash)
		}
	case consts.SniffVerifyMode_Loose:
		s.verified = s.wentThroughKernel
		if !s.verified {
			_, hasIpForDomain := s.dc.sniffDomainCache.Get(s.qHash)
			// Slow path: trigger real DNS query through DAE pipeline.
			s.verified = hasIpForDomain || s.dc.ResolveForVerification(s.fqdn, s.src, s.routingResult)
		}
	}
	return s.verified
}

func (c *ControlPlane) buildDnsControllerOption(dnsCfg *config.Dns, fixedDomainTtl map[string]int, sniffVerifyMode consts.SniffVerifyMode) *DnsControllerOption {
	return &DnsControllerOption{
		MatchBitmap: func(fqdn string, bitmap []uint32) {
			if rm := c.routingMatcher.Load(); rm != nil {
				rm.domainMatcher.MatchDomainBitmapInplace(fqdn, bitmap)
			}
		},
		NewLookupCache: func(ip netip.Addr, domainBitmap *[32]uint32) error {
			// Write mappings into eBPF map:
			// IP record (from dns lookup) -> domain routing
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
		OptimisticCache:   dnsCfg.OptimisticCache,
		CacheStaleWindow:  dnsCfg.CacheStaleWindow,
		MinSaveTtl:        dnsCfg.MinSaveTtl,
		EcsDefault:        dnsCfg.Ecs,
		SniffVerifyMode:   sniffVerifyMode,
	}
}

type Listener struct {
	tcpListener net.Listener
	packetConn  net.PacketConn
	// Extra sockets of the tproxy_reuseport listener pool. Empty when the
	// pool size is 1 (default).
	extraTcpListeners       []net.Listener
	extraPacketConns        []net.PacketConn
	port                    uint16
	tcpUserTimeoutInherited bool
}

func (l *Listener) closeAll(ignoreErrClosed bool) error {
	if l == nil {
		return nil
	}
	var errs []error
	record := func(e error) {
		if e == nil {
			return
		}
		if ignoreErrClosed && errors.Is(e, net.ErrClosed) {
			return
		}
		errs = append(errs, e)
	}
	if l.tcpListener != nil {
		record(l.tcpListener.Close())
	}
	if l.packetConn != nil {
		record(l.packetConn.Close())
	}
	for _, tl := range l.extraTcpListeners {
		if tl != nil {
			record(tl.Close())
		}
	}
	for _, pc := range l.extraPacketConns {
		if pc != nil {
			record(pc.Close())
		}
	}
	return errors.Join(errs...)
}

func (l *Listener) Close() error {
	return l.closeAll(false)
}

func (l *Listener) closeIgnoreErrClosed() error {
	return l.closeAll(true)
}

// withListenSocketFd invokes fn with sc's underlying socket fd via
// SyscallConn().Control instead of File() + (*os.File).Fd().
// Calling (*os.File).Fd() clears O_NONBLOCK on the shared kernel open file
// description, putting the listener in blocking mode and pinning loopTcp in
// kernel accept4 syscalls that SetDeadline cannot wake on shutdown or reload.
func withListenSocketFd(sc syscall.Conn, fn func(fd uint64) error) error {
	raw, err := sc.SyscallConn()
	if err != nil {
		return common.Errf("failed to access listener raw socket: %w", err)
	}
	var cbErr error
	if err := raw.Control(func(fd uintptr) {
		cbErr = fn(uint64(fd))
	}); err != nil {
		return common.Errf("failed to inspect listener socket fd: %w", err)
	}
	return cbErr
}

func (c *ControlPlane) Serve(readyChan chan<- bool, listener *Listener) (err error) {
	sentReady := false
	defer func() {
		if !sentReady {
			readyChan <- false
		}
	}()
	c.tcpUserTimeoutInherited.Store(listener.tcpUserTimeoutInherited)
	c.loopMu.Lock()
	if c.loopsClosed {
		c.loopMu.Unlock()
		return nil
	}
	c.listener = listener
	// Keep close()'s loopWg.Wait() behind Serve's socket setup so
	// listen_socket_map registration and deadline deferFuncs complete before
	// close() tears down the listener and detaches TC hooks.
	c.loopWg.Add(1)
	c.loopMu.Unlock()
	setupDone := false
	finishSetup := func() {
		if !setupDone {
			setupDone = true
			c.loopWg.Done()
		}
	}
	defer finishSetup()
	/// Serve.
	// TCP listener pool: even keys 2*i are TCP slots, odd keys 2*i+1 are UDP
	// slots (see listen_socket_map). Slot 0 keeps the legacy ZeroKey/OneKey.
	tcpListeners := append([]net.Listener{listener.tcpListener}, listener.extraTcpListeners...)
	for i, l := range tcpListeners {
		tl := l.(*net.TCPListener)
		_ = tl.SetDeadline(time.Time{})
		if !c.addDeferFunc(func() error {
			_ = tl.SetDeadline(time.Unix(0, 1)) // unblock Accept on reload/close
			return nil
		}) {
			return nil
		}
		if err := withListenSocketFd(tl, func(fd uint64) error {
			return c.core.bpf.ListenSocketMap.Update(consts.ParamKey(2*i), fd, ebpf.UpdateAny)
		}); err != nil {
			return err
		}
	}
	// UDP sockets.
	udpConns := make([]*net.UDPConn, 0, len(listener.extraPacketConns)+1)
	for i, pc := range append([]net.PacketConn{listener.packetConn}, listener.extraPacketConns...) {
		uc := pc.(*net.UDPConn)
		_ = uc.SetDeadline(time.Time{})
		if !c.addDeferFunc(func() error {
			_ = uc.SetDeadline(time.Unix(0, 1)) // unblock recvmmsg / ReadMsgUDPAddrPort
			return nil
		}) {
			return nil
		}
		if err := withListenSocketFd(uc, func(fd uint64) error {
			return c.core.bpf.ListenSocketMap.Update(consts.ParamKey(2*i+1), fd, ebpf.UpdateAny)
		}); err != nil {
			return err
		}
		udpConns = append(udpConns, uc)
	}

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

	afPool := NewAnyfromPool()
	setDefaultAnyfromPool(afPool)
	c.loopMu.Lock()
	if !c.loopsClosed {
		c.loopWg.Add(1)
		go func() {
			defer c.loopWg.Done()
			afPool.Start(c.ctx)
		}()
	} else {
		afPool.stopOnce.Do(func() {
			if afPool.done != nil {
				close(afPool.done)
			}
		})
	}
	c.loopMu.Unlock()

	// DNS gets its own workers so a slow proxied lookup (dial timeout, dead
	// upstream) cannot starve static/domestic lookups and the rest of the UDP
	// path. The shared pool keeps handling QUIC/STUN/VoIP and ordered flows.
	const (
		udpTaskQueueLength = 10240
		dnsTaskQueueLength = 4096
	)
	procs := runtime.GOMAXPROCS(0)
	udpWorkerCount := min(100, max(16, procs*12))
	// DNS replies share one Anyfrom fastBuf and are flushed through sendmmsg.
	// A large pool (the old 16 per CPU) only added scheduler and channel
	// contention on cache hits; keep enough workers for slow upstream misses
	// without oversubscribing the cache-hit hot path.
	dnsWorkerCount := min(128, max(16, procs*4))
	udpTaskChan := c.startUdpWorkers(udpWorkerCount, udpTaskQueueLength)
	dnsTaskChan := c.startUdpWorkers(dnsWorkerCount, dnsTaskQueueLength)
	c.startAcceptLoops(tcpListeners, udpConns, udpTaskChan, dnsTaskChan)
	finishSetup()

	c.bpfMapJanitor.Start(c.ctx)
	c.startMetricsJanitor()
	// Datapath events (bounded-map write failures) are pushed over the event
	// ring buffer; this control plane reacts to them while it is serving. The
	// reader itself follows the bpf state, so a hot reload keeps it alive.
	c.loopMu.Lock()
	if !c.loopsClosed {
		setDatapathEventSink(&datapathEventSink{owner: c, janitor: &c.bpfMapJanitor})
	}
	c.loopMu.Unlock()
	startDatapathEventConsumer(c.core.bpf)

	// Signal readiness only after accept/read loops and janitor are registered
	// so a reload/close right after <-readyChan observes all loops in loopWg.
	sentReady = true
	readyChan <- true

	<-c.ctx.Done()
	return nil
}

func (c *ControlPlane) addDeferFunc(fn func() error) bool {
	c.loopMu.Lock()
	if c.loopsClosed {
		c.loopMu.Unlock()
		_ = fn()
		return false
	}
	c.deferFuncs = append(c.deferFuncs, fn)
	c.loopMu.Unlock()
	return true
}

func (c *ControlPlane) startAcceptLoops(
	tcpListeners []net.Listener,
	udpConns []*net.UDPConn,
	udpTaskChan, dnsTaskChan chan *udpRoutineParam,
) {
	c.loopMu.Lock()
	if !c.loopsClosed {
		for _, l := range tcpListeners {
			c.loopWg.Add(1)
			go func(ln net.Listener) {
				defer c.loopWg.Done()
				c.loopTcp(ln)
			}(l)
		}
		for _, uc := range udpConns {
			c.loopWg.Add(1)
			go func(uc *net.UDPConn) {
				defer c.loopWg.Done()
				c.loopUdp(uc, udpTaskChan, dnsTaskChan)
			}(uc)
		}
	}
	c.loopMu.Unlock()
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
			if c.ctx.Err() != nil || errors.Is(err, os.ErrDeadlineExceeded) {
				return
			}
			if !strings.Contains(err.Error(), "use of closed network connection") {
				log.Errorf("%+v", common.Wrap(err, "Error when accept"))
			}
			break
		}
		if c.ctx.Err() != nil {
			_, _ = closeConnWithRST(lconn)
			return
		}
		inConnIdx := c.inConnections.add(lconn)
		go func(lconn net.Conn, inConnIdx uint64) {
			// Unconditional close on the way out: handleConn itself only
			// closes lconn via the deferred sniffer, which is registered
			// when sniffing is enabled. On every early-error path (dial
			// failure, not-alive discard, no-alive-dialer routing error)
			// with sniffing disabled, nothing used to close lconn — the
			// client socket stayed ESTABLISHED and the browser spun
			// forever on a connection nobody would ever serve or reset.
			defer lconn.Close()
			defer c.inConnections.remove(inConnIdx, lconn)
			if err := c.handleConn(lconn); err != nil && c.ctx.Err() == nil {
				if log.IsLevelEnabled(log.ErrorLevel) {
					log.Errorf("%+v", common.Wrap(err, "handleConn"))
				}
			}
		}(lconn, inConnIdx)
	}
}

type udpRoutineParam struct {
	buf []byte
	src netip.AddrPort
	dst netip.AddrPort
}

// shouldBypassUdpOrdering reports whether a UDP packet destined to dstPort
// should skip the per-flow ordered queue. Latency/drop-sensitive request-
// response protocols (STUN, SIP/RTP) and QUIC (443/8443, which is
// reorder-immune at the protocol layer) bypass ordering; all other traffic —
// game flows in particular — is preserved in per-flow FIFO order. DNS (53) is
// dispatched to its own worker pool before this check and never reaches it.
func shouldBypassUdpOrdering(dstPort uint16) bool {
	switch dstPort {
	case 123, 3478, 443, 8443: // NTP, STUN, QUIC
		return true
	}
	// VoIP media (RTP 5004-5060) and signaling (SIP 5060).
	return dstPort >= 5004 && dstPort <= 5060
}

var udpRoutineParamPool = sync.Pool{
	New: func() any { return &udpRoutineParam{} },
}

// udpRxBufPool is a per-P lock-free pool for incoming TPROXY UDP/DNS datagrams.
// Keeping RX buffers out of outbound/pool eliminates cross-core classPool mutex
// contention between loopUdp and all UDP/DNS workers. Storing *[EthernetMtu]byte
// avoids a 24-byte slice-header heap allocation on Put.
var udpRxBufPool = sync.Pool{
	New: func() any {
		return new([consts.EthernetMtu]byte)
	},
}

func getUdpRxBuf() []byte {
	return udpRxBufPool.Get().(*[consts.EthernetMtu]byte)[:]
}

func putUdpRxBuf(b []byte) {
	if cap(b) != consts.EthernetMtu {
		return
	}
	arr := (*[consts.EthernetMtu]byte)(b[:consts.EthernetMtu])
	udpRxBufPool.Put(arr)
}

var errUdpTruncated = errors.New("tproxy udp datagram truncated (MSG_TRUNC)")

func obtainUdpRoutineParam(udpConn *net.UDPConn, oobBuf []byte) (param *udpRoutineParam, err error) {
	param = udpRoutineParamPool.Get().(*udpRoutineParam)
	param.buf = getUdpRxBuf()
	n, oobn, flags, src, err := udpConn.ReadMsgUDPAddrPort(param.buf, oobBuf)
	if err != nil {
		putUdpRxBuf(param.buf)
		recycleUdpRoutineParam(param)
		return nil, err
	}
	if flags&unix.MSG_TRUNC != 0 {
		bufLen := len(param.buf)
		putUdpRxBuf(param.buf)
		recycleUdpRoutineParam(param)
		log.Warnf("Dropping truncated TPROXY UDP datagram from %v (exceeded %d-byte receive buffer)", src, bufLen)
		return nil, errUdpTruncated
	}
	param.src = src
	param.buf = param.buf[:n]
	// Resolve the original destination (tproxy) up front so the caller can
	// decide whether this flow needs ordering before handing the packet off.
	// oobBuf is owned by loopUdp and reused across packets.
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

func (c *ControlPlane) dispatchUdpParam(param *udpRoutineParam, udpTaskChan, dnsTaskChan chan *udpRoutineParam) bool {
	if !param.dst.IsValid() {
		// Malformed oob: drop the packet and keep reading.
		putUdpRxBuf(param.buf)
		recycleUdpRoutineParam(param)
		return true
	}
	if param.dst.Port() == 53 {
		// DNS runs on its own pool: a slow/unreachable upstream must not
		// consume the workers that static and domestic lookups need, nor
		// those of the other latency-sensitive UDP protocols.
		select {
		case dnsTaskChan <- param:
			return true
		case <-c.ctx.Done():
			putUdpRxBuf(param.buf)
			recycleUdpRoutineParam(param)
			return false
		}
	} else if shouldBypassUdpOrdering(param.dst.Port()) {
		// Latency-sensitive / reorder-immune traffic (STUN, VoIP, QUIC):
		// hand off to the unordered worker pool.
		select {
		case udpTaskChan <- param:
			return true
		case <-c.ctx.Done():
			putUdpRxBuf(param.buf)
			recycleUdpRoutineParam(param)
			return false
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
		return true
	}
}

func (c *ControlPlane) loopUdp(udpConn *net.UDPConn, udpTaskChan, dnsTaskChan chan *udpRoutineParam) {
	rawConn, err := udpConn.SyscallConn()
	if err != nil {
		log.Warnf("UDP SyscallConn unavailable (%v); falling back to single-packet recvmsg", err)
		c.loopUdpSingle(udpConn, udpTaskChan, dnsTaskChan)
		return
	}
	rx := newUdpBatchReceiver()
	defer rx.close()

	var batch [udpRecvBatchSize]*udpRoutineParam
	for {
		select {
		case <-c.ctx.Done():
			return
		default:
		}
		n, err := rx.recvBatch(rawConn, &batch)
		if err != nil {
			if isRecvmmsgUnsupported(err) {
				log.Warnf("recvmmsg unavailable (%v); falling back to single-packet recvmsg", err)
				rx.close()
				c.loopUdpSingle(udpConn, udpTaskChan, dnsTaskChan)
				return
			}
			if !strings.Contains(err.Error(), "use of closed network connection") && !errors.Is(err, os.ErrDeadlineExceeded) {
				if netErr, ok := err.(net.Error); !ok || !netErr.Timeout() {
					log.Errorf("recvmmsg failed: %v", err)
				}
			}
			break
		}
		for i := range n {
			param := batch[i]
			batch[i] = nil
			if !c.dispatchUdpParam(param, udpTaskChan, dnsTaskChan) {
				// Context cancelled mid-batch: release remaining undispatched packets.
				for j := i + 1; j < n; j++ {
					putUdpRxBuf(batch[j].buf)
					recycleUdpRoutineParam(batch[j])
					batch[j] = nil
				}
				return
			}
		}
	}
}

func (c *ControlPlane) loopUdpSingle(udpConn *net.UDPConn, udpTaskChan, dnsTaskChan chan *udpRoutineParam) {
	var oobBuf [128]byte
	for {
		select {
		case <-c.ctx.Done():
			return
		default:
		}
		param, err := obtainUdpRoutineParam(udpConn, oobBuf[:])
		if err != nil {
			if errors.Is(err, errUdpTruncated) {
				continue
			}
			if !strings.Contains(err.Error(), "use of closed network connection") {
				if netErr, ok := err.(net.Error); !ok || !netErr.Timeout() {
					log.Errorf("ReadMsgUDPAddrPort failed: %v", err)
				}
			}
			break
		}
		if !c.dispatchUdpParam(param, udpTaskChan, dnsTaskChan) {
			return
		}
	}
}

func (c *ControlPlane) startUdpWorkers(workerCount, queueLength int) chan *udpRoutineParam {
	udpTaskChan := make(chan *udpRoutineParam, queueLength)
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
		resultCache := c.dnsRoutingResultCache.Load()
		resultKey := dnsRoutingResultCacheKey{src: src.Addr(), dst: dst.Addr()}
		if resultCache != nil {
			routingResult, ok = resultCache.Get(resultKey)
		}
		if !ok {
			// Don't use ObtainBpfRoutingResult() because it would be saved in cache.
			// A missing routing result fails open for DNS: see
			// resolveUdpDnsRoutingResult. Dropping here used to kill every DNS
			// query — static/local entries included — whenever the dataplane
			// failed to record a flow.
			var cacheable, found bool
			routingResult, cacheable, found = resolveUdpDnsRoutingResult(c.core.RetrieveUDPRoutingResult, src, dst)
			if !found {
				logDnsRoutingMissThrottled(src, dst)
			} else if cacheable && resultCache != nil {
				resultCache.Save(resultKey, routingResult)
			}
		}
		if routingResult.Must == 0 {
			if dc := c.dnsController.Load(); dc != nil {
				dq := ObtainDnsRequest(src, dst, routingResult, false)
				handled := dc.Handle(data, dq)
				if handled {
					RecycleDnsRequest(dq)
					putUdpRxBuf(data)
					return
				}
				RecycleDnsRequest(dq)
			}
		}
	}

	// Unordered path (bypassed ordering): handle the packet directly.
	if e := c.handlePkt(data, src, dst); e != nil && c.ctx.Err() == nil {
		if log.IsLevelEnabled(log.ErrorLevel) {
			log.Errorf("%+v", common.Wrap(e, "handlePkt"))
		}
	}
	putUdpRxBuf(data)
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
	putUdpRxBuf(t.param.data)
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
	// Go 1.24+ enables MPTCP by default on Linux net.ListenConfig. TPROXY
	// listeners are inserted into BPF SOCKMAP for bpf_sk_assign and need
	// genuine IPPROTO_TCP sockets (IPPROTO_MPTCP rejects TCP_USER_TIMEOUT
	// with ENOPROTOOPT).
	listenConfig.SetMultipathTCP(false)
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
	tcpUserTimeoutInherited := true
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
		if err := setTcpUserTimeoutListener(tcpListener); err != nil {
			tcpUserTimeoutInherited = false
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
		tcpListener:             tcpListeners[0],
		packetConn:              packetConns[0],
		extraTcpListeners:       tcpListeners[1:],
		extraPacketConns:        packetConns[1:],
		port:                    port,
		tcpUserTimeoutInherited: tcpUserTimeoutInherited,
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
	// The argument is pooled and reused across queries and across the rounds of
	// one lookup, so both fields must start clean: a stale static entry would
	// label a forwarded query as static, and a stale target is what made a
	// static answer print a random earlier upstream.
	outArg.staticEntry = ""
	if dnsUpstream.Scheme == dns.UpstreamScheme_Static {
		// Makes dummy dial argument to avoid panic (e.g. when priting logs).
		outArg.networkType = common.IndexToNetworkType(0)
		groups := c.outboundGroups()
		outArg.Outbound = groups[0]
		outArg.Dialer = groups[0].Dialers[0]
		// Nothing is dialed, so there is no target: the log names the entry
		// instead (see logDnsResponse).
		outArg.Target = netip.AddrPort{}
		outArg.staticEntry = dnsUpstream.Hostname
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
		if req.routingResult != nil {
			routeKey.pname = req.routingResult.Pname
		}
	}
	// Get the min latency path.
	groups := c.outboundGroups()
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
		if dnsUpstream.IsAsIs || outboundIndex > consts.OutboundUserDefinedMax {
			var ok bool
			routeCache := c.dnsRouteCache.Load()
			if routeKey.upstream != nil && routeCache != nil {
				routeKey.l4proto = proto
				routeKey.ipversion = ver
				outboundIndex, ok = routeCache.Get(routeKey)
			}
			if !ok {
				var err error
				// TODO: Mark
				outboundIndex, _, _, err = c.Route(req.Src, netip.AddrPortFrom(dAddr, dnsUpstream.Port), dnsUpstream.Hostname, proto.ToL4ProtoType(), req.routingResult)
				if err != nil {
					return err
				}
				if int(outboundIndex) >= len(groups) {
					return common.Errf("bad outbound index: %v", outboundIndex)
				}
				if routeKey.upstream != nil && routeCache != nil {
					routeCache.Save(routeKey, outboundIndex)
				}
			}
		}
		// Handles outbound redirects
		if redirected, exists := c.lookupOutboundRedirect(outboundIndex); exists {
			outboundIndex = redirected
		}
		if int(outboundIndex) >= len(groups) || groups[outboundIndex] == nil {
			return common.Errf("DNS upstream outbound index %v is no longer live", outboundIndex)
		}
		dialerGroup := groups[outboundIndex]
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
		hashGroup(h, g)
	}
}

// hashGroup writes one group's config into h. Split out so an update can
// hash each group individually and decide whether a group object can be reused
// or must be rebuilt.
func hashGroup(h *maphash.Hash, g config.Group) {
	fmt.Fprintf(h, "%s\x00", g.Name)
	hashGroupDefinition(h, g)
}

func hashGroupDefinition(h *maphash.Hash, g config.Group) {
	fmt.Fprintf(h, "%s\x00%s\x00%s\x00", g.Redirect, g.NextHop, g.Via)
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
		h.WriteByte(1)
	}
	for _, subrules := range g.FilterAnnotation {
		for _, p := range subrules {
			hashParam(h, p)
		}
		h.WriteByte(1)
	}
	h.WriteByte(0)
}

var outboundGroupHashSeed = maphash.MakeSeed()

// groupDefinitionHash hashes a group's definition without its name. Two
// groups with the same definition are interchangeable; update-sub uses this to
// recognize a pure rename and keep the old outbound id.
func groupDefinitionHash(g config.Group) uint64 {
	var h maphash.Hash
	h.SetSeed(outboundGroupHashSeed)
	hashGroupDefinition(&h, g)
	return h.Sum64()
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
// StartAutoUpdateSubscriptions launches the periodic subscription-update loop
// if it is not already running and the control plane is still open.
func (c *ControlPlane) StartAutoUpdateSubscriptions() {
	c.autoSubMu.Lock()
	defer c.autoSubMu.Unlock()
	if c.closed.Load() || c.autoSubDone != nil {
		return
	}
	parentCtx := c.ctx
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	subCtx, subCancel := context.WithCancel(parentCtx)
	done := make(chan struct{})
	c.autoSubCancel = subCancel
	c.autoSubDone = done
	go func() {
		defer close(done)
		c.autoUpdateSubscriptions(subCtx)
	}()
}

// StopAutoUpdateSubscriptions cancels any in-flight automatic subscription
// update and waits for the background loop to exit. Safe to call before
// EjectBpf() during reload (can be resumed via StartAutoUpdateSubscriptions on
// rollback) and idempotent during Close().
func (c *ControlPlane) StopAutoUpdateSubscriptions() {
	c.autoSubMu.Lock()
	cancel := c.autoSubCancel
	done := c.autoSubDone
	c.autoSubCancel = nil
	c.autoSubDone = nil
	c.autoSubMu.Unlock()
	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}
}

func (c *ControlPlane) autoUpdateSubscriptions(ctx context.Context) {
	var timer *time.Timer
	var timerC <-chan time.Time
	reset := func() {
		if timer != nil {
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
		}
		interval := c.runtimeConfig().subscriptionAutoUpdateInterval
		if interval > 0 {
			if timer == nil {
				timer = time.NewTimer(interval)
			} else {
				timer.Reset(interval)
			}
			timerC = timer.C
		} else {
			timerC = nil
		}
	}
	reset()
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return
		case <-c.subscriptionIntervalChanged:
			reset()
		case <-timerC:
			if _, err := c.updateSubscriptionsContext(ctx); err != nil && !errors.Is(err, context.Canceled) {
				log.WithError(err).Errorln("[update-sub] automatic subscription update failed")
			}
			reset()
		}
	}
}

// SubscriptionUpdateResult reports which side effects one subscription update
// call actually performed, avoiding races with background auto-updates.
type SubscriptionUpdateResult struct {
	Swapped        bool
	DNSRebuilt     bool
	RoutingRebuilt bool
}

func (c *ControlPlane) UpdateSubscriptions() error {
	_, err := c.UpdateSubscriptionsWithResult()
	return err
}

func (c *ControlPlane) UpdateSubscriptionsWithResult() (SubscriptionUpdateResult, error) {
	return c.updateSubscriptionsContext(c.ctx)
}

func (c *ControlPlane) updateSubscriptionsContext(ctx context.Context) (SubscriptionUpdateResult, error) {
	c.muUpdateSub.Lock()
	defer c.muUpdateSub.Unlock()
	return c.updateSubscriptionsWithContextLocked(ctx, nil, false)
}

// updateSubscriptionsLocked is UpdateSubscriptions with an optional prebuilt
// global option and an option to force a rebuild when another change (such as
// a global transport update) requires fresh wrappers even though the resolved
// subscription state hash is unchanged. The caller must hold muUpdateSub.
func (c *ControlPlane) updateSubscriptionsLocked(option *dialer.GlobalOption, force bool) (SubscriptionUpdateResult, error) {
	return c.updateSubscriptionsWithContextLocked(c.ctx, option, force)
}

func (c *ControlPlane) updateSubscriptionsWithContextLocked(ctx context.Context, option *dialer.GlobalOption, force bool) (res SubscriptionUpdateResult, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if c.closed.Load() || ctx.Err() != nil {
		return res, context.Canceled
	}
	if c.config == nil {
		return res, fmt.Errorf("control plane not initialized for subscription updates")
	}

	log.Warnln("[update-sub] Starting subscription update...")

	// Phase 0: Re-read group/node/subscription definitions from config file
	// into a local snapshot without mutating live c.config / c.dynFP yet so a
	// failed subscription fetch or validation never leaves half-applied state.
	dyn, err := c.loadDynamicSections()
	if err != nil {
		return res, err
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
	nodeStrs := make([]string, len(dyn.nodes))
	for i, n := range dyn.nodes {
		nodeStrs[i] = string(n)
	}
	subStrs := make([]string, len(dyn.subs))
	for i, s := range dyn.subs {
		subStrs[i] = string(s)
	}
	newTagToNodeList := subscription.ResolveAllSubscriptionsContext(ctx, &client, c.subscriptionDir, nodeStrs, subStrs)
	if c.closed.Load() || ctx.Err() != nil {
		return res, context.Canceled
	}
	if len(subStrs) > 0 && len(newTagToNodeList) == 0 {
		return res, fmt.Errorf("no nodes resolved from any subscription")
	}

	// Skip the swap when the resolved state (node links per tag plus group
	// configs) is identical to the last applied one: an unchanged
	// subscription must not reset connectivity-check state for every dialer.
	// The hash is committed only after the phases below complete, so a
	// failed round retries on the next trigger.
	hash := c.subStateHash(newTagToNodeList, dyn.groups)
	if !force && hash == c.lastSubHash {
		c.commitDynamicSections(dyn, true)
		log.Infoln("[update-sub] subscriptions unchanged; skipping dialer swap")
		return res, nil
	}

	// Phase 2: plan the new outbound topology against the live table.
	log.Infoln("[update-sub] Phase 2: planning outbound layout and building new dialer set...")
	// Release retired ids whose references have drained before planning, so
	// they are allocatable in this update.
	c.reclaimRetiredOutbounds()
	oldTable := c.outboundTable()
	oldInuse := oldTable.liveDialers()
	layout, err := planOutboundLayout(oldTable.groups, oldTable.retired, c.groupDefHashes, dyn.groups)
	if err != nil {
		return res, fmt.Errorf("plan outbound layout: %w", err)
	}
	var routingCand *routingUpdateCandidate
	var dnsCand *dnsUpdateCandidate
	defer func() {
		routingCand.release()
		dnsCand.release()
	}()
	if layout.groupSetChanged {
		log.Infoln("[update-sub] group set changed; validating routing/DNS references...")
		routingCand, dnsCand, err = c.validateTopologyReferences(layout)
		if err != nil {
			return res, fmt.Errorf("group topology change rejected: %w", err)
		}
	}
	if option == nil {
		option = dialer.NewGlobalOption(c.config.Global)
		option.CheckOptionsProvider = &globalCheckOptionsProvider{store: c.runtimeStore}
	}
	newDialerSet := outbound.NewDialerSetFromLinks(option, newTagToNodeList)
	newDialerSet.SetGroupResolver(c.resolveOutboundGroup)

	// Phase 3: build and commit groups/dialers.
	log.Infoln("[update-sub] Phase 3: applying outbound groups and dialers...")
	forceRebuild := computeTransportForceRebuild(oldTable, option)
	plans, created, err := c.prepareOutboundGroupsWith(layout, dyn.groups, newDialerSet, option, forceRebuild, nil)
	if err != nil {
		return res, err
	}
	// Pre-build redirects before publishing the new outbound table so
	// concurrent lookups never observe stale redirects paired with new groups.
	newRedirects, redirPrepErr := buildOutboundRedirectsFromIDs(dyn.groups, layout.ids)
	// Publish the new table and finish the old-dialer handoff while the metrics
	// janitor cannot observe an intermediate state. A janitor sweeping between
	// the table store and closeReplacedDialerSet would see neither the old live
	// dialers nor the retired wrapper, and could prune their series.
	c.outboundMetricsMu.Lock()
	var oldRedirects map[consts.OutboundIndex]consts.OutboundIndex
	if redirPrepErr == nil {
		c.muOutboundRedirects.Lock()
		oldRedirects = c.outboundRedirects
		c.outboundRedirects = newRedirects
		c.publishOutboundRedirectsLocked()
		c.muOutboundRedirects.Unlock()
	}
	_, newInuse := c.applyPreparedOutbounds(layout, plans)
	res.Swapped = true

	redirErr := redirPrepErr
	if redirErr == nil {
		c.muOutboundRedirects.Lock()
		if c.core != nil {
			c.core.connectivityMu.Lock()
		}
		redirErr = c.syncAllRedirectsToEbpfLocked()
		if c.core != nil {
			c.core.connectivityMu.Unlock()
		}
		c.muOutboundRedirects.Unlock()
		if redirErr == nil {
			for fromIdx := range oldRedirects {
				if _, stillRedirected := newRedirects[fromIdx]; stillRedirected {
					continue
				}
				if err := c.syncOutboundConnectivityFromGroup(fromIdx); err != nil {
					redirErr = err
					break
				}
			}
		}
	}
	if len(layout.removed) > 0 {
		log.WithField("ids", outboundIDs(layout.removed)).Infoln(
			"[update-sub] outbounds retired; cached routing results and draining connections keep their verdict until they end")
	}
	c.retireOutboundConnectivity(layout.removed)
	c.closeReplacedDialerSet(oldInuse, created, newInuse, "update-sub")
	c.outboundMetricsMu.Unlock()

	// Sync c.config with the now-live outbound table and guarantee every live
	// dialer has its check loop reactivated even if a late phase returns an error.
	c.commitDynamicSections(dyn, false)
	defer func() {
		for _, d := range newInuse {
			d.ReactivateCheck()
		}
	}()

	if redirErr != nil {
		return res, fmt.Errorf("redirect update failed: %w", redirErr)
	}

	if layout.groupSetChanged {
		// Outbound ids changed (new/removed groups): recompile the routing
		// matcher and DNS upstreams against the new name→id table. Reuse the
		// sections parsed during validation so the installed config is exactly
		// the one that was validated.
		log.Infoln("[update-sub] group set changed; rebuilding routing and DNS for the new outbound ids...")
		if err := c.applyPreparedRoutingUpdate(routingCand); err != nil {
			return res, fmt.Errorf("update routing after group topology change: %w", err)
		}
		res.RoutingRebuilt = true
		if err := c.applyPreparedDnsUpdate(dnsCand); err != nil {
			return res, fmt.Errorf("update dns after group topology change: %w", err)
		}
		res.DNSRebuilt = true
	} else if old := c.dnsRoutingResultCache.Swap(common.NewTimeWheelCache[dnsRoutingResultCacheKey, *bpfRoutingResult](1*time.Hour, 5*time.Second, nil)); old != nil {
		old.Close()
	}

	c.commitDynamicSections(dyn, true)
	log.Warnln("[update-sub] Subscription update completed successfully")
	c.resolvedLinks = newDialerSet.SelectedLinks()
	c.lastSubHash = hash
	runtime.GC()
	return res, nil
}

type dynamicSectionsSnapshot struct {
	groups   []config.Group
	nodes    []config.KeyableString
	subs     []config.KeyableString
	fp       uint64
	fpValid  bool
	entries  []string
	reparsed bool
}

func (c *ControlPlane) loadDynamicSections() (dynamicSectionsSnapshot, error) {
	if c.dynFPValid {
		if fp, ok := config.Fingerprint(c.dynEntries); ok && fp == c.dynFP {
			log.Infoln("[update-sub] config unchanged; reusing parsed sections")
			return dynamicSectionsSnapshot{
				groups: c.config.Group,
				nodes:  c.config.Node,
				subs:   c.config.Sub,
			}, nil
		}
	}
	newGroups, newNodes, newSubs, entries, err := c.reparseDynamicSections()
	if err != nil {
		return dynamicSectionsSnapshot{}, fmt.Errorf("re-reading config failed (use SIGUSR1 for full reload): %w", err)
	}
	fp, fpValid := config.Fingerprint(entries)
	return dynamicSectionsSnapshot{
		groups:   newGroups,
		nodes:    newNodes,
		subs:     newSubs,
		fp:       fp,
		fpValid:  fpValid,
		entries:  entries,
		reparsed: true,
	}, nil
}

func (c *ControlPlane) commitDynamicSections(dyn dynamicSectionsSnapshot, updateFingerprint bool) {
	if !dyn.reparsed {
		return
	}
	c.config.Group = dyn.groups
	c.config.Node = dyn.nodes
	c.config.Sub = dyn.subs
	if !updateFingerprint {
		return
	}
	if dyn.fpValid {
		c.dynFP, c.dynFPValid = dyn.fp, true
		c.dynEntries = dyn.entries
	} else {
		c.dynFP, c.dynFPValid = 0, false
		c.dynEntries = nil
	}
}

// applyDynamicSections refreshes the group, node and subscription sections of
// the live config. When the config entry files still have the fingerprint of
// the last successful parse it keeps the parsed values instead of running the
// grammar parse again; filter/policy/annotation edits still take effect because
// any content change invalidates the fingerprint.
func (c *ControlPlane) applyDynamicSections() error {
	dyn, err := c.loadDynamicSections()
	if err != nil {
		return err
	}
	c.commitDynamicSections(dyn, true)
	return nil
}

// reparseDynamicSections re-reads the config file and extracts group, node,
// and subscription sections — the parts that change between subscription updates.
// It also returns the entry files the merge read, for the fingerprint cache.
func (c *ControlPlane) reparseDynamicSections() (groups []config.Group, nodes, subs []config.KeyableString, entries []string, err error) {
	// Merge like every other hot-update path: the split-config layout keeps
	// group/subscription in included files, so a bare read of the main file
	// would miss them entirely (reparseDnsSection already merges this way).
	merger := config.NewMerger(c.cfgFile)
	sections, entries, err := merger.Merge()
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("failed to merge config: %w", err)
	}
	for _, sec := range sections {
		switch sec.Name {
		case "group":
			if err := config.SectionParser(reflect.ValueOf(&groups), sec); err != nil {
				return nil, nil, nil, nil, fmt.Errorf("failed to parse group section: %w", err)
			}
			if err := config.PatchGroupCheckIntervals(groups); err != nil {
				return nil, nil, nil, nil, fmt.Errorf("invalid group check_interval: %w", err)
			}
		case "node":
			if err := config.SectionParser(reflect.ValueOf(&nodes), sec); err != nil {
				return nil, nil, nil, nil, fmt.Errorf("failed to parse node section: %w", err)
			}
		case "subscription":
			if err := config.SectionParser(reflect.ValueOf(&subs), sec); err != nil {
				return nil, nil, nil, nil, fmt.Errorf("failed to parse subscription section: %w", err)
			}
		}
	}
	return groups, nodes, subs, entries, nil
}

// outboundRedirectTable is a lock-free O(1) snapshot of transitively resolved
// outboundRedirects (-1 means no redirect; >=0 is the terminal OutboundIndex).
type outboundRedirectTable [256]int16

// resolveRedirectTarget follows outbound redirects from `from` to its terminal
// target. Returns (0, false) if `from` is not redirected or if a cycle exists.
func resolveRedirectTarget(redirects map[consts.OutboundIndex]consts.OutboundIndex, from consts.OutboundIndex) (consts.OutboundIndex, bool) {
	cur, ok := redirects[from]
	if !ok {
		return 0, false
	}
	for range len(redirects) {
		if cur == from {
			return 0, false
		}
		next, exists := redirects[cur]
		if !exists {
			return cur, true
		}
		cur = next
	}
	return 0, false
}

func buildOutboundRedirectsFromIDs(groups []config.Group, ids map[string]consts.OutboundIndex) (map[consts.OutboundIndex]consts.OutboundIndex, error) {
	redirects := make(map[consts.OutboundIndex]consts.OutboundIndex)
	nameByID := make(map[consts.OutboundIndex]string, len(ids))
	for name, id := range ids {
		nameByID[id] = name
	}
	for _, g := range groups {
		if g.Redirect == "" || g.Name == g.Redirect {
			continue
		}
		fromIdx, ok := ids[g.Name]
		if !ok {
			return nil, fmt.Errorf("redirect source %q: outbound not found", g.Name)
		}
		toIdx, ok := ids[g.Redirect]
		if !ok {
			return nil, fmt.Errorf("redirect target %q: outbound not found", g.Redirect)
		}
		redirects[fromIdx] = toIdx
	}
	for fromIdx := range redirects {
		if _, ok := resolveRedirectTarget(redirects, fromIdx); !ok {
			return nil, fmt.Errorf("outbound redirect cycle detected for %q", nameByID[fromIdx])
		}
	}
	return redirects, nil
}

// buildOutboundRedirects builds the redirect map from config groups and rejects
// unknown names or redirect cycles.
func buildOutboundRedirects(groups []config.Group, outbounds []*outbound.DialerGroup) (map[consts.OutboundIndex]consts.OutboundIndex, error) {
	ids := make(map[string]consts.OutboundIndex, len(outbounds))
	for i, g := range outbounds {
		if g != nil {
			ids[g.Name] = consts.OutboundIndex(i)
		}
	}
	return buildOutboundRedirectsFromIDs(groups, ids)
}

func buildOutboundRedirectTable(redirects map[consts.OutboundIndex]consts.OutboundIndex) *outboundRedirectTable {
	tbl := new(outboundRedirectTable)
	for i := range tbl {
		tbl[i] = -1
	}
	for fromIdx := range redirects {
		if toIdx, ok := resolveRedirectTarget(redirects, fromIdx); ok {
			tbl[fromIdx] = int16(toIdx)
		}
	}
	return tbl
}

// resolveOutboundGroup resolves an outbound group name to its current live
// *DialerGroup following any active outbound redirect. Safe for concurrent
// lock-free use by GroupDialer.
func (c *ControlPlane) resolveOutboundGroup(name string) *outbound.DialerGroup {
	if c == nil || name == "" {
		return nil
	}
	table := c.outboundTable()
	if table == nil || table.name2ID == nil {
		return nil
	}
	rawID, ok := table.name2ID[name]
	if !ok {
		return nil
	}
	idx := consts.OutboundIndex(rawID)
	if redirected, exists := c.lookupOutboundRedirect(idx); exists {
		idx = redirected
	}
	if idx == consts.OutboundBlock || int(idx) >= len(table.groups) {
		return nil
	}
	dg := table.groups[idx]
	if dg == nil || dg.IsClosed() {
		return nil
	}
	return dg
}

// notifyViaDependents wakes chained dialers waiting in discovery
// backoff when their effective upstream target becomes alive or changes.
// Lock-free so it is safe to call from aliveChangeCallback.
func (c *ControlPlane) notifyViaDependents(targetID consts.OutboundIndex) {
	if c == nil {
		return
	}
	table := c.outboundTable()
	if table == nil || len(table.viaDeps) == 0 {
		return
	}
	snap := c.outboundRedirectsSnap.Load()
	effectiveTarget := func(id consts.OutboundIndex) consts.OutboundIndex {
		if snap != nil {
			if target := snap[id]; target >= 0 {
				return consts.OutboundIndex(target)
			}
		}
		return id
	}
	for depID, upstreams := range table.viaDeps {
		if int(depID) >= len(table.groups) {
			continue
		}
		matches := false
		for _, upID := range upstreams {
			if effectiveTarget(upID) == targetID {
				matches = true
				break
			}
		}
		if !matches {
			continue
		}
		dg := table.groups[depID]
		if dg == nil || dg.IsClosed() {
			continue
		}
		for _, d := range dg.DialersSnapshot() {
			if d == nil || !d.NeedAliveState() || d.Closed() {
				continue
			}
			// In groups with mixed per-filter via annotations, only
			// wake dialers whose own effective upstream matches targetID.
			if d.Property != nil && d.Property.Via != "" && table.name2ID != nil {
				if rawID, ok := table.name2ID[d.Property.Via]; ok {
					if effectiveTarget(consts.OutboundIndex(rawID)) != targetID {
						continue
					}
				}
			}
			if d.IsLocallyAlive() {
				d.NotifyCheck()
			}
			d.WakeDiscovery()
		}
	}
}

// publishOutboundRedirectsLocked snapshots transitively resolved redirects into
// an immutable O(1) lookup table. Must hold c.muOutboundRedirects.Lock().
func (c *ControlPlane) publishOutboundRedirectsLocked() {
	tbl := buildOutboundRedirectTable(c.outboundRedirects)
	c.outboundRedirectsSnap.Store(tbl)
	if c.core != nil {
		c.core.outboundRedirectsSnap.Store(tbl)
	}
}

func (c *ControlPlane) lookupOutboundRedirect(idx consts.OutboundIndex) (consts.OutboundIndex, bool) {
	if tbl := c.outboundRedirectsSnap.Load(); tbl != nil {
		if target := tbl[idx]; target >= 0 {
			return consts.OutboundIndex(target), true
		}
		return 0, false
	}
	c.muOutboundRedirects.RLock()
	redirected, exists := resolveRedirectTarget(c.outboundRedirects, idx)
	c.muOutboundRedirects.RUnlock()
	return redirected, exists
}

// syncAllRedirectsToEbpfLocked writes the terminal target of every active
// redirect into outbound_connectivity_map. Caller must hold
// c.muOutboundRedirects (R or W) and c.core.connectivityMu (when c.core != nil).
func (c *ControlPlane) syncAllRedirectsToEbpfLocked() error {
	var errs []error
	for fromIdx := range c.outboundRedirects {
		if toIdx, ok := resolveRedirectTarget(c.outboundRedirects, fromIdx); ok {
			if err := c.syncRedirectToEbpfLocked(fromIdx, toIdx); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

// rebuildOutboundRedirects rebuilds the redirect lookup map from config groups.
func (c *ControlPlane) rebuildOutboundRedirects(groups []config.Group) error {
	redirects, err := buildOutboundRedirects(groups, c.outboundGroups())
	if err != nil {
		return err
	}
	c.muOutboundRedirects.Lock()
	if c.core != nil {
		c.core.connectivityMu.Lock()
	}
	oldRedirects := c.outboundRedirects
	c.outboundRedirects = redirects
	c.publishOutboundRedirectsLocked()
	// Sync eBPF outbound_connectivity_map for kernel-space short-circuit
	// atomically with publishing the new redirect table so concurrent
	// outboundAliveChangeCallback invocations cannot overwrite a redirect.
	syncErr := c.syncAllRedirectsToEbpfLocked()
	if c.core != nil {
		c.core.connectivityMu.Unlock()
	}
	c.muOutboundRedirects.Unlock()
	if syncErr != nil {
		return syncErr
	}

	// Restore kernel connectivity state from each group's selector for redirects
	// that were removed (retargeted entries were already synced above).
	for fromIdx := range oldRedirects {
		if _, stillRedirected := redirects[fromIdx]; stillRedirected {
			continue
		}
		if err := c.syncOutboundConnectivityFromGroup(fromIdx); err != nil {
			return err
		}
	}
	return nil
}

// syncRedirectToEbpfLocked updates the eBPF outbound_connectivity_map so the
// kernel program can short-circuit traffic for fromIdx. Caller must hold
// c.core.connectivityMu (when c.core != nil).
func (c *ControlPlane) syncRedirectToEbpfLocked(fromIdx, toIdx consts.OutboundIndex) error {
	// 0: go control plane
	// 1: direct
	// 2: block
	value := uint32(0)
	if toIdx == consts.OutboundDirect || toIdx == consts.OutboundBlock {
		value = uint32(toIdx) + 1
	}
	return c.writeOutboundConnectivityLocked(fromIdx, value)
}

// writeOutboundConnectivity writes one value for every (l4proto × ipversion)
// key of fromIdx. Zero restores userspace routing.
func (c *ControlPlane) writeOutboundConnectivity(fromIdx consts.OutboundIndex, value uint32) error {
	if c.core != nil {
		c.core.connectivityMu.Lock()
		defer c.core.connectivityMu.Unlock()
	}
	return c.writeOutboundConnectivityLocked(fromIdx, value)
}

func (c *ControlPlane) writeOutboundConnectivityLocked(fromIdx consts.OutboundIndex, value uint32) error {
	if fromIdx == consts.OutboundDirect || fromIdx == consts.OutboundBlock {
		return fmt.Errorf("cannot redirect from reserved outbound index %d", fromIdx)
	}
	if c.core == nil {
		return nil
	}
	for i := range 4 {
		networkType := common.IndexToNetworkType(i)
		if err := c.core.writeOutboundConnectivityEntryLocked(uint8(fromIdx), networkType, value); err != nil {
			return fmt.Errorf("outbound %v l4=%v ipv=%v: %w", fromIdx, networkType.L4Proto, networkType.IpVersion, err)
		}
	}
	return nil
}

// syncOutboundConnectivityFromGroup writes the outbound_connectivity_map
// entries for idx from the group's current selector alive state, skipping any
// write if idx is currently redirected.
func (c *ControlPlane) syncOutboundConnectivityFromGroup(idx consts.OutboundIndex) error {
	if idx == consts.OutboundDirect || idx == consts.OutboundBlock {
		return fmt.Errorf("cannot update connectivity for reserved outbound index %d", idx)
	}
	if c.core == nil {
		return nil
	}
	groups := c.outboundGroups()
	var g *outbound.DialerGroup
	if int(idx) < len(groups) {
		g = groups[idx]
	}
	var seen [4]bool
	if g != nil {
		_, err := g.ForEachAliveState(func(alive bool, networkType *common.NetworkType) error {
			seen[common.NetworkTypeToIndex(networkType)] = true
			return c.core.updateOutboundConnectivity(uint8(idx), alive, networkType, c.runtimeStore)
		})
		if err != nil {
			return err
		}
	}
	// Any uninitialized network slot (or removed group) falls back to userspace routing (0).
	c.core.connectivityMu.Lock()
	defer c.core.connectivityMu.Unlock()
	if (c.core.closed != nil && c.core.closed.Err() != nil) || c.core.isOutboundRedirected(uint8(idx)) {
		return nil
	}
	for i := range 4 {
		if seen[i] {
			continue
		}
		networkType := common.IndexToNetworkType(i)
		if err := c.core.writeOutboundConnectivityEntryLocked(uint8(idx), networkType, 0); err != nil {
			return fmt.Errorf("outbound %v l4=%v ipv=%v: %w", idx, networkType.L4Proto, networkType.IpVersion, err)
		}
	}
	return nil
}

// RefreshOutboundConnectivity re-applies this control plane's outbound
// redirects, active group connectivity states, and zeroes unused trailing slots
// in outbound_connectivity_map (used to restore BPF state after a failed reload
// fallback).
func (c *ControlPlane) RefreshOutboundConnectivity() error {
	if c == nil || c.core == nil {
		return nil
	}
	c.core.connectivitySuppressed.Store(false)
	var errs []error
	c.muOutboundRedirects.RLock()
	c.core.connectivityMu.Lock()
	if err := c.syncAllRedirectsToEbpfLocked(); err != nil {
		errs = append(errs, err)
	}
	c.core.connectivityMu.Unlock()
	c.muOutboundRedirects.RUnlock()
	if err := c.refreshAllOutboundConnectivity(); err != nil {
		errs = append(errs, err)
	}
	if t := c.outboundTable(); t != nil {
		if err := c.core.clearUnusedOutboundConnectivity(len(t.groups)); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// FinalizeReloadCutover runs after the previous ControlPlane has fully closed
// (its DNS lookup workers and dialer connectivity probes have stopped) and
// before the new plane begins serving. It re-wipes the shared BPF domain maps,
// re-flushes any domain states already recorded on this core, and refreshes
// outbound_connectivity_map so late writes from the old plane during the reload
// window cannot leave permanent stale BPF entries.
func (c *ControlPlane) FinalizeReloadCutover() error {
	if c == nil || c.core == nil {
		return nil
	}
	var errs []error
	if err := c.core.reconcileDomainMapsAfterReload(); err != nil {
		errs = append(errs, err)
	}
	if err := c.RefreshOutboundConnectivity(); err != nil {
		errs = append(errs, err)
	}
	if dc := c.dnsController.Load(); dc != nil {
		dc.ReconcileMetrics()
	}
	return errors.Join(errs...)
}

// refreshAllOutboundConnectivity replays every non-redirected active user
// group's selector alive state into outbound_connectivity_map under the
// current runtimeConfigStore (used after UpdateGlobal changes
// no_connectivity_behavior or no_connectivity_try_sniff).
func (c *ControlPlane) refreshAllOutboundConnectivity() error {
	if c.core == nil {
		return nil
	}
	t := c.outboundTable()
	if t == nil {
		return nil
	}
	var errs []error
	for i, g := range t.groups {
		idx := consts.OutboundIndex(i)
		if idx == consts.OutboundDirect || idx == consts.OutboundBlock || g == nil {
			continue
		}
		if c.core.isOutboundRedirected(uint8(idx)) {
			continue
		}
		if err := c.syncOutboundConnectivityFromGroup(idx); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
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
	var dnsSec *config_parser.Section
	for _, sec := range sections {
		if sec.Name == "dns" {
			dnsSec = sec
			break
		}
	}
	if dnsSec == nil {
		// Mirror config.New(): dns is optional, so synthesize an empty section
		// to apply documented defaults when the user omits dns {}.
		dnsSec = &config_parser.Section{Name: "dns"}
	}
	var dnsCfg config.Dns
	if err := config.SectionParser(reflect.ValueOf(&dnsCfg), dnsSec); err != nil {
		return nil, fmt.Errorf("failed to parse dns section: %w", err)
	}
	config.ApplyEmptyDnsDefaults(&dnsCfg)
	// The hot path parses only this section, so it must run the same
	// value checks a full config load applies through its patches.
	if _, err := config.FunctionOrStringToFunctionE(dnsCfg.Routing.Request.Fallback); err != nil {
		return nil, fmt.Errorf("dns.routing.request: %w", err)
	}
	if _, err := config.FunctionOrStringToFunctionE(dnsCfg.Routing.Response.Fallback); err != nil {
		return nil, fmt.Errorf("dns.routing.response: %w", err)
	}
	if err := config.CheckDnsCachePolicy(&dnsCfg); err != nil {
		return nil, err
	}
	return &dnsCfg, nil
}

// UpdateDns re-reads the dns section from the config file and hot-swaps
// the DNS controller without affecting routing, dialers, or established
// connections. DNS response cache is preserved; only the request routing
// matcher and upstream definitions are rebuilt.
func (c *ControlPlane) UpdateDns() error {
	c.muUpdateDns.Lock()
	defer c.muUpdateDns.Unlock()
	if c.closed.Load() {
		return context.Canceled
	}

	log.Warnln("[update-dns] Starting DNS update...")
	dnsCfg, err := c.reparseDnsSection()
	if err != nil {
		return fmt.Errorf("re-reading dns config failed: %w", err)
	}
	cand, err := c.buildDnsCandidate(dnsCfg, c.buildOutboundName2Id())
	if err != nil {
		return err
	}
	defer cand.release()
	return c.applyDnsCandidate(cand)
}

// applyPreparedDnsUpdate applies a DNS candidate whose userspace parts were
// already built and validated by the update-sub topology path.
func (c *ControlPlane) applyPreparedDnsUpdate(cand *dnsUpdateCandidate) error {
	c.muUpdateDns.Lock()
	defer c.muUpdateDns.Unlock()
	if c.closed.Load() {
		return context.Canceled
	}

	log.Warnln("[update-dns] Starting DNS update...")
	return c.applyDnsCandidate(cand)
}

// upstreamReadyCollector buffers UpstreamReady callbacks until the candidate is
// committed, then forwards them to the live controller. A validation candidate
// must not mutate the old controller before the topology commit.
type upstreamReadyCollector struct {
	mu      sync.Mutex
	ready   []*dns.Upstream
	onReady func(*dns.Upstream)
}

func (r *upstreamReadyCollector) collect(u *dns.Upstream) {
	r.mu.Lock()
	onReady := r.onReady
	if onReady == nil {
		r.ready = append(r.ready, u)
		r.mu.Unlock()
		return
	}
	r.mu.Unlock()
	onReady(u)
}

func (r *upstreamReadyCollector) flush(onReady func(*dns.Upstream)) {
	r.mu.Lock()
	r.onReady = onReady
	ready := r.ready
	r.ready = nil
	r.mu.Unlock()
	for _, u := range ready {
		onReady(u)
	}
}

// dnsUpdateCandidate is a fully built DNS upstream/controller input. Parsing
// the config and building the upstream are the userspace validation; applying
// it only constructs the controller and swaps state.
type dnsUpdateCandidate struct {
	cfg            *config.Dns
	upstream       *dns.Dns
	fixedDomainTtl map[string]int
	ready          *upstreamReadyCollector
}

func (cand *dnsUpdateCandidate) release() {
	if cand != nil && cand.upstream != nil {
		cand.upstream.Release()
		cand.upstream = nil
	}
}

func (c *ControlPlane) buildDnsCandidate(dnsCfg *config.Dns, outboundName2Id map[string]uint8) (*dnsUpdateCandidate, error) {
	fixedDomainTtl, err := ParseFixedDomainTtl(dnsCfg.FixedDomainTtl)
	if err != nil {
		return nil, fmt.Errorf("parsing fixed domain TTLs: %w", err)
	}
	if _, err := ParseEcsDefault(dnsCfg.Ecs); err != nil {
		return nil, fmt.Errorf("building new DnsController: %w", err)
	}
	if _, err := parseIpVersionPreference(dnsCfg.IpVersionPrefer); err != nil {
		return nil, fmt.Errorf("building new DnsController: %w", err)
	}
	ready := &upstreamReadyCollector{}
	dnsUpstream, err := dns.New(dnsCfg, &dns.NewOption{
		LocationFinder:        assets.NewLocationFinder([]string{filepath.Dir(c.cfgFile)}),
		UpstreamReadyCallback: ready.collect,
	}, outboundName2Id)
	if err != nil {
		return nil, fmt.Errorf("building DNS upstream routing failed: %w", err)
	}
	if err := dnsUpstream.CheckUpstreamsFormat(); err != nil {
		dnsUpstream.Release()
		return nil, fmt.Errorf("DNS upstream format check failed: %w", err)
	}
	return &dnsUpdateCandidate{
		cfg:            dnsCfg,
		upstream:       dnsUpstream,
		fixedDomainTtl: fixedDomainTtl,
		ready:          ready,
	}, nil
}

func (c *ControlPlane) applyDnsCandidate(cand *dnsUpdateCandidate) error {
	dnsCfg := cand.cfg
	// Update package-level pool globals atomically.
	setDnsPoolConfig(dnsCfg.UdpPoolSize, dnsCfg.UdpPoolTtl, dnsCfg.TcpPoolSize, dnsCfg.TcpPoolTtl)

	// Build new DnsController with callbacks wired to the ControlPlane's
	// routing matcher and core — these do not change during a DNS-only update.
	newController, err := NewDnsController(cand.upstream, c.buildDnsControllerOption(dnsCfg, cand.fixedDomainTtl, c.runtimeConfig().sniffVerifyMode))
	if err != nil {
		cand.release()
		return fmt.Errorf("building new DnsController: %w", err)
	}
	// Ownership of cand.upstream transferred to newController.
	cand.upstream = nil

	// Transfer domain and response cache state BEFORE publishing newController
	// so concurrent DNS workers never observe a half-initialized controller
	// whose dnsCache/dnsCacheHashSeed is still being swapped.
	oldController := c.dnsController.Load()
	if oldController != nil {
		oldController.TransferDomainState(newController)
		oldController.TransferResponseCache(newController)
	}
	// Publish and reconcile under the same lock the metrics janitor uses.
	// This prevents a concurrent janitor pass that loaded the old controller
	// from pruning labels belonging to the new configuration.
	c.metricsReconcileMu.Lock()
	c.dnsController.Store(newController)
	c.reconcileDNSUpstreamMetricsLocked()
	c.metricsReconcileMu.Unlock()
	if oldController != nil {
		oldController.Close()
		oldController = nil
	}
	cand.ready.flush(c.cacheDnsUpstream)

	c.appliedDnsConfig = dnsCfg
	log.Warnln("[update-dns] DNS update completed successfully")
	runtime.GC()
	return nil
}

// buildOutboundName2Id reconstructs the outbound name→index mapping from
// the ControlPlane's outbound groups. Used during hot routing updates.
func (c *ControlPlane) buildOutboundName2Id() map[string]uint8 {
	t := c.outboundTable()
	if t.name2ID == nil {
		return map[string]uint8{}
	}
	return t.name2ID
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
			if err := config.ApplyMustOutboundRewrite(&routingCfg); err != nil {
				return nil, fmt.Errorf("failed to rewrite routing section: %w", err)
			}
			return &routingCfg, nil
		}
	}
	return nil, fmt.Errorf("routing section not found in config")
}

// globalHotField reports whether a global field can be changed by UpdateGlobal.
// Anything else requires a full reload so a hot update cannot silently install
// only part of the operator's global configuration.
func globalHotField(name string) bool {
	switch name {
	case "LogLevel", "EnableTrafficLog", "UnexpectedExitBehavior",
		"DialTargetOverride", "RerouteMode", "SniffingTimeout",
		"SniffVerifyMode", "UdpSniffPorts", "PprofPort",
		"NoConnectivityBehavior", "NoConnectivityTrySniff",
		"SubscriptionAutoUpdateInterval",
		"CheckInterval", "CheckTolerance", "UdpCheckDns",
		"AllowInsecure", "TlsImplementation", "UtlsImitate",
		"TlsFragment", "TlsFragmentLength", "TlsFragmentInterval", "EchDns", "CaPath",
		"BandwidthMaxTx", "BandwidthMaxRx", "BandwidthRTT",
		"UDPHopInterval":
		return true
	}
	return false
}

func unsupportedGlobalChanges(old, new *config.Global) []string {
	ov := reflect.ValueOf(*old)
	nv := reflect.ValueOf(*new)
	t := ov.Type()
	var changed []string
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if globalHotField(f.Name) {
			continue
		}
		if !reflect.DeepEqual(ov.Field(i).Interface(), nv.Field(i).Interface()) {
			name := strings.Split(f.Tag.Get("mapstructure"), ",")[0]
			if name == "" {
				name = f.Name
			}
			changed = append(changed, name)
		}
	}
	return changed
}

func (c *ControlPlane) reparseGlobalSection() (*config.Global, error) {
	merger := config.NewMerger(c.cfgFile)
	sections, _, err := merger.Merge()
	if err != nil {
		return nil, fmt.Errorf("failed to merge config: %w", err)
	}
	for _, sec := range sections {
		if sec.Name == "global" {
			g, err := config.ParseGlobal(sec)
			if err != nil {
				return nil, fmt.Errorf("failed to parse global section: %w", err)
			}
			return g, nil
		}
	}
	return nil, fmt.Errorf("global section not found in config")
}

type globalUpdatePlan struct {
	global                *config.Global
	trimmed               *config.GlobalTrimmed
	runtimeSnapshot       *globalRuntime
	crashBehavior         consts.CrashBehavior
	crashBehaviorChanged  bool
	noConnectivityChanged bool
	transportChanged      bool
	newTraffic            *TrafficLogger
	oldTraffic            *TrafficLogger
	committed             bool
}

func (p *globalUpdatePlan) close() {
	if p == nil || p.committed || p.newTraffic == nil {
		return
	}
	p.newTraffic.Close()
	p.newTraffic = nil
}

// prepareGlobalUpdate validates the hot-updatable global fields and prepares
// the runtime/traffic state without publishing any of it.
func (c *ControlPlane) prepareGlobalUpdate(newGlobal *config.Global) (*globalUpdatePlan, error) {
	if changed := unsupportedGlobalChanges(&c.globalConfig, newGlobal); len(changed) > 0 {
		return nil, fmt.Errorf("global field(s) require a full reload: %s", strings.Join(changed, ", "))
	}
	if _, err := log.ParseLevel(newGlobal.LogLevel); err != nil {
		return nil, fmt.Errorf("invalid log_level: %w", err)
	}
	switch newGlobal.RerouteMode {
	case consts.RerouteMode_None, consts.RerouteMode_WhileNeed, consts.RerouteMode_Force:
	default:
		return nil, fmt.Errorf("unsupported reroute_mode: %v", newGlobal.RerouteMode)
	}
	switch newGlobal.SniffVerifyMode {
	case consts.SniffVerifyMode_None, consts.SniffVerifyMode_Loose, consts.SniffVerifyMode_Strict:
	default:
		return nil, fmt.Errorf("unsupported sniff_verify_mode: %v", newGlobal.SniffVerifyMode)
	}
	crashBehavior, err := consts.ParseCrashBehavior(newGlobal.UnexpectedExitBehavior)
	if err != nil {
		return nil, err
	}
	for _, p := range newGlobal.UdpSniffPorts {
		if p == "" {
			continue
		}
		if _, err := strconv.ParseUint(p, 10, 16); err != nil {
			return nil, fmt.Errorf("invalid udp_sniff_ports value %q: %w", p, err)
		}
	}
	if err := ValidateTransportGlobals(newGlobal); err != nil {
		return nil, err
	}
	runtimeSnapshot, err := newGlobalRuntime(newGlobal)
	if err != nil {
		return nil, err
	}
	plan := &globalUpdatePlan{
		global:               newGlobal,
		trimmed:              newGlobal.Trim(),
		runtimeSnapshot:      runtimeSnapshot,
		crashBehavior:        crashBehavior,
		crashBehaviorChanged: c.globalConfig.UnexpectedExitBehavior != newGlobal.UnexpectedExitBehavior,
		noConnectivityChanged: c.globalConfig.NoConnectivityBehavior != newGlobal.NoConnectivityBehavior ||
			c.globalConfig.NoConnectivityTrySniff != newGlobal.NoConnectivityTrySniff,
		transportChanged: changedTransportOptions(&c.globalConfig, newGlobal) != 0,
	}
	if c.globalConfig.EnableTrafficLog != newGlobal.EnableTrafficLog {
		if newGlobal.EnableTrafficLog {
			plan.newTraffic, err = NewTrafficLogger(filepath.Join(LogFileDir, "traffic.log"), 5*time.Minute)
			if err != nil {
				return nil, fmt.Errorf("NewTrafficLogger: %w", err)
			}
		} else {
			plan.oldTraffic = c.trafficLogger.Load()
		}
	}
	return plan, nil
}

// commitGlobalUpdate publishes a prepared global update. transport is optional
// and is applied only by the standalone global update path.
func (c *ControlPlane) commitGlobalUpdate(plan *globalUpdatePlan, transport *transportRebuild) error {
	if plan.crashBehaviorChanged {
		if c.core == nil || c.core.bpf == nil {
			return fmt.Errorf("eBPF objects are not available")
		}
		// Always transition through the safer fail-closed state: pin links
		// before switching to block/respect_routing; update crash_behavior_map
		// before unpinning when switching to bypass.
		wantPin := plan.crashBehavior != consts.CrashBehavior_Bypass
		prevPin := c.core.PinTcxLinksEnabled()
		if wantPin {
			if err := c.core.SetPinTcxLinks(true); err != nil {
				return fmt.Errorf("updating TCX link pinning: %w", err)
			}
		}
		if err := c.core.bpf.CrashBehaviorMap.Update(uint32(0), uint8(plan.crashBehavior), ebpf.UpdateAny); err != nil {
			if wantPin {
				_ = c.core.SetPinTcxLinks(prevPin)
			}
			return fmt.Errorf("updating crash_behavior_map: %w", err)
		}
		if !wantPin {
			if err := c.core.SetPinTcxLinks(false); err != nil {
				log.WithError(err).Warn("[update-global] failed to unpin TCX links after switching to bypass")
			}
		}
	}
	c.runtimeStore.store(plan.runtimeSnapshot)
	if plan.noConnectivityChanged {
		if err := c.refreshAllOutboundConnectivity(); err != nil {
			log.WithError(err).Warn("[update-global] failed to refresh outbound_connectivity_map")
		}
	}
	if transport != nil {
		c.applyTransportRebuild(transport)
	}
	if c.config != nil {
		c.config.Global = plan.trimmed
	}
	if c.globalConfig.SubscriptionAutoUpdateInterval != plan.global.SubscriptionAutoUpdateInterval {
		select {
		case c.subscriptionIntervalChanged <- struct{}{}:
		default:
		}
	}
	if c.globalConfig.SniffVerifyMode != plan.global.SniffVerifyMode {
		// Serialize with UpdateDns (lock order: muUpdateGlobal -> muUpdateSub
		// -> muUpdateRouting -> muUpdateDns) so a concurrent applyDnsCandidate
		// cannot publish a new DnsController carrying the previous mode.
		c.muUpdateDns.Lock()
		if dc := c.dnsController.Load(); dc != nil {
			dc.SetSniffVerifyMode(plan.global.SniffVerifyMode)
		}
		c.muUpdateDns.Unlock()
	}
	if plan.newTraffic != nil {
		c.trafficLogger.Store(plan.newTraffic)
		plan.newTraffic = nil
	}
	if plan.oldTraffic != nil {
		c.trafficLogger.Store(nil)
		plan.oldTraffic.Close()
	}
	c.globalConfig = *plan.global
	plan.committed = true
	log.Warnln("[update-global] Global update completed successfully")
	return nil
}

// UpdateGlobal re-reads the global section and applies the hot-updatable
// subset. It returns the parsed global for the cmd layer to apply runtime-only
// settings (logger level, pprof port, control API log level). Changes to any
// other global field are rejected.
func (c *ControlPlane) UpdateGlobal() (*config.Global, error) {
	c.muUpdateGlobal.Lock()
	defer c.muUpdateGlobal.Unlock()
	if c.closed.Load() {
		return nil, context.Canceled
	}

	log.Warnln("[update-global] Starting global update...")
	newGlobal, err := c.reparseGlobalSection()
	if err != nil {
		return nil, fmt.Errorf("re-reading global config failed: %w", err)
	}
	plan, err := c.prepareGlobalUpdate(newGlobal)
	if err != nil {
		return nil, err
	}
	defer plan.close()
	// Always lock muUpdateSub before commitGlobalUpdate so c.config.Global =
	// plan.trimmed cannot race with UpdateSubscriptions reading c.config.Global.
	c.muUpdateSub.Lock()
	defer c.muUpdateSub.Unlock()
	if c.closed.Load() {
		return nil, context.Canceled
	}
	var transport *transportRebuild
	if plan.transportChanged {
		transport, err = c.prepareTransportRebuild(plan.trimmed)
		if err != nil {
			return nil, err
		}
		if transport != nil {
			defer transport.close()
		}
	}
	if err := c.commitGlobalUpdate(plan, transport); err != nil {
		return nil, err
	}
	return newGlobal, nil
}

// UpdateGlobalWithSubscriptions applies global changes and refreshes the
// dynamic sections in one dialer rebuild using the new global option. Smart
// update uses it when both global and group/node/subscription changed, so old
// dialers are not rebuilt by a separate global transport update first.
func (c *ControlPlane) UpdateGlobalWithSubscriptions(newGlobal *config.Global) (*config.Global, error) {
	g, _, err := c.UpdateGlobalWithSubscriptionsWithResult(newGlobal)
	return g, err
}

func (c *ControlPlane) UpdateGlobalWithSubscriptionsWithResult(newGlobal *config.Global) (*config.Global, SubscriptionUpdateResult, error) {
	c.muUpdateGlobal.Lock()
	defer c.muUpdateGlobal.Unlock()
	c.muUpdateSub.Lock()
	defer c.muUpdateSub.Unlock()
	if c.closed.Load() {
		return nil, SubscriptionUpdateResult{}, context.Canceled
	}

	log.Warnln("[update-global] Starting combined global/subscription update...")
	plan, err := c.prepareGlobalUpdate(newGlobal)
	if err != nil {
		return nil, SubscriptionUpdateResult{}, err
	}
	defer plan.close()

	// Apply fallible BPF global updates and publish the new runtimeStore
	// BEFORE updateSubscriptionsLocked so newly activated dialer check loops
	// observe the new CheckOptions immediately (and a BPF failure aborts
	// before swapping subscriptions).
	var prevCrash uint8
	var havePrevCrash bool
	var prevPin bool
	if plan.crashBehaviorChanged {
		if c.core == nil || c.core.bpf == nil {
			return nil, SubscriptionUpdateResult{}, fmt.Errorf("eBPF objects are not available")
		}
		havePrevCrash = c.core.bpf.CrashBehaviorMap.Lookup(uint32(0), &prevCrash) == nil
		prevPin = c.core.PinTcxLinksEnabled()
		wantPin := plan.crashBehavior != consts.CrashBehavior_Bypass
		if wantPin {
			if err := c.core.SetPinTcxLinks(true); err != nil {
				return nil, SubscriptionUpdateResult{}, fmt.Errorf("updating TCX link pinning: %w", err)
			}
		}
		if err := c.core.bpf.CrashBehaviorMap.Update(uint32(0), uint8(plan.crashBehavior), ebpf.UpdateAny); err != nil {
			if wantPin {
				_ = c.core.SetPinTcxLinks(prevPin)
			}
			return nil, SubscriptionUpdateResult{}, fmt.Errorf("updating crash_behavior_map: %w", err)
		}
		if !wantPin {
			if err := c.core.SetPinTcxLinks(false); err != nil {
				log.WithError(err).Warn("[update-global] failed to unpin TCX links after switching to bypass")
			}
		}
	}
	prevRuntime := c.runtimeStore.load()
	c.runtimeStore.store(plan.runtimeSnapshot)

	option := dialer.NewGlobalOption(plan.trimmed)
	option.CheckOptionsProvider = &globalCheckOptionsProvider{store: c.runtimeStore}
	subRes, err := c.updateSubscriptionsLocked(option, plan.transportChanged)
	if err != nil {
		if !subRes.Swapped {
			// Roll back global runtime/BPF state only if the outbound table was not swapped.
			c.runtimeStore.store(prevRuntime)
			if plan.crashBehaviorChanged && c.core != nil && c.core.bpf != nil {
				if prevPin {
					if rerr := c.core.SetPinTcxLinks(true); rerr != nil {
						log.WithError(rerr).Warn("[update-global] failed to re-pin TCX links during rollback")
					}
					if havePrevCrash {
						if rerr := c.core.bpf.CrashBehaviorMap.Update(uint32(0), prevCrash, ebpf.UpdateAny); rerr != nil {
							log.WithError(rerr).Warn("[update-global] failed to restore crash_behavior_map during rollback")
						}
					}
				} else {
					if havePrevCrash {
						if rerr := c.core.bpf.CrashBehaviorMap.Update(uint32(0), prevCrash, ebpf.UpdateAny); rerr != nil {
							log.WithError(rerr).Warn("[update-global] failed to restore crash_behavior_map during rollback")
						}
					}
					if rerr := c.core.SetPinTcxLinks(false); rerr != nil {
						log.WithError(rerr).Warn("[update-global] failed to unpin TCX links during rollback")
					}
				}
			}
		} else {
			// Phase 3 already swapped dialers built with plan.trimmed and
			// runtimeStore/CrashBehaviorMap hold the new global values; finish
			// committing the remaining global state so subsequent updates do
			// not observe stale c.globalConfig / c.config.Global.
			plan.crashBehaviorChanged = false
			if commitErr := c.commitGlobalUpdate(plan, nil); commitErr != nil {
				log.WithError(commitErr).Warn("[update-global] failed to commit global state after partial subscription swap")
			}
		}
		return nil, subRes, err
	}
	plan.crashBehaviorChanged = false
	if err := c.commitGlobalUpdate(plan, nil); err != nil {
		return nil, subRes, err
	}
	return newGlobal, subRes, nil
}

// UpdateRouting re-reads the routing section from the config file and applies
// new rules in-place without closing dialers or disrupting established
// connections. Only the routing layer is swapped; BPF objects, dialers and DNS
// state are preserved.
func (c *ControlPlane) UpdateRouting() error {
	c.muUpdateRouting.Lock()
	defer c.muUpdateRouting.Unlock()
	if c.closed.Load() {
		return context.Canceled
	}

	log.Warnln("[update-routing] Starting routing update...")
	routingCfg, err := c.reparseRoutingSection()
	if err != nil {
		return fmt.Errorf("re-reading routing config failed: %w", err)
	}
	cand, err := c.buildRoutingCandidate(routingCfg, c.buildOutboundName2Id())
	if err != nil {
		return err
	}
	return c.applyRoutingCandidate(cand)
}

// applyPreparedRoutingUpdate applies a routing candidate whose userspace
// matcher was already built and validated by the update-sub topology path.
func (c *ControlPlane) applyPreparedRoutingUpdate(cand *routingUpdateCandidate) error {
	c.muUpdateRouting.Lock()
	defer c.muUpdateRouting.Unlock()
	if c.closed.Load() {
		return context.Canceled
	}

	log.Warnln("[update-routing] Starting routing update...")
	return c.applyRoutingCandidate(cand)
}

// routingUpdateCandidate is a fully built userspace routing matcher. The
// validation pass constructs it without touching kernel maps; applying it only
// writes the kernel maps and swaps the matcher.
type routingUpdateCandidate struct {
	cfg     *config.Routing
	rules   []*config_parser.RoutingRule
	builder *RoutingMatcherBuilder
	matcher *RoutingMatcher
}

func (cand *routingUpdateCandidate) release() {
	if cand != nil && cand.matcher != nil {
		cand.matcher.Release()
		cand.matcher = nil
	}
}

func (c *ControlPlane) buildRoutingCandidate(routingCfg *config.Routing, outboundName2Id map[string]uint8) (*routingUpdateCandidate, error) {
	// Apply rules optimizers (same pipeline as full reload).
	rules, err := routing.ApplyRulesOptimizers(routingCfg.Rules,
		&routing.AliasOptimizer{},
		&routing.DatReaderOptimizer{LocationFinder: assets.NewLocationFinder([]string{filepath.Dir(c.cfgFile)})},
		&routing.MergeAndSortRulesOptimizer{},
		&routing.DeduplicateParamsOptimizer{},
	)
	if err != nil {
		return nil, fmt.Errorf("ApplyRulesOptimizers: %w", err)
	}

	// Build userspace matcher (no kernel side effects).
	builder, err := NewRoutingMatcherBuilder(rules, outboundName2Id, c.core.bpf, routingCfg.Fallback, c.core.ifmgr)
	if err != nil {
		return nil, fmt.Errorf("NewRoutingMatcherBuilder: %w", err)
	}
	matcher, err := builder.BuildUserspace()
	if err != nil {
		return nil, fmt.Errorf("BuildUserspace: %w", err)
	}
	return &routingUpdateCandidate{
		cfg:     routingCfg,
		rules:   rules,
		builder: builder,
		matcher: matcher,
	}, nil
}

// clearRoutingCaches drops the ephemeral caches derived from the routing
// tables. dnsRoutingResultCache holds the datapath bpfRoutingResult per DNS
// client IP; its Must flag gates whether the DNS module handles a query, so a
// routing update must not keep handing the old verdicts to new queries.
// Also evict LAN UDP DNS wildcard entries (sport=0, dport=53) from
// routing_tuples_map so active LAN clients pick up new DNS routing rules
// immediately instead of keeping the old verdict pinned indefinitely.
func (c *ControlPlane) clearRoutingCaches() {
	if old := c.dnsRouteCache.Swap(common.NewTimeWheelCache[dnsRouteCacheKey, consts.OutboundIndex](1*time.Hour, 5*time.Second, nil)); old != nil {
		_ = old.Close()
	}
	if old := c.dnsRoutingResultCache.Swap(common.NewTimeWheelCache[dnsRoutingResultCacheKey, *bpfRoutingResult](1*time.Hour, 5*time.Second, nil)); old != nil {
		_ = old.Close()
	}
	if c.core == nil || c.core.bpf == nil || c.core.bpf.RoutingTuplesMap == nil {
		return
	}
	dnsPort := common.Htons(53)
	var stale []bpfTuplesKey
	var key bpfTuplesKey
	var val bpfRoutingResult
	iter := c.core.bpf.RoutingTuplesMap.Iterate()
	for iter.Next(&key, &val) {
		if key.L4proto == unix.IPPROTO_UDP && key.Sport == 0 && key.Dport == dnsPort {
			stale = append(stale, key)
		}
	}
	for i := range stale {
		_ = c.core.bpf.RoutingTuplesMap.Delete(&stale[i])
	}
}

func (c *ControlPlane) applyRoutingCandidate(cand *routingUpdateCandidate) error {
	// Build kernel space — populates the inactive epoch slot in LpmArrayMap,
	// RoutingMap, and RoutingMetaMap, then atomically flips
	// ActiveRoutingEpochMap[0]. Existing routing_tuples_map entries are
	// untouched so established flows continue with their cached decisions.
	if err := cand.builder.BuildKernspace(); err != nil {
		cand.release()
		return fmt.Errorf("BuildKernspace: %w", err)
	}
	c.markRetiredOutboundsRoutingCommitted(cand.builder.rules)

	// Update domainBitLength under domainStateMu only after BuildKernspace
	// succeeds so a failed build never corrupts the active rule set's sizing.
	c.core.setDomainBitLength(cand.builder.DomainBitLength())

	// Atomic swap of userspace routing matcher, together with the rule texts
	// the explain endpoint reports for it.
	newMatcher := cand.matcher
	newMatcher.SetCleanup(cand.builder.TakeIfnameCleanup())
	oldRoutingMatcher := c.routingMatcher.Swap(newMatcher)
	cand.matcher = nil
	c.publishRoutingSnapshot(cand.rules, cand.cfg.Fallback)
	if oldRoutingMatcher != nil {
		oldRoutingMatcher.Release()
	}

	// Replay DNS domain bitmaps through the new matcher under muUpdateDns so a
	// concurrent UpdateDns cannot swap and transfer an empty coreIpDomainCache
	// mid-replay (lock order: muUpdateSub -> muUpdateRouting -> muUpdateDns).
	// Also re-register already-resolved DNS upstream hostnames, which are not
	// stored in commonDnsCache and would otherwise lose domain_routing_map
	// entries across routing updates.
	c.muUpdateDns.Lock()
	if dc := c.dnsController.Load(); dc != nil {
		dc.ReplayDomainBitmaps(func(fqdn string, bitmap []uint32) {
			newMatcher.domainMatcher.MatchDomainBitmapInplace(fqdn, bitmap)
		})
		dc.ForEachResolvedUpstream(func(up *dns.Upstream) {
			c.cacheDnsUpstream(up)
		})
	}
	c.muUpdateDns.Unlock()

	// Clear routing-dependent ephemeral caches.
	c.clearRoutingCaches()

	c.appliedRoutingConfig = cand.cfg
	log.Warnln("[update-routing] Routing update completed successfully")
	runtime.GC()
	return nil
}

func (c *ControlPlane) AbortConnections() (err error) {
	_, err = c.inConnections.abortAllWithRST()
	return err
}

// Close tears the planedown. It is idempotent: a plane is closed either by a
// reload (the old plane) or by process shutdown (the current one), and calling
// it twice used to panic inside the BPF map janitor's Stop (close of a closed
// channel) while also re-running every defer func.
func (c *ControlPlane) Close() (err error) {
	c.closeOnce.Do(func() {
		c.closeErr = c.close(false)
	})
	return c.closeErr
}

// CloseUserspaceOnly releases userspace resources and connection state but
// leaves the eBPF programs, TC hooks and maps attached. It is used by a
// deliberate die when the configured crash policy must keep handling traffic
// after the process exits.
func (c *ControlPlane) CloseUserspaceOnly() (err error) {
	c.closeOnce.Do(func() {
		c.closeErr = c.close(true)
	})
	return c.closeErr
}

func (c *ControlPlane) close(keepDatapath bool) (err error) {
	// Mark closed, stop the BPF map janitor (before cancelling c.ctx / closing
	// BPF maps), and cancel c.ctx BEFORE stopping autoUpdateSubscriptions and
	// draining muUpdateSub. Cancelling c.ctx first ensures any in-flight manual
	// UpdateSubscriptions holding muUpdateSub aborts its HTTP fetch promptly
	// instead of blocking StopAutoUpdateSubscriptions.
	c.closed.Store(true)
	c.bpfMapJanitor.Stop()
	if c.cancel != nil {
		c.cancel()
	}
	c.StopAutoUpdateSubscriptions()
	// Drain all hot-update paths in strict lock order
	// (muUpdateGlobal -> muUpdateSub -> muUpdateRouting -> muUpdateDns) before
	// tearing down shared caches, matchers, dialers, and BPF maps.
	c.muUpdateGlobal.Lock()
	defer c.muUpdateGlobal.Unlock()
	c.muUpdateSub.Lock()
	defer c.muUpdateSub.Unlock()
	c.muUpdateRouting.Lock()
	defer c.muUpdateRouting.Unlock()
	c.muUpdateDns.Lock()
	defer c.muUpdateDns.Unlock()

	if rc := c.dnsRouteCache.Swap(nil); rc != nil {
		rc.Close()
	}
	if rc := c.dnsRoutingResultCache.Swap(nil); rc != nil {
		rc.Close()
	}
	if tl := c.trafficLogger.Swap(nil); tl != nil {
		tl.Close()
	}
	if rm := c.routingMatcher.Swap(nil); rm != nil {
		rm.Release()
	}

	// Fence Serve() registrations atomically with close(): mark loopsClosed,
	// unhook datapathEventSink, and take ownership of deferFuncs under loopMu
	// so concurrent Serve() startup cannot race on deferFuncs or re-register
	// a dead sink after close().
	c.loopMu.Lock()
	c.loopsClosed = true
	clearDatapathEventSink(c)
	listener := c.listener
	c.listener = nil
	deferFuncs := c.deferFuncs
	c.deferFuncs = nil
	c.loopMu.Unlock()

	// Invoke defer funcs in reverse order.
	for _, v := range slices.Backward(deferFuncs) {
		if e := v(); e != nil {
			// Combine errors.
			if err != nil {
				err = common.Errf("%w; %v", err, e)
			} else {
				err = e
			}
		}
	}
	// Wait for all TCP accept/UDP read loops and the metrics janitor to exit
	// after deferFuncs/cancel, so a reloaded successor plane does not race with
	// zombie loops or a janitor holding the old DNS controller.
	c.loopWg.Wait()
	c.metricsJanitorWg.Wait()
	// On real shutdown / binary restart / dae die (!reloading), close the
	// listener (so backlog connections receive RST) and reset every accepted
	// inbound TCP connection with SO_LINGER(0) while TC hooks / redirect_track
	// are still active and before dialer teardown closes lConn with a plain FIN.
	// On SIGUSR1/SIGUSR2 reload (reloading == true), preserve the listener and
	// leave pre-relay connections alone unless the caller explicitly passed
	// --abort (which calls AbortConnections() beforehand).
	reloading := c.core != nil && c.core.isBpfEjected()
	listenerClosed := false
	abortedConns := 0
	var abortedAt time.Time
	if !reloading {
		if listener != nil {
			if e := listener.closeIgnoreErrClosed(); e != nil {
				if err != nil {
					err = common.Errf("%w; %v", err, e)
				} else {
					err = e
				}
			}
			listenerClosed = true
		}
		var abortErr error
		abortedConns, abortErr = c.inConnections.abortAllWithRST()
		if abortErr != nil {
			if err != nil {
				err = common.Errf("%w; %v", err, abortErr)
			} else {
				err = abortErr
			}
		}
		abortedAt = time.Now()
	}
	table := c.outboundTable()
	for _, g := range table.groups {
		if g == nil {
			continue
		}
		if e := g.Close(); e != nil {
			if err != nil {
				err = common.Errf("%w; %v", err, e)
			} else {
				err = e
			}
		}
	}
	for _, d := range table.liveDialers() {
		if e := d.Close(); e != nil {
			if err != nil {
				err = common.Errf("%w; %v", err, e)
			} else {
				err = e
			}
		}
	}
	c.retiredDialers.Range(func(key, value any) bool {
		if d, ok := key.(*dialer.Dialer); ok {
			if e := d.Close(); e != nil {
				if err != nil {
					err = common.Errf("%w; %v", err, e)
				} else {
					err = e
				}
			}
		}
		return true
	})
	if !keepDatapath && c.core != nil {
		if !reloading && (abortedConns > 0 || listenerClosed) {
			if remain := tcpResetDrainDelay - time.Since(abortedAt); remain > 0 {
				time.Sleep(remain)
			}
		}
		if e := c.core.Close(); e != nil {
			if err != nil {
				err = common.Errf("%w; %v", err, e)
			} else {
				err = e
			}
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

// filterLineTexts renders each `filter:` line of a config group in a canonical,
// quote-free form. The control API compares it with the text currently in the file
// before writing a priority back, so an edit that moved or changed the line cannot
// make the annotation land on a different dialer.
func filterLineTexts(g config.Group) []string {
	out := make([]string, len(g.Filter))
	for i, fn := range g.Filter {
		parts := make([]string, 0, len(fn))
		for _, f := range fn {
			// quoteVal keeps values with spaces intact; NormalizeFilterLine on the
			// API side strips the quotes back off on both sides.
			parts = append(parts, f.MarshalString(false, true, true))
		}
		out[i] = strings.Join(parts, " && ")
	}
	return out
}

// FilterLineText reports the canonical text of the filter line that owns a line
// index in a group, and whether the group's filter lines are known.
func (c *ControlPlane) FilterLineText(outboundName string, line int) (string, bool) {
	byName := c.filterLines.Load()
	if byName == nil {
		return "", false
	}
	lines, ok := (*byName)[outboundName]
	if !ok || line < 0 || line >= len(lines) {
		return "", false
	}
	return lines[line], true
}

// UnsupportedGlobalChanges returns the global fields that cannot be applied by
// UpdateGlobal and therefore require a full ControlPlane reload.
func UnsupportedGlobalChanges(old, new *config.Global) []string {
	return unsupportedGlobalChanges(old, new)
}

// AppliedDynamicSections returns the group/node/subscription sections last
// applied by UpdateSubscriptions.
func (c *ControlPlane) AppliedDynamicSections() ([]config.Group, []config.KeyableString, []config.KeyableString) {
	c.muUpdateSub.Lock()
	defer c.muUpdateSub.Unlock()
	if c.config == nil {
		return nil, nil, nil
	}
	return c.config.Group, c.config.Node, c.config.Sub
}

// AppliedDnsConfig returns the DNS config last installed by a hot update, or
// nil when no DNS hot update has run yet.
func (c *ControlPlane) AppliedDnsConfig() *config.Dns {
	c.muUpdateDns.Lock()
	defer c.muUpdateDns.Unlock()
	return c.appliedDnsConfig
}

// AppliedRoutingConfig returns the routing config last installed by a hot
// update, or nil when no routing hot update has run yet.
func (c *ControlPlane) AppliedRoutingConfig() *config.Routing {
	c.muUpdateRouting.Lock()
	defer c.muUpdateRouting.Unlock()
	return c.appliedRoutingConfig
}
