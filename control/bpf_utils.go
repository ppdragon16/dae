/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/features"
	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	internal "github.com/daeuniverse/dae/pkg/ebpf_internal"
	log "github.com/daeuniverse/dae/pkg/logger"
)

type _bpfLpmKey struct {
	PrefixLen uint32
	Data      [4]uint32
}

type _bpfPortRange struct {
	PortStart uint16
	PortEnd   uint16
}

// bpfState keeps reload-persistent process metadata with the shared BPF
// objects. During reload, cleanup ownership is released by the old core and
// acquired later by the successor while this state remains alive.
type bpfState struct {
	*bpfObjects

	// routingBuildMu serializes BuildKernspace epoch selection, inactive-slot
	// population, publish, and superseded-slot drain. Released before
	// RegisterHandle so it never nests with ifmgr.mu.
	// Lock order: muUpdateRouting -> routingBuildMu -> routingMapMu.
	routingBuildMu sync.Mutex

	// Double-buffered routing epoch state (guarded by routingBuildMu; active
	// slot transitions also hold routingMapMu). BuildKernspace populates the
	// inactive slot (active ^ 1) in lpm_array_map, routing_map, and
	// routing_meta_map before atomically flipping active_routing_epoch_map[0],
	// marks the superseded slot in slotNeedsGrace even when it has 0 LPM tries,
	// and drains/resets it after an RCU grace period.
	routingSlotInitialized bool
	activeRoutingSlot      uint32
	slotNeedsGrace         [consts.RoutingEpochSlots]bool
	slotLpmTrieCount       [consts.RoutingEpochSlots]uint32

	// routingMapMu serializes ActiveRoutingEpochMap flips and routingGen bumps
	// against live ifname netlink callbacks so a superseded callback can never
	// overwrite a newly published slot mid-reload.
	// Lock order: ifmgr.mu -> routingMapMu.
	routingMapMu sync.Mutex

	// routingGen is incremented after each BuildKernspace commits RoutingMap so
	// stale ifname callbacks from a superseded routing table become instant
	// no-ops even before their unregister handles run, without invalidating
	// live callbacks if a reload fails before committing.
	routingGen atomic.Uint64

	// waitGracePeriodFn is an optional test seam over WaitGracePeriod.
	waitGracePeriodFn func() error
}

// WaitGracePeriod triggers a synchronous kernel RCU grace period so every
// BPF program invocation that observed pre-update map state has finished
// before the caller reclaims or overwrites backing map slots.
//
// Linux's BPF_MAP_UPDATE_ELEM on BPF_MAP_TYPE_ARRAY_OF_MAPS invokes
// maybe_wait_bpf_programs() (synchronize_rcu) even when overwriting slot 0
// with the same inner map FD.
func (s *bpfState) WaitGracePeriod() error {
	if s == nil {
		return nil
	}
	if s.waitGracePeriodFn != nil {
		return s.waitGracePeriodFn()
	}
	if s.bpfObjects == nil || s.RetireGraceRoot == nil || s.RetireGraceInner == nil {
		return nil
	}
	return s.RetireGraceRoot.Update(uint32(0), s.RetireGraceInner, ebpf.UpdateAny)
}

func (s *bpfState) nextRoutingEpochSlot() (nextSlot, prevSlot uint32, hasPrev bool) {
	if !s.routingSlotInitialized {
		return 0, 0, false
	}
	prev := s.activeRoutingSlot & 1
	return prev ^ 1, prev, true
}

func (s *bpfState) drainAndClearEpochSlot(slot uint32, resetSlot func(mapKey uint32) error) error {
	slot &= 1
	needsGrace := s.slotNeedsGrace[slot]
	count := s.slotLpmTrieCount[slot]
	if !needsGrace && count == 0 {
		return nil
	}
	if needsGrace {
		if err := s.WaitGracePeriod(); err != nil {
			return fmt.Errorf("wait BPF grace period: %w", err)
		}
		s.slotNeedsGrace[slot] = false
	}
	for i := uint32(0); i < count; i++ {
		mapKey := slot*consts.MaxMatchSetLen + i
		if err := resetSlot(mapKey); err != nil {
			return fmt.Errorf("reset stale LPM slot %d (epoch %d index %d): %w", mapKey, slot, i, err)
		}
	}
	s.slotLpmTrieCount[slot] = 0
	return nil
}

func (r _bpfPortRange) Encode() (b [16]byte) {
	binary.NativeEndian.PutUint16(b[:2], r.PortStart)
	binary.NativeEndian.PutUint16(b[2:], r.PortEnd)
	return b
}

func ParsePortRange(b []byte) (portStart, portEnd uint16) {
	portStart = binary.NativeEndian.Uint16(b[:2])
	portEnd = binary.NativeEndian.Uint16(b[2:])
	return portStart, portEnd
}

func (o *bpfObjects) newLpmMap(keys []_bpfLpmKey, values []uint32) (m *ebpf.Map, err error) {
	m, err = ebpf.NewMap(&ebpf.MapSpec{
		Type:       ebpf.LPMTrie,
		Flags:      o.UnusedLpmType.Flags(),
		MaxEntries: o.UnusedLpmType.MaxEntries(),
		KeySize:    o.UnusedLpmType.KeySize(),
		ValueSize:  o.UnusedLpmType.ValueSize(),
	})
	if err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return m, nil
	}
	if _, err = BpfMapBatchUpdate(m, keys, values, &ebpf.BatchOptions{
		ElemFlags: uint64(ebpf.UpdateAny),
	}); err != nil {
		_ = m.Close()
		return nil, err
	}
	return m, nil
}

func cidrToBpfLpmKey(prefix netip.Prefix) _bpfLpmKey {
	bits := prefix.Bits()
	if prefix.Addr().Is4() {
		bits += 96
	}
	ip := prefix.Addr().As16()
	return _bpfLpmKey{
		PrefixLen: uint32(bits),
		Data:      common.Ipv6ByteSliceToUint32Array(ip[:]),
	}
}

var (
	CheckBatchUpdateFeatureOnce sync.Once
	SimulateBatchUpdate         bool
	SimulateBatchUpdateLpmTrie  bool

	bpfRoutingResultPool = sync.Pool{
		New: func() any {
			return &bpfRoutingResult{}
		},
	}
)

func ObtainBpfRoutingResult() *bpfRoutingResult {
	r := bpfRoutingResultPool.Get()
	return r.(*bpfRoutingResult)
}

func RecycleBpfRoutingResult(r *bpfRoutingResult) {
	bpfRoutingResultPool.Put(r)
}

func ensureBatchUpdateFeatureDetected() {
	CheckBatchUpdateFeatureOnce.Do(func() {
		version, e := internal.KernelVersion()
		if e != nil {
			SimulateBatchUpdate = true
			SimulateBatchUpdateLpmTrie = true
			return
		}
		if version.Less(consts.UserspaceBatchUpdateFeatureVersion) {
			SimulateBatchUpdate = true
		}
		if version.Less(consts.UserspaceBatchUpdateLpmTrieFeatureVersion) {
			SimulateBatchUpdateLpmTrie = true
		}
	})
}

func BpfMapBatchUpdate[K, V any](m *ebpf.Map, keys []K, values []V, opts *ebpf.BatchOptions) (n int, err error) {
	ensureBatchUpdateFeatureDetected()

	simulate := SimulateBatchUpdate
	if m.Type() == ebpf.LPMTrie {
		simulate = SimulateBatchUpdateLpmTrie
	}

	if !simulate {
		// Genuine BpfMapBatchUpdate
		return m.BatchUpdate(keys, values, opts)
	}

	if len(values) != len(keys) {
		return 0, fmt.Errorf("keys and values must have same length")
	}
	var elemFlags ebpf.MapUpdateFlags
	if opts != nil {
		elemFlags = ebpf.MapUpdateFlags(opts.ElemFlags)
	}
	for i := range keys {
		if err = m.Update(&keys[i], &values[i], elemFlags); err != nil {
			return i, err
		}
	}
	return len(keys), nil
}

// BpfMapBatchDelete deletes keys and ignores ErrKeyNotExist.
// Uses kernel batch delete API when available (5.6+), otherwise falls back to loop.
func BpfMapBatchDelete[K any](m *ebpf.Map, keys []K) (n int, err error) {
	ensureBatchUpdateFeatureDetected()
	if !SimulateBatchUpdate {
		n, err = m.BatchDelete(keys, &ebpf.BatchOptions{})
		if err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return n, fmt.Errorf("batch delete map %s: %w", m.String(), err)
		}
		return n, nil
	}

	for i := range keys {
		if err = m.Delete(&keys[i]); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return i, fmt.Errorf("batch delete map %s at index %d: %w", m.String(), i, err)
		}
	}
	return len(keys), nil
}

var (
	// A successful cgroup2 probe is cached for the lifetime of the process:
	// the cgroup2 mount point does not move under a running dae, and
	// rescanning /proc/mounts on every reload or multiple setups is waste.
	// A failed scan is deliberately NOT cached — the probe used to run under
	// sync.OnceValues, which froze a transient failure (EMFILE, or a container
	// that mounts cgroup2 slightly after dae starts) into "cgroup2 is not
	// enabled" until restart, so pname routing could never recover.
	// (Port of kdae 79cb5c07 and 2e0b3ffc.)
	detectCgroupPathMu    sync.Mutex
	detectCgroupPathValue string
	detectCgroupPathFound bool

	// scanCgroupPathFn is the test seam over the real /proc/mounts scan.
	scanCgroupPathFn = scanCgroupPath
)

// detectCgroupPath returns the first-found mount point of type cgroup2
// and stores it in the cgroupPath global variable.
// Copied from https://github.com/cilium/ebpf/blob/v0.10.0/examples/cgroup_skb/main.go
func detectCgroupPath() (string, error) {
	detectCgroupPathMu.Lock()
	defer detectCgroupPathMu.Unlock()
	if detectCgroupPathFound {
		return detectCgroupPathValue, nil
	}
	path, err := scanCgroupPathFn()
	if err != nil {
		return "", err
	}
	detectCgroupPathValue, detectCgroupPathFound = path, true
	return path, nil
}

func scanCgroupPath() (string, error) {
	f, err := os.Open("/proc/mounts")
	if err != nil {
		return "", err
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		// example fields: cgroup2 /sys/fs/cgroup/unified cgroup2 rw,nosuid,nodev,noexec,relatime 0 0
		fields := strings.Split(scanner.Text(), " ")
		if len(fields) >= 3 && fields[2] == "cgroup2" {
			return fields[1], nil
		}
	}
	if err := scanner.Err(); err != nil {
		return "", err
	}

	return "", errors.New("cgroup2 not mounted")
}

type loadBpfOptions struct {
	PinPath         string
	TproxyReuseport uint8
	// SoMarkFromDae is the SO_MARK dae sets on its own sockets (config
	// global.so_mark_from_dae). It is rewritten into the eBPF program's
	// PARAM.dae_socket_mark so pid_is_control_plane() can recognise dae's own
	// traffic on the WAN egress hook and leave it alone. Without it, dae's own
	// packets (e.g. an outbound tunnel's UDP packets) can be routed back into
	// the proxy, which feeds the tunnel into itself.
	SoMarkFromDae     uint32
	CollectionOptions *ebpf.CollectionOptions
	KernelVersion     *internal.Version
}

// daeParamConstant mirrors the layout of PARAM in control/kern/tproxy.c field
// for field; loadBpfObjectsWithConstants rewrites it into the spec before load.
// A named type (rather than an anonymous struct at the call site) so the
// constant can be built and asserted on without loading eBPF.
type daeParamConstant struct {
	controlPlanePid      uint32
	dae0Ifindex          uint32
	dae0peerMac          [6]byte
	paddingAfterMac      [2]byte
	useRedirectPeer      uint8
	hasBpfGetCurrentTask uint8
	tproxyReuseport      uint8
	padding2             uint8
	daeSocketMark        uint32
	daensNetnsCookie     uint64
}

// bpfDaeParamEnv carries the values fullLoadBpfObjects reads from its
// environment (interfaces, kernel features) into PARAM.
type bpfDaeParamEnv struct {
	ControlPlanePid      uint32
	Dae0Ifindex          uint32
	Dae0PeerMac          [6]byte
	UseRedirectPeer      uint8
	HasBpfGetCurrentTask uint8
	TproxyReuseport      uint8
	DaensNetnsCookie     uint64
}

// bpfConstants builds the constants rewritten into the eBPF spec at load time.
func bpfConstants(env bpfDaeParamEnv, daeSocketMark uint32) map[string]any {
	return map[string]any{
		"PARAM": daeParamConstant{
			controlPlanePid:      env.ControlPlanePid,
			dae0Ifindex:          env.Dae0Ifindex,
			dae0peerMac:          env.Dae0PeerMac,
			paddingAfterMac:      [2]byte{},
			useRedirectPeer:      env.UseRedirectPeer,
			hasBpfGetCurrentTask: env.HasBpfGetCurrentTask,
			tproxyReuseport:      env.TproxyReuseport,
			padding2:             0,
			daeSocketMark:        daeSocketMark,
			daensNetnsCookie:     env.DaensNetnsCookie,
		},
	}
}

func loadBpfObjectsWithConstants(obj any, opts *ebpf.CollectionOptions, constants map[string]any) error {
	spec, err := loadBpf()
	if err != nil {
		return err
	}
	if err := internal.RewriteConstants(spec, constants); err != nil {
		return err
	}
	return spec.LoadAndAssign(obj, opts)
}

func fullLoadBpfObjects(
	bpf *bpfObjects,
	opts *loadBpfOptions,
) (err error) {
	const maxMapIncompatibleRetries = 32
	retries := 0
retryLoadBpf:
	hasBpfGetCurrentTask := uint8(0)
	if err := features.HaveProgramHelper(ebpf.CGroupSockAddr, asm.FnGetCurrentTask); err == nil {
		hasBpfGetCurrentTask = 1
		log.Debugf("bpf_get_current_task is supported")
	} else {
		log.Warnf("Kernel does not support bpf_get_current_task helper: %v; process names may be truncated or less accurate (degraded to bpf_get_current_comm)", err)
	}
	constants := bpfConstants(bpfDaeParamEnv{
		ControlPlanePid: uint32(os.Getpid()),
		Dae0Ifindex:     uint32(GetDaeNetns().Dae0().Attrs().Index),
		Dae0PeerMac:     [6]byte(GetDaeNetns().Dae0Peer().Attrs().HardwareAddr),
		UseRedirectPeer: func() uint8 {
			if opts.KernelVersion != nil && !opts.KernelVersion.Less(consts.RedirectPeerFeatureVersion) {
				return 1
			}
			return 0
		}(),
		HasBpfGetCurrentTask: hasBpfGetCurrentTask,
		TproxyReuseport:      opts.TproxyReuseport,
		DaensNetnsCookie:     GetDaeNetns().NetnsCookie(),
	}, opts.SoMarkFromDae)
	if err = loadBpfObjectsWithConstants(bpf, opts.CollectionOptions, constants); err != nil {
		if errors.Is(err, ebpf.ErrMapIncompatible) {
			// Map property is incompatible. Remove the old map and try again.
			prefix := "use pinned map "
			_, after, ok := strings.Cut(err.Error(), prefix)
			if !ok {
				return fmt.Errorf("loading objects: bad format: %w", err)
			}
			mapName, _, _ := strings.Cut(after, ":")
			if rmErr := os.Remove(filepath.Join(opts.PinPath, mapName)); rmErr != nil && !os.IsNotExist(rmErr) {
				return fmt.Errorf("removing incompatible pinned map %q: %w", mapName, rmErr)
			}
			retries++
			if retries > maxMapIncompatibleRetries {
				return fmt.Errorf("exceeded %d retries removing incompatible pinned maps: %w", maxMapIncompatibleRetries, err)
			}
			log.Infof("Incompatible new map format with existing map %v detected; removed the old one.", mapName)
			goto retryLoadBpf
		}
		// Get detailed log from *ebpf.VerifierError
		if log.IsLevelEnabled(log.FatalLevel) {
			var ve *ebpf.VerifierError
			if errors.As(err, &ve) && len(ve.Log) > 0 {
				log.Fatalln(strings.Join(ve.Log, "\n"))
			}
		}
		if strings.Contains(err.Error(), "no BTF found for kernel version") {
			err = fmt.Errorf("%w: you should re-compile linux kernel with BTF configurations; see docs for more information", err)
		} else if strings.Contains(err.Error(), "unknown func bpf_trace_printk") {
			err = fmt.Errorf(`%w: please try to compile dae without bpf_printk"`, err)
		} else if strings.Contains(err.Error(), "unknown func bpf_probe_read") {
			err = fmt.Errorf(`%w: please re-compile linux kernel with CONFIG_BPF_EVENTS=y and CONFIG_KPROBE_EVENTS=y"`, err)
		}
		return err
	}

	postInitOk := false
	defer func() {
		if !postInitOk {
			_ = bpf.Close()
		}
	}()

	// Initialize the runtime-updatable dae0 ifindex map.
	// PARAM.dae0_ifindex (rodata) is frozen at load time; this ARRAY map
	// allows userspace to hot-update the ifindex if the kernel recreates dae0.
	if bpf.DaeIfindexMap != nil {
		ifidx := uint32(GetDaeNetns().Dae0().Attrs().Index)
		if err = bpf.DaeIfindexMap.Update(uint32(0), ifidx, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("init dae_ifindex_map: %w", err)
		}
	}
	if bpf.RetireGraceRoot != nil && bpf.RetireGraceInner != nil {
		if err = bpf.RetireGraceRoot.Update(uint32(0), bpf.RetireGraceInner, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("init retire_grace_root: %w", err)
		}
	}

	postInitOk = true
	return nil
}
