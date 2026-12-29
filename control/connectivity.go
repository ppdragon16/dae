/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"github.com/cilium/ebpf"
	"github.com/daeuniverse/dae/common"
	log "github.com/daeuniverse/dae/pkg/logger"
	"golang.org/x/sys/unix"
)

// outboundConnectivityKey encodes (outbound, l4proto, ipversion) into the
// 1024-entry BPF_MAP_TYPE_ARRAY index used by outbound_connectivity_map.
// Must match outbound_connectivity_key() in control/kern/tproxy.c.
func outboundConnectivityKey(outbound uint8, networkType *common.NetworkType) uint32 {
	var udpBit, ipv6Bit uint32
	if networkType.L4Proto.ToL4Proto() == unix.IPPROTO_UDP {
		udpBit = 1
	}
	if networkType.IpVersion.ToIpVersion() == 6 {
		ipv6Bit = 1
	}
	return (uint32(outbound) << 2) | (udpBit << 1) | ipv6Bit
}

func (c *controlPlaneCore) isOutboundRedirected(outbound uint8) bool {
	if tbl := c.outboundRedirectsSnap.Load(); tbl != nil {
		return tbl[outbound] >= 0
	}
	return false
}

func (c *controlPlaneCore) writeOutboundConnectivityEntryLocked(outbound uint8, networkType *common.NetworkType, value uint32) error {
	if c.connectivityWriter != nil {
		return c.connectivityWriter(outbound, networkType, value)
	}
	if c.bpf == nil || c.bpf.OutboundConnectivityMap == nil {
		return nil
	}
	// Stored array value is offset by +1 so kernel zero-initialization (0)
	// preserves the unset fallback (1 = direct) in check_connectivity_map.
	return c.bpf.OutboundConnectivityMap.Update(
		outboundConnectivityKey(outbound, networkType),
		value+1,
		ebpf.UpdateAny,
	)
}

func (c *controlPlaneCore) updateOutboundConnectivity(outbound uint8, alive bool, networkType *common.NetworkType, runtime *runtimeConfigStore) error {
	return c.updateOutboundConnectivityWithGuard(outbound, alive, networkType, runtime, nil)
}

func (c *controlPlaneCore) updateOutboundConnectivityWithGuard(outbound uint8, alive bool, networkType *common.NetworkType, runtime *runtimeConfigStore, isStale func() bool) error {
	if (c.closed != nil && c.closed.Err() != nil) || c.connectivitySuppressed.Load() || (isStale != nil && isStale()) {
		return nil
	}
	c.connectivityMu.Lock()
	defer c.connectivityMu.Unlock()
	if (c.closed != nil && c.closed.Err() != nil) || c.connectivitySuppressed.Load() || c.isOutboundRedirected(outbound) || (isStale != nil && isStale()) {
		return nil
	}

	// 0: go control plane
	// 1: direct
	// 2: block
	value := uint32(0)
	if runtime != nil {
		if rt := runtime.load(); rt != nil && !alive && !rt.noConnectivityTrySniff {
			value = uint32(rt.noConnectivityOutbound) + 1
		}
	}

	return c.writeOutboundConnectivityEntryLocked(outbound, networkType, value)
}

func (c *controlPlaneCore) clearUnusedOutboundConnectivity(numOutbounds int) error {
	if c == nil || c.bpf == nil || c.bpf.OutboundConnectivityMap == nil {
		return nil
	}
	if numOutbounds < 0 {
		numOutbounds = 0
	}
	c.connectivityMu.Lock()
	defer c.connectivityMu.Unlock()
	if c.closed != nil && c.closed.Err() != nil {
		return nil
	}
	var firstErr error
	for id := numOutbounds; id < 256; id++ {
		for i := range 4 {
			key := outboundConnectivityKey(uint8(id), common.IndexToNetworkType(i))
			if err := c.bpf.OutboundConnectivityMap.Update(key, uint32(0), ebpf.UpdateAny); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

func (c *controlPlaneCore) outboundAliveChangeCallback(outbound uint8, outboundName string, runtime *runtimeConfigStore) func(alive bool, networkType *common.NetworkType) {
	return c.outboundAliveChangeCallbackWithGuard(outbound, outboundName, runtime, nil)
}

func (c *controlPlaneCore) outboundAliveChangeCallbackWithGuard(outbound uint8, outboundName string, runtime *runtimeConfigStore, isStale func() bool) func(alive bool, networkType *common.NetworkType) {
	return func(alive bool, networkType *common.NetworkType) {
		if (c.closed != nil && c.closed.Err() != nil) || (isStale != nil && isStale()) {
			return
		}
		if log.IsLevelEnabled(log.DebugLevel) {
			strAlive := "NOT ALIVE"
			if alive {
				strAlive = "ALIVE"
			}
			log.WithFields(log.Fields{
				"outboundId": outbound,
			}).Debugf("Outbound <%v> %v -> %v, notify the kernel program.", outboundName, networkType.String(), strAlive)
		}

		if err := c.updateOutboundConnectivityWithGuard(outbound, alive, networkType, runtime, isStale); err != nil {
			log.WithFields(log.Fields{
				"alive":    alive,
				"network":  networkType.String(),
				"outbound": outboundName,
			}).Warnf("Failed to notify the kernel program: %v", err)
		}
	}
}
