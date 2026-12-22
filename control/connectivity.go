/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"github.com/cilium/ebpf"
	"github.com/daeuniverse/dae/common"
	log "github.com/sirupsen/logrus"
)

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
	return c.bpf.OutboundConnectivityMap.Update(bpfOutboundConnectivityQuery{
		Outbound:  outbound,
		L4proto:   networkType.L4Proto.ToL4Proto(),
		Ipversion: networkType.IpVersion.ToIpVersion(),
	}, value, ebpf.UpdateAny)
}

func (c *controlPlaneCore) updateOutboundConnectivity(outbound uint8, alive bool, networkType *common.NetworkType, runtime *runtimeConfigStore) error {
	return c.updateOutboundConnectivityWithGuard(outbound, alive, networkType, runtime, nil)
}

func (c *controlPlaneCore) updateOutboundConnectivityWithGuard(outbound uint8, alive bool, networkType *common.NetworkType, runtime *runtimeConfigStore, isStale func() bool) error {
	if (c.closed != nil && c.closed.Err() != nil) || (isStale != nil && isStale()) {
		return nil
	}
	c.connectivityMu.Lock()
	defer c.connectivityMu.Unlock()
	if (c.closed != nil && c.closed.Err() != nil) || c.isOutboundRedirected(outbound) || (isStale != nil && isStale()) {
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
