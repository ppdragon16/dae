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

func (c *controlPlaneCore) outboundAliveChangeCallback(outbound uint8, outboundName string, runtime *runtimeConfigStore) func(alive bool, networkType *common.NetworkType) {
	return func(alive bool, networkType *common.NetworkType) {
		if c.closed.Err() != nil {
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

		// 0: go control plane
		// 1: direct
		// 2: block
		value := uint32(0)
		rt := runtime.load()
		if !alive && !rt.noConnectivityTrySniff {
			value = uint32(rt.noConnectivityOutbound) + 1
		}

		if err := c.bpf.OutboundConnectivityMap.Update(bpfOutboundConnectivityQuery{
			Outbound:  outbound,
			L4proto:   networkType.L4Proto.ToL4Proto(),
			Ipversion: networkType.IpVersion.ToIpVersion(),
		}, value, ebpf.UpdateAny); err != nil {
			log.WithFields(log.Fields{
				"alive":    alive,
				"network":  networkType.String(),
				"outbound": outboundName,
			}).Warnf("Failed to notify the kernel program: %v", err)
		}
	}
}
