/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"net/netip"
	"sync/atomic"
	"time"

	log "github.com/daeuniverse/dae/pkg/logger"
)

// dnsRoutingLookup mirrors controlPlaneCore.RetrieveUDPRoutingResult /
// RetrieveTCPRoutingResult. The indirection exists so the fallback policy below
// is testable without eBPF maps.
type dnsRoutingLookup func(src, dst netip.AddrPort, out *bpfRoutingResult) error

// resolveUdpDnsRoutingResult fetches the routing result of a UDP DNS flow.
//
// LAN clients are keyed by the shared sport=0 tuple, so that key is tried
// first. WAN-egress local processes keep their real source port (so their
// pname/must_direct verdicts cannot collide); the real source port is the
// fallback for them.
//
// When neither key exists — the dataplane failed to record the flow, e.g. a
// transient map update failure under a flow storm — the DNS query is NOT failed:
// a zeroed result is returned with cacheable=false. The DNS control plane needs
// no routing result to answer static/local entries (a pure in-process reply),
// and upstream queries still follow dae's own DNS request routing, so failing
// open here cannot leak traffic the way bypassing a proxy would. The result
// must not be cached, so the next query re-probes the map.
func resolveUdpDnsRoutingResult(lookup dnsRoutingLookup, src, dst netip.AddrPort) (result *bpfRoutingResult, cacheable bool, found bool) {
	result = new(bpfRoutingResult)
	if lookup(netip.AddrPortFrom(src.Addr(), 0), dst, result) == nil {
		return result, true, true
	}
	*result = bpfRoutingResult{}
	if lookup(src, dst, result) == nil {
		// WAN-egress local processes keep their real source port specifically
		// so per-process pname/must_rules verdicts do not collide across
		// processes on the same IP; never cache under the IP-only cache, but
		// report found=true so we do not emit spurious map-miss warnings.
		return result, false, true
	}
	// Fail open: Must stays 0, so the packet is hijacked into DNS control.
	*result = bpfRoutingResult{}
	return result, false, false
}

// dnsRoutingMissLogAt throttles the "no routing result for DNS" warning to one
// line per second. A flow storm (or a flood) makes every DNS packet miss, and an
// unthrottled per-packet log would amplify the event into the log and the disk.
var dnsRoutingMissLogAt atomic.Int64

func logDnsRoutingMissThrottled(src, dst netip.AddrPort) {
	now := time.Now().UnixNano()
	last := dnsRoutingMissLogAt.Load()
	if now-last < int64(time.Second) {
		return
	}
	if !dnsRoutingMissLogAt.CompareAndSwap(last, now) {
		return
	}
	log.WithFields(log.Fields{
		"src": src.String(),
		"dst": dst.String(),
	}).Warnln("No routing result for this DNS flow; answering without it (static/local entries are unaffected)")
}
