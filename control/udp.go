/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"

	"time"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/component/sniffing"
	log "github.com/daeuniverse/dae/pkg/logger"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/pool"
)

const (
	AnyfromTimeoutDefault = 5 * time.Second // Do not cache too long.
)

type sniffingResult struct {
	domain        string
	pending       [][]byte
	ignored       bool
	quicRaceReady bool
}

// release returns any copied pending datagram buffers to the shared pool.
func (r *sniffingResult) release() {
	if r == nil {
		return
	}
	for i, b := range r.pending {
		pool.PutBuffer(b)
		r.pending[i] = nil
	}
	r.pending = nil
}

func (c *ControlPlane) sniffPkt(key PacketSnifferKey, data []byte) (result sniffingResult, ready bool, err error) {
	// Check if the destination port is in the configured udp_sniff_ports list.
	port := key.Dst.Port()
	shouldSniff := slices.Contains(c.runtimeConfig().udpSniffPorts, port)
	if !shouldSniff {
		return sniffingResult{ignored: true}, true, nil
	}
	var domain string
	// Fast path for brand-new flows: >95% of UDP/443 packets finish sniffing on
	// packet 1 (single-packet QUIC Initial or non-QUIC). Sniff locally first and
	// only register into DefaultPacketSnifferSessionMgr (arming its 3s timer)
	// when NeedMore() is true. sniffPkt is already serialized per key under
	// DefaultUdpEndpointPool.UdpEndpointKeyLocker.
	sniffer := DefaultPacketSnifferSessionMgr.Get(key)
	if sniffer != nil {
		sniffer.Mu.Lock()
		if sniffer.IsClosed() {
			// Concurrent TTL expire closed this sniffer between Get and Lock;
			// fall through to a fresh local sniffer instead of panicking on nil buf.
			sniffer.Mu.Unlock()
			sniffer = nil
		}
	}
	if sniffer == nil {
		if !sniffing.IsLikelyQuicInitialPacket(data) {
			return sniffingResult{}, true, nil
		}
		local := sniffing.NewPacketSniffer(data)
		domain, err = local.SniffUdp()
		if err != nil && !sniffing.IsSniffingError(err) {
			local.Close()
			return sniffingResult{}, false, common.In("sniffUDP").
				With("from", key.Src).
				With("to", key.Dst).
				Wrapf(err, "non sniffing error")
		}
		if err != nil && log.IsLevelEnabled(log.TraceLevel) {
			log.Tracef("sniffUDP: %v (from=%v to=%v)", err, key.Src, key.Dst)
		}
		if !local.NeedMore() {
			quicRaceReady := local.IsQuicRaceReady()
			local.Close()
			return sniffingResult{domain: domain, quicRaceReady: quicRaceReady}, true, nil
		}
		DefaultPacketSnifferSessionMgr.Register(key, local, nil)
		return sniffingResult{}, false, nil
	}

	// Existing multi-packet sniffer session (sniffer.Mu is already locked above).
	defer sniffer.Mu.Unlock()
	sniffer.AppendData(data)
	domain, err = sniffer.SniffUdp()
	if err != nil && !sniffing.IsSniffingError(err) {
		return sniffingResult{}, false, common.In("sniffUDP").
			With("from", key.Src).
			With("to", key.Dst).
			Wrapf(err, "non sniffing error")
	}
	if err != nil && log.IsLevelEnabled(log.TraceLevel) {
		log.Tracef("sniffUDP: %v (from=%v to=%v)", err, key.Src, key.Dst)
	}
	if !sniffer.NeedMore() {
		var pending [][]byte
		// Copy pending packets (skipping the last slot, which is the current
		// datagram written by handlePkt) into caller-owned pooled buffers
		// before reclaiming the sniffer, so sniffer.Close() cannot return the
		// backing buffer while pending still aliases it.
		if all := sniffer.Data(); len(all) > 1 {
			middle := all[:len(all)-1]
			pending = make([][]byte, len(middle))
			for i, pkt := range middle {
				cp := pool.GetBuffer(len(pkt))
				copy(cp, pkt)
				pending[i] = cp
			}
		}
		result = sniffingResult{
			domain:        domain,
			pending:       pending,
			quicRaceReady: sniffer.IsQuicRaceReady(),
		}
		ready = true
		// Sniffing is complete — reclaim the sniffer immediately instead
		// of waiting for the TTL timer to expire.
		DefaultPacketSnifferSessionMgr.removeLocked(key, sniffer)
	}
	return result, ready, nil
}

// retrieveUdpEndpointRoutingResult reads the routing tuple for a brand-new UDP
// flow. LAN clients use the shared sport=0 key, so that is probed first;
// WAN-egress local processes keep their real source port (so pname/must_direct
// verdicts do not collide) and use the fallback. This is the path taken by
// relayed DNS, e.g. traffic routed through must_rules, which skips the DNS
// module.
func retrieveUdpEndpointRoutingResult(
	lookup dnsRoutingLookup,
	src, dst netip.AddrPort,
	out *bpfRoutingResult,
) error {
	if dst.Port() != 53 {
		if err := lookup(src, dst, out); err != nil {
			*out = bpfRoutingResult{}
			return err
		}
		return nil
	}
	if err := lookup(netip.AddrPortFrom(src.Addr(), 0), dst, out); err == nil {
		return nil
	}
	*out = bpfRoutingResult{}
	if err := lookup(src, dst, out); err != nil {
		*out = bpfRoutingResult{}
		return err
	}
	return nil
}

func (c *ControlPlane) createUdpEndpoint(ueKey UdpEndpointKey, data []byte) (ue *UdpEndpoint, consumed bool, err error) {
	networkType := common.GetNetworkType(consts.L4ProtoStr_UDP, ueKey.Dst.Addr())
	sniffingResult, ready, err := c.sniffPkt(ueKey, data)
	if !ready {
		return nil, false, err
	}
	defer sniffingResult.release()
	src := ueKey.Src
	// Use an empty AddrPort for dst
	routingResult := ObtainBpfRoutingResult()
	defer RecycleBpfRoutingResult(routingResult)

	dst := ueKey.Dst
	if err := retrieveUdpEndpointRoutingResult(c.core.RetrieveUDPRoutingResult, src, dst, routingResult); err != nil {
		if dst.Port() != 53 {
			// A non-DNS flow reaching here means the tuples entry the kernel
			// just wrote for this brand-new flow was gone by the time the
			// control plane read it — a janitor sweep racing the write (663
			// such misses in one burst once the map holds enough flows).
			// Dropping the packet blackholes the flow until the client
			// retries; instead, bump the request to control-plane routing.
			// The sniffed domain (resolved above) is usually enough to
			// reproduce the dataplane's decision; the client MAC is
			// dataplane-only context, so mac()-based request rules are the
			// one thing this degraded route cannot see.
			log.WithFields(log.Fields{
				"src":    src.String(),
				"dst":    dst.String(),
				"domain": sniffingResult.domain,
				"err":    err.Error(),
			}).Warnln("no routing tuple for a new udp flow; routing it in the control plane")
			*routingResult = bpfRoutingResult{
				Outbound: uint8(consts.OutboundControlPlaneRouting),
			}
		} else {
			// Relayed DNS reaches here only when the DNS module did not
			// handle the packet (for example must_rules bypasses the
			// hijack); both the normalized and real source-port keys missed.
			return nil, false, common.Wrap(err, "No AddrPort presented")
		}
	}

	// Route
	dialOption := ObtainDialOption()
	defer RecycleDialOption(dialOption)
	if err = c.RouteDialOption(src, ueKey.Dst, sniffingResult.domain, networkType, routingResult, dialOption); err != nil {
		return nil, false, err
	}

	effectiveNetType := networkType
	if dialOption.FallbackIpVersion {
		effectiveNetType = networkType.GetAnotherIpVersion()
	}
	var raceCandidatesBuf [maxRaceCandidates]outbound.RaceCandidate
	var raceCandidates []outbound.RaceCandidate
	if sniffingResult.quicRaceReady && !dialOption.FallbackDialer && dialOption.Outbound != nil {
		raceCandidates = dialOption.Outbound.AppendRaceCandidates(raceCandidatesBuf[:0], dialOption.Dialer, effectiveNetType, maxRaceCandidates)
	}

	// Dial
	dialParent := c.ctx
	if dialParent == nil {
		dialParent = context.Background()
	}
	var (
		udpConn          net.PacketConn
		raceWin          udpRaceWin
		hasRaceWin       bool
		raceInitialBytes int64
	)
	if len(raceCandidates) > 1 {
		initialPkts, totalBytes := cloneRaceDatagrams(sniffingResult.pending, data)
		win, rerr := dialAndRaceUDP(dialParent, raceCandidates, dialOption.DialTarget, dst, initialPkts)
		if rerr != nil {
			if c.ctx != nil && c.ctx.Err() != nil {
				return nil, false, nil
			}
			labels := [...]string{
				dialOption.Outbound.Name,
				dialOption.Dialer.Property.SubscriptionTag,
				dialOption.Dialer.Name,
				networkType.String(),
				dialOption.Dialer.MetricID(),
			}
			return nil, false, reportRelayOrDialError("ListenPacket", "failed to ListenPacket (race)", rerr,
				dialOption.Dialer, dialOption.Outbound.Name, src, dst, sniffingResult.domain, labels)
		}
		if win.dialer != dialOption.Dialer && log.IsLevelEnabled(log.DebugLevel) {
			log.WithStr("primary", dialOption.Dialer.Name).
				WithStr("winner", win.dialer.Name).
				WithStr("outbound", dialOption.Outbound.Name).
				WithInt("rtt_ms", int(win.rtt.Milliseconds())).
				Debug("race_tag backup won QUIC Initial race")
		}
		dialOption.Dialer = win.dialer
		udpConn = win.conn
		raceWin = win
		hasRaceWin = true
		raceInitialBytes = totalBytes
	} else {
		ctx, cancel := context.WithTimeout(dialParent, consts.DefaultDialTimeout)
		defer cancel()
		udpConn, err = dialOption.Dialer.ListenPacket(ctx, dialOption.DialTarget)
		if err != nil {
			labels := [...]string{
				dialOption.Outbound.Name,
				dialOption.Dialer.Property.SubscriptionTag,
				dialOption.Dialer.Name,
				networkType.String(),
				dialOption.Dialer.MetricID(),
			}
			return nil, false, reportRelayOrDialError("ListenPacket", "failed to ListenPacket", err,
				dialOption.Dialer, dialOption.Outbound.Name, src, dst, sniffingResult.domain, labels)
		}
	}
	if c.ctx != nil && c.ctx.Err() != nil {
		if hasRaceWin {
			pool.PutBuffer(raceWin.firstBuf)
		}
		_ = udpConn.Close()
		return nil, false, nil
	}
	// labels will be recycled in ue's Close(). Compute after race resolution so
	// metrics and connection-table attribution follow the winning dialer.
	labels := [...]string{
		dialOption.Outbound.Name,
		dialOption.Dialer.Property.SubscriptionTag,
		dialOption.Dialer.Name,
		networkType.String(),
		dialOption.Dialer.MetricID(),
	}
	// Create & init ue. The first datagram and the sniffed domain classify the
	// flow for its NAT window; see udpNatTimeoutFor.
	// Initialize all fields and flush any pending sniffed packets before
	// publishing ue into DefaultUdpEndpointPool so lock-free fast-path readers
	// in handlePkt never see a partially initialized endpoint or overtake
	// buffered handshake packets.
	ue, err = DefaultUdpEndpointPool.newEndpoint(ueKey, udpConn, udpNatTimeoutFor(dialOption.Dialer, sniffingResult.domain, data))
	if err != nil {
		if hasRaceWin {
			pool.PutBuffer(raceWin.firstBuf)
		}
		_ = udpConn.Close()
		return nil, false, err
	}
	if !dialOption.FallbackDialer {
		ue.outbound = dialOption.Outbound
	}
	ue.dialer = dialOption.Dialer
	ue.labels = labels
	ue.counterTraffic = common.Metrics.TrafficBytes.With5(labels)
	ue.sniffedDomain = sniffingResult.domain

	// Expose the flow in the control API's connection table (same row type as
	// TCP, so listing, filtering and closing work uniformly). The endpoint is
	// closable through the registry because UdpEndpoint.Close satisfies the
	// ConnRef interface.
	ue.connEntry = &connectionEntry{
		Start:      time.Now().UnixMilli(),
		network:    "udp",
		srcAddr:    ueKey.Src,
		dstAddr:    ueKey.Dst,
		mac:        routingResult.Mac,
		dstTarget:  dialOption.DialTarget,
		outbound:   dialOption.Outbound.Name,
		dialerName: dialOption.Dialer.Name,
	}
	ue.connEntry.routed.Store(true)
	ue.connEntry.dialer.Store(dialOption.Dialer)
	ue.connEntry.setDomain(sniffingResult.domain)
	ue.connEntry.conn.Store(&ConnRef{Conn: ue})
	ue.connID = registerConnection(ue.connEntry)

	LogDial(src, dst, ue.sniffedDomain, dialOption, networkType, routingResult)

	// Track the endpoint on its dialer so an alive -> not-alive transition
	// aborts it together with the TCP relays (Dialer.AbortConns). Without
	// this, QUIC/HTTP-3 flows kept blackholing on a dead upstream session
	// until their own NAT timeout. runOnClose unregisters both the dialer
	// entry and the API connection-table row when the endpoint closes for any
	// reason (NAT timeout, pool removal, dialer abort, or connection API).
	ue.registeredOnDialer = ue.dialer.RegisterUdpEndpointDirect(ue)

	if !hasRaceWin && !ue.IsClosed() && !sniffingResult.ignored {
		for _, d := range sniffingResult.pending {
			if _, err := ue.WriteTo(d, dst); err != nil {
				log.Warnf("write pending data: %v", err)
			}
		}
	}

	// If the endpoint was already aborted during registration or while
	// flushing pending datagrams (e.g. dialer closed, went dead after AbortConns,
	// or connection API close), clean up without publishing a dead endpoint.
	if ue.IsClosed() || ue.dialer.Closed() || (ue.dialer.NeedAliveState() && !ue.dialer.Alive()) {
		if hasRaceWin {
			pool.PutBuffer(raceWin.firstBuf)
		}
		_ = ue.Close()
		if ue.afPool != nil {
			ue.afPool.Recycle(ue.Dst, ue.af)
		}
		ue.runOnClose()
		return nil, false, nil
	}

	if hasRaceWin {
		ue.recordRacedInitialExchange(raceInitialBytes, int64(raceWin.firstN), raceWin.rtt, raceWin.firstFrom, raceWin.firstBuf[:raceWin.firstN])
		pool.PutBuffer(raceWin.firstBuf)
	}

	// Publish before starting ue.run() so ue.run()'s RemoveIfMatch can never
	// race ahead of store() and leave a closed endpoint stranded in the pool.
	DefaultUdpEndpointPool.store(ueKey, ue)

	// Receive UDP messages.
	go ue.run()

	return ue, hasRaceWin, nil
}

func (c *ControlPlane) getOrCreateUdpEndpoint(
	ueKey UdpEndpointKey,
	data []byte,
	src, dst netip.AddrPort,
) (ue *UdpEndpoint, consumed bool, err error) {
	l := DefaultUdpEndpointPool.UdpEndpointKeyLocker.Lock(ueKey)
	defer l.Unlock()

	// Double-check after acquiring the per-key lock.
	ue, ok := DefaultUdpEndpointPool.Get(ueKey)
	// If the udp endpoint has been not alive or closed, remove it from pool and retry.
	// UDP 不是面向连接的, 在 tcp 中, 一个连接失败, 我们会重置中继它, 等待一个新的连接
	// 在 UDP 中, l -> r继续中继到新的节点, 并在新的节点上进行 r -> l 中继
	if ok && (ue.dialer == nil || !ue.dialer.Alive() || ue.IsClosed()) {
		if ue.dialer != nil && !ue.dialer.Alive() && log.IsLevelEnabled(log.DebugLevel) {
			log.WithFields(log.Fields{
				"src":    RefineSourceToShow(src, dst.Addr()),
				"dst":    dst,
				"dialer": ue.dialer.Name,
			}).Debugln("Old udp endpoint was not alive and removed.")
		}
		DefaultUdpEndpointPool.RemoveIfMatch(ueKey, ue)
		ok = false
	}
	if !ok {
		return c.createUdpEndpoint(ueKey, data)
	}
	return ue, false, nil
}

func (c *ControlPlane) handlePkt(data []byte, src, dst netip.AddrPort) (err error) {
	ueKey := UdpEndpointKey{Src: src, Dst: dst}

	// Lock-free-of-keylocker fast path for established UDP flows: all fields
	// and pending handshake packets are initialized/flushed before publication.
	ue, ok := DefaultUdpEndpointPool.Get(ueKey)
	if !ok || ue.dialer == nil || !ue.dialer.Alive() || ue.IsClosed() {
		var consumed bool
		ue, consumed, err = c.getOrCreateUdpEndpoint(ueKey, data, src, dst)
		if ue == nil || consumed {
			return err
		}
	}

	// Try to write data
	_, err = ue.WriteTo(data, dst)
	if err != nil {
		// A datagram-dropped rejection is a per-datagram event: the outbound
		// refused this one datagram (e.g. it cannot be serialized into the
		// protocol's length field) and the session stays usable, so the
		// endpoint must NOT be retired for it. (Contract ported from
		// olicesx/outbound 7f939b6.)
		var dropped *netproxy.ErrDatagramDropped
		if errors.As(err, &dropped) {
			if log.IsLevelEnabled(log.DebugLevel) {
				log.WithFields(log.Fields{
					"src":    RefineSourceToShow(src, dst.Addr()),
					"dst":    dst,
					"dialer": ue.dialer.Name,
					"error":  err,
				}).Debugln("Datagram dropped by the outbound; endpoint kept")
			}
			return nil
		}
		DefaultUdpEndpointPool.RemoveIfMatch(ueKey, ue)
		return reportRelayOrDialError("UdpEndpoint l -> r relay", "failed to write UDP packet", err,
			ue.dialer, "", netip.AddrPort{}, netip.AddrPort{}, "", ue.labels)
	}
	return nil
}
