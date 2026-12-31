/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/common/dnswire"
	"github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/component/sniffing"
	log "github.com/daeuniverse/dae/pkg/logger"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/pool"

	"golang.org/x/sys/unix"
)

const (
	// DefaultTCPIdleTimeout bounds the Read deadline: if neither side
	// produces data for this long, the relay considers the connection
	// idle and tears it down. 60 min is conservative — it must be
	// long enough to never trip on legitimate long-lived sockets
	// (push-notification keep-alives, video streams, etc.).
	DefaultTCPIdleTimeout = 60 * time.Minute

	// DefaultHalfCloseIdleTimeout is the read-side bound after the l2r
	// direction has ended cleanly (half-close). It arms both the CloseWriter
	// fallback and the re-arm clamp: once the peer's client side is gone,
	// a silent read must exit on this scale, not on the idle-timeout scale.
	DefaultHalfCloseIdleTimeout = 10 * time.Second

	// DefaultTCPWriteTimeout bounds the Write deadline: if a single
	// dst.Write call doesn't return within this window, the relay
	// gives up on the connection. Unlike Read, this is about
	// FAILURE DETECTION, not idle cleanup. The motivation is the
	// g2 (upload) direction, where dst.Write targets a hy2 QUIC
	// stream: when the upstream link dies, quic-go's framer can sit
	// on the send queue flushing the STREAM + FIN + CONNECTION_CLOSE
	// frames for many minutes because every send fails and
	// MaxIdleTimeout is fooled by the activity. Without a Write
	// deadline, the relay goroutine never exits, handleConn never
	// returns, and dae_active_connections stays pinned.
	DefaultTCPWriteTimeout = 8 * time.Second
)

func (c *ControlPlane) handleTcpDns(
	lConn net.Conn, src, dst netip.AddrPort, routingResult *bpfRoutingResult) error {
	var length uint16
	var err error
	var data []byte
	// Bound the client request read so a stalling peer cannot pin this
	// goroutine and fd forever (Slowloris).
	_ = lConn.SetReadDeadline(time.Now().Add(TCPDNSReadTimeout))
	// Read dns request
	var lenBuf [2]byte
	if _, err = io.ReadFull(lConn, lenBuf[:]); err == nil {
		length = binary.BigEndian.Uint16(lenBuf[:])
		if length < 12 {
			_ = lConn.SetReadDeadline(time.Time{})
			if log.IsLevelEnabled(log.DebugLevel) {
				log.Debugf("ignoring truncated tcp dns request: length=%d", length)
			}
			return nil
		}
		data = pool.GetBuffer(int(length))
		defer pool.PutBuffer(data)
		_, err = io.ReadFull(lConn, data)
	}
	_ = lConn.SetReadDeadline(time.Time{})
	if err != nil {
		if log.IsLevelEnabled(log.DebugLevel) {
			log.Debugf("failed to read tcp dns request: %v", err)
		}
		// It's common to get EOF when reading tcp dns request.
		return nil
	}
	if dnsResponse(data) {
		if log.IsLevelEnabled(log.DebugLevel) {
			log.Debugln("ignoring tcp dns message with QR=1")
		}
		return nil
	}
	id := dnsId(data)
	var qnameBuf [256]byte
	queryInfo := dnsQueryInfoInto(data, &qnameBuf)
	dq := ObtainDnsRequest(src, dst, routingResult, true)
	respData := dnsResponseDataPool.Get().(*dnsResponseData)
	defer func() {
		if respData.respData != nil && respData.fromPool {
			putDnsRespBuf(respData.respData)
		}
		*respData = dnsResponseData{}
		dnsResponseDataPool.Put(respData)
	}()
	dc := c.dnsController.Load()
	var dataToWrite []byte
	servFail := func() {
		// Always reply from the original request buffer on errors so intermediate
		// response-phase answers are never leaked in a SERVFAIL packet.
		dataToWrite = data
		dnsRcodeSet(dataToWrite, dnswire.RcodeServerFailure)
	}
	if queryInfo.qname == "" {
		log.Warnln("Failed to handle tcp dns request: empty qname")
		servFail()
	} else if dc == nil {
		log.Errorln("Failed to handle tcp dns request: dns controller not initialized")
		servFail()
	} else {
		queryInfo.qhash = dc.QnameHash(queryInfo.qname)
		if err = dc.resolveQuery(data, dq, queryInfo, respData); err != nil {
			log.Errorf("Failed to handle tcp dns request: %v", err)
			servFail()
		} else if respData.respData == nil || !dnsResponse(respData.respData) || len(respData.respData) > consts.DnsMaxMessageSize {
			log.Warnln("tcp dns lookup produced no usable answer; answered SERVFAIL")
			servFail()
		} else {
			dataToWrite = respData.respData
		}
	}
	RecycleDnsRequest(dq)
	if len(dataToWrite) == 0 {
		return nil
	}
	// Keep the id the same with request.
	dnsIdSet(dataToWrite, id)
	// A client that fills the kernel send buffer and then stops reading
	// while holding the connection open would block Write forever, pinning
	// this goroutine and its fd. Bound the response write explicitly and
	// coalesce the 2-byte length prefix + payload into a single TCP write.
	_ = lConn.SetWriteDeadline(time.Now().Add(TCPDNSWriteTimeout))
	frameLen := 2 + len(dataToWrite)
	frame := getDnsRespBuf(frameLen)
	binary.BigEndian.PutUint16(frame[:2], uint16(len(dataToWrite)))
	copy(frame[2:], dataToWrite)
	_, err = lConn.Write(frame)
	putDnsRespBuf(frame)
	if err == nil {
		return nil
	}
	_ = lConn.SetWriteDeadline(time.Time{})
	return err
}

// tcpUserTimeoutMs bounds how long a silently-dead peer (locked phone,
// vanished NAT binding — no FIN/RST) can keep its descriptor pinned.
// Without it the kernel finalizes such a connection only after the full
// retransmission window (tcp_retries2, ~15-30 min): tcp_write_err ->
// tcp_done() removes the socket from /proc/net tables while the fd stays
// open until the relay loop winds down. On a 24h production instance this
// showed up as a steady pool of a few hundred table-invisible ("orphan")
// sockets. Linux inherits TCP_USER_TIMEOUT from the listening socket via
// inet_csk_clone_lock, so we configure it once on the listening socket(s) and
// fall back to per-connection setsockopt here only if listener setup failed.
// 30s is far above LAN RTT, and only counts time with unacknowledged
// retransmitted data; idle connections are unaffected.
const tcpUserTimeoutMs = 30000

func setTcpUserTimeoutListener(ln net.Listener) error {
	tl, ok := ln.(*net.TCPListener)
	if !ok {
		return unix.ENOTSOCK
	}
	raw, err := tl.SyscallConn()
	if err != nil {
		return err
	}
	var optErr error
	if err := raw.Control(func(fd uintptr) {
		optErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_USER_TIMEOUT, tcpUserTimeoutMs)
	}); err != nil {
		return err
	}
	return optErr
}

// TCPDNSReadTimeout bounds reading a DNS-over-TCP request header and body.
// Without it, a peer that connects to port 53 and stalls pins this goroutine
// and fd indefinitely.
const TCPDNSReadTimeout = 10 * time.Second

// TCPDNSWriteTimeout bounds a DNS-over-TCP response write. Without it, a
// client that fills the kernel send buffer and then stalls blocks Write
// forever, pinning this goroutine, its fd, and the connection.
const TCPDNSWriteTimeout = 10 * time.Second

func (c *ControlPlane) handleConn(lConn net.Conn) error {
	if !c.tcpUserTimeoutInherited.Load() {
		if tc, ok := lConn.(*net.TCPConn); ok {
			if raw, rerr := tc.SyscallConn(); rerr == nil {
				_ = raw.Control(func(fd uintptr) {
					_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_USER_TIMEOUT, tcpUserTimeoutMs)
				})
			}
		}
	}

	// Get tuples and outbound.
	src := common.ConvergeAddrPort(lConn.RemoteAddr().(*net.TCPAddr).AddrPort())
	dstTcpAddr := lConn.LocalAddr().(*net.TCPAddr)
	dst := common.ConvergeAddrPort(dstTcpAddr.AddrPort())
	istcpdns := dstTcpAddr.Port == 53

	routingResult := ObtainBpfRoutingResult()
	defer func() {
		if routingResult != nil {
			RecycleBpfRoutingResult(routingResult)
		}
	}()

	haveRoutingResult := true
	if err := c.core.RetrieveTCPRoutingResult(src, dst, routingResult); err != nil {
		if !istcpdns {
			// General TCP traffic keeps failing closed: without a routing
			// result there is no way to know where it should go, and guessing
			// could leak it past the configured proxy.
			return common.Wrap(err, "failed to retrieve target info %v", dst.String())
		}
		// DNS over TCP fails open like UDP DNS: the control plane answers
		// static/local entries without any routing result, and the alternative
		// is failing the client's resolution.
		logDnsRoutingMissThrottled(src, dst)
		*routingResult = bpfRoutingResult{}
		haveRoutingResult = false
	}

	if haveRoutingResult {
		synSeq := routingResult.SynSeq
		defer c.core.closeRoutingTuplesEntry(src, dst, 6 /* IPPROTO_TCP */, synSeq)
	}

	// Respect must_* rules (e.g. pname(mosdns) -> must_rules / must_proxy)
	// just like the UDP DNS path: only hand port-53 TCP flows to the control
	// plane DNS handler when routingResult.Must == 0.
	if istcpdns && routingResult.Must == 0 {
		return c.handleTcpDns(lConn, src, dst, routingResult)
	}

	// Control API connection table: register with an id and fill in the
	// details once the dial target/outbound are known below. DNS-over-TCP
	// handled by the control plane itself is not registered (it is not
	// proxied traffic).
	connEntry := &connectionEntry{
		Start:   time.Now().UnixMilli(),
		network: "tcp",
		srcAddr: src,
		dstAddr: dst,
	}
	connID := registerConnection(connEntry)
	defer unregisterConnection(connID)

	// No need sniffer for tcp://8.8.8.8:53.
	networkType := common.GetNetworkType(consts.L4ProtoStr_TCP, dst.Addr())
	dialOption := ObtainDialOption()
	defer RecycleDialOption(dialOption)
	sniffedDomain := ""
	watchOnly := false
	blockingSniffTimedOut := false
	lConnRelay := lConn
	globalCfg := c.runtimeConfig()
	if globalCfg.sniffingTimeout > 0 {
		sniffingTimeout := globalCfg.sniffingTimeout
		if dstTcpAddr.Port == 80 || dstTcpAddr.Port == 443 {
			sniffingTimeout = 2 * sniffingTimeout
		}
		sniffStart := time.Now()

		// A blocking sniff is only warranted when the domain changes the
		// outcome: the kernel punted this connection because the domain is
		// ambiguous (control-plane routing), the operator forced rerouting, or
		// the sniffed domain overrides the dial target. Everything else starts
		// relaying immediately: the sniff rides the relay's read path and only
		// feeds the log.
		outboundIdx := consts.OutboundIndex(routingResult.Outbound)
		if c.outboundTable().isRetired(outboundIdx) {
			outboundIdx = consts.OutboundControlPlaneRouting
		}
		if needsBlockingSniff(outboundIdx, globalCfg.rerouteMode, globalCfg.dialTargetOverride) {
			// ConnSniffer should be used later, so we cannot close it now.
			sniffer := sniffing.NewConnSniffer(lConn)
			defer sniffer.Close()
			lConn.SetReadDeadline(sniffStart.Add(sniffingTimeout))
			domain, err := sniffer.SniffTcp()
			lConn.SetReadDeadline(time.Time{})
			if err != nil {
				// Avoid massive EOF logs. A common case: clients (e.g. browser) tend to establish both
				// ipv4 and ipv6 connections, and then close one of them.
				if errors.Is(err, io.EOF) {
					return nil
				}
				// In case of lConn timeout, we continue relaying for remote-first tcp conversation (e.g. ftp, smtp, etc.).
				// Other network errors stop the relay, which is no longer silent:
				// the peer going away mid-sniff is as common as the EOF case above,
				// so it is reported at debug (with what it had sent) rather than
				// left indistinguishable from a sniffing failure.
				if isNetError, _, isTimeout, _ := GetNetErrorInfo(err); isNetError {
					if !isTimeout {
						if log.IsLevelEnabled(log.DebugLevel) {
							bytesRead, head := sniffer.SniffProgress()
							reportSniffAbort(src, dst, err, bytesRead, head, time.Since(sniffStart))
						}
						return nil
					}
					blockingSniffTimedOut = true
					if log.IsLevelEnabled(log.InfoLevel) {
						// A timeout is the only sniffing failure reported at all, so
						// say what it saw: no peer data (remote-first protocols,
						// preconnects, probes) reads very differently from a TLS
						// record or header block that never completed. Per-connection
						// event, so it goes through the zero-allocation fast logger
						// when that is configured.
						bytesRead, head := sniffer.SniffProgress()
						reportSniffTimeout(src, dst, bytesRead, head, time.Since(sniffStart))
					}
				}
			}
			sniffedDomain = domain
			lConnRelay = sniffer
		} else {
			// The kernel already routed this connection, so the domain is only
			// observability: dial starts now, the sniff rides the relay's read
			// path, and the dial log carries the domain once it is learned (an
			// empty domain when the peer never speaks). Construct the sniffer
			// after RouteDialOption succeeds so both routingResult and
			// dialOption are snapshotted by value before recycling.
			watchOnly = true
		}
	}
	// Route
	if c.ctx != nil && c.ctx.Err() != nil {
		return nil
	}
	if err := c.RouteDialOption(src, dst, sniffedDomain, networkType, routingResult, dialOption); err != nil {
		return err
	}

	dialParent := c.ctx
	if dialParent == nil {
		dialParent = context.Background()
	}

	// Check whether the selected dialer belongs to a race_tag cohort with at
	// least one alive backup. When no race_tag applies (the common path), this
	// is a single lock-free nil pointer check with zero allocations.
	effectiveNetType := networkType
	if dialOption.FallbackIpVersion {
		effectiveNetType = networkType.GetAnotherIpVersion()
	}
	var raceCandidatesBuf [maxRaceCandidates]outbound.RaceCandidate
	var raceCandidates []outbound.RaceCandidate
	if !dialOption.FallbackDialer && dialOption.Outbound != nil {
		raceCandidates = dialOption.Outbound.AppendRaceCandidates(raceCandidatesBuf[:0], dialOption.Dialer, effectiveNetType, maxRaceCandidates)
	}

	var (
		rConn             net.Conn
		rConnOwnedByRelay bool
		raceWin           tlsRaceWin
		hasRaceWin        bool
		raceHelloBytes    int64
		watchSniffer      sniffing.WatchOnlyConnSnifferInterface
	)
	defer func() {
		if rConn != nil && !rConnOwnedByRelay {
			_ = rConn.Close()
		}
	}()

	if len(raceCandidates) > 1 {
		readTimeout := defaultRaceReadTimeout
		if globalCfg.sniffingTimeout > 0 {
			readTimeout = globalCfg.sniffingTimeout
			if dstTcpAddr.Port == 443 {
				readTimeout = 2 * readTimeout
			}
		}
		hello, prefix, isTLS, clientClosed := readRaceClientHello(lConnRelay, readTimeout, blockingSniffTimedOut)
		if clientClosed {
			return nil
		}
		if isTLS {
			if sniffedDomain == "" {
				if d, serr := sniffing.SniffTlsBytes(hello); serr == nil {
					sniffedDomain = d
				}
			}
			watchOnly = false
			win, rerr := dialAndRaceTLS(dialParent, raceCandidates, dialOption.DialTarget, hello)
			if rerr != nil {
				if c.ctx != nil && c.ctx.Err() != nil {
					return nil
				}
				labels := [...]string{
					dialOption.Outbound.Name,
					dialOption.Dialer.Property.SubscriptionTag,
					dialOption.Dialer.Name,
					networkType.String(),
					dialOption.Dialer.MetricID(),
				}
				LogDial(src, dst, sniffedDomain, dialOption, networkType, routingResult)
				RecycleBpfRoutingResult(routingResult)
				routingResult = nil
				return reportRelayOrDialError("DialContext", "failed to DialContext (race)", rerr,
					dialOption.Dialer, dialOption.Outbound.Name, src, dst, sniffedDomain, labels)
			}
			if win.dialer != dialOption.Dialer && log.IsLevelEnabled(log.DebugLevel) {
				log.WithStr("primary", dialOption.Dialer.Name).
					WithStr("winner", win.dialer.Name).
					WithStr("outbound", dialOption.Outbound.Name).
					WithInt("rtt_ms", int(win.rtt.Milliseconds())).
					Debug("race_tag backup won TLS handshake race")
			}
			dialOption.Dialer = win.dialer
			rConn = win.conn
			raceWin = win
			hasRaceWin = true
			raceHelloBytes = int64(len(hello))
		} else {
			if len(prefix) > 0 {
				lConnRelay = newPrefixConn(lConnRelay, prefix)
				if sniffedDomain == "" {
					d, serr := sniffing.SniffTcpBytes(prefix)
					if serr == nil {
						sniffedDomain = d
						watchOnly = false
					} else if !errors.Is(serr, sniffing.ErrNeedMore) {
						watchOnly = false
					}
				}
			}
		}
	}

	labels := [...]string{
		dialOption.Outbound.Name,
		dialOption.Dialer.Property.SubscriptionTag,
		dialOption.Dialer.Name,
		networkType.String(),
		dialOption.Dialer.MetricID(),
	}
	// Routing resolved: publish raw MAC + dial metadata once without
	// formatting strings on the hot path.
	connEntry.setRoute(
		routingResult.Mac,
		dialOption.DialTarget,
		dialOption.Outbound.Name,
		dialOption.Dialer.Name,
		dialOption.Dialer,
		sniffedDomain,
	)

	// Dial
	if watchOnly {
		snap := *routingResult
		dialOptSnap := *dialOption
		w := sniffing.NewWatchOnlyConnSniffer(lConnRelay, func(domain string) {
			LogDial(src, dst, domain, &dialOptSnap, networkType, &snap)
			// The connection table learned nothing about the domain on this
			// path: the entry was registered at accept time and the dial
			// started before the peer spoke. Publish it now so the table
			// matches what the log line reports.
			connEntry.setDomain(domain)
		})
		lConnRelay = w
		watchSniffer = w
		// Cover early returns before RelayTCP starts (dial failure); once the
		// relay begins, watchSniffer.Finish() reports an empty domain if no
		// sniff verdict arrived before the relay ended.
		defer w.Release()
	} else {
		LogDial(src, dst, sniffedDomain, dialOption, networkType, routingResult)
	}
	// routingResult is not used in following code, recycle it earlier.
	RecycleBpfRoutingResult(routingResult)
	routingResult = nil

	if rConn == nil {
		ctx, cancel := context.WithTimeout(dialParent, consts.DefaultDialTimeout)
		defer cancel()
		var err error
		rConn, err = dialOption.Dialer.DialContext(ctx, "tcp", dialOption.DialTarget)
		if err != nil {
			if c.ctx != nil && c.ctx.Err() != nil {
				return nil
			}
			// TODO: UDP 是不是也有Direct Outbound出问题的情况?
			// TODO: Control Plane Routing?
			// TODO: 哪些错误说明节点不工作或GFW在工作?
			// TCP: Connection Reset / Connection Refused
			return reportRelayOrDialError("DialContext", "failed to DialContext", err,
				dialOption.Dialer, dialOption.Outbound.Name, src, dst, sniffedDomain, labels)
		}
	}

	// Register the (lConnRelay, rConn) pair so that AbortConns can close
	// BOTH sides of the relay when the dialer transitions alive -> not
	// alive. Closing lConn is what unblocks a relay goroutine stuck in a
	// blocking Write(lConn); rConn close alone can't reach it.
	dialOption.Dialer.RegisterConn(lConnRelay, rConn)
	defer dialOption.Dialer.UnregisterConn(rConn)
	// Make the registry entry closable: from here on, DELETE /api/connections/
	// {id} closes both halves of the relay (see tcpRelayConn). Storing before
	// the not-alive bail-out below keeps "connection exists but nothing to
	// close" window as short as possible.
	if connEntry != nil {
		connEntry.conn.Store(&ConnRef{Conn: &tcpRelayConn{client: lConn, remote: rConn}})
	}

	// Defensive: if the dialer flipped to not-alive between Select() and
	// RegisterConn, don't leave a "zombie" conn in the registry that would
	// only get cleaned up by the next AbortConns cycle. Bail immediately
	// instead. The defers above will still unregister rConn; we skip the
	// Inc/Dec pair entirely because the relay never actually started.
	// We also have to close lConnRelay ourselves here: the normal path
	// closes it via `defer rLogConn.Close()` (which is registered further
	// down), but that defer doesn't exist yet at this point in the flow,
	// so without an explicit Close the local socket would leak until GC
	// (and the client side would never see the close).
	//
	// Return a wrapped error rather than nil so this race is observable
	// in the log: the connection died for a known reason (dialer went
	// away), not because of an upstream/network failure. We do NOT bump
	// ErrorCount or call ReportUnavailable — the connectivity check
	// already did both when the dialer transitioned alive -> not-alive.
	if dialOption.Dialer.Closed() || (dialOption.Dialer.NeedAliveState() && !dialOption.Dialer.Alive()) {
		if hasRaceWin {
			pool.PutBuffer(raceWin.firstBuf)
		}
		rConn.Close()
		rConn = nil
		lConn.Close()
		return common.Errf("conn discarded due to dialer %q (outbound=%q) became not-alive",
			dialOption.Dialer.Name, dialOption.Outbound.Name)
	}

	activeConnectionsCounter := common.Metrics.ActiveConnections.With5(labels)
	activeConnectionsCounter.Inc()
	defer activeConnectionsCounter.Dec()

	// Only allocate a trafficLogger closure when traffic logging is enabled;
	// connEntry counters are updated directly inside TrafficLogConn without
	// closure allocation or per-chunk direction string comparison.
	var onTraffic func(dir string, n int64)
	if tl := c.trafficLogger.Load(); tl != nil {
		srcStr := src.Addr().String()
		dstStr := dialOption.DialTarget
		onTraffic = func(dir string, n int64) {
			tl.Log(srcStr, dstStr, dir, n)
		}
	}
	rConnForRelay := rConn
	if hasRaceWin && raceWin.firstEOF {
		rConnForRelay = newEOFReadConn(rConn)
	}
	// Post-dial round trip for the dashboard is measured inline by TrafficLogConn:
	// the first client payload written -> the first upstream bytes read back.
	rLogConn := NewTrafficLogConn(rConnForRelay, common.Metrics.TrafficBytes.With5(labels), connEntry, onTraffic)
	var rttOutbound *outbound.DialerGroup
	if !dialOption.FallbackDialer {
		rttOutbound = dialOption.Outbound
	}
	rLogConn.EnableRTT([4]string{labels[0], labels[1], labels[2], labels[4]}, rttOutbound)
	rConnOwnedByRelay = true
	defer rLogConn.Close()

	if hasRaceWin {
		rLogConn.RecordInitialExchange(raceHelloBytes, int64(raceWin.firstN), raceWin.rtt)
		_ = lConn.SetWriteDeadline(time.Now().Add(DefaultTCPWriteTimeout))
		_, werr := lConn.Write(raceWin.firstBuf[:raceWin.firstN])
		_ = lConn.SetWriteDeadline(time.Time{})
		pool.PutBuffer(raceWin.firstBuf)
		if werr != nil {
			// Local client dropped/reset mid-handshake (routine for browser
			// preconnects / happy-eyeballs). Match RelayTCP's r -> l write
			// handling: never charge ErrorCount or ReportUnavailable against
			// the healthy winning upstream dialer.
			if log.IsLevelEnabled(log.DebugLevel) && !errors.Is(werr, net.ErrClosed) {
				log.WithStr("dialer", dialOption.Dialer.Name).
					WithError(werr).
					Debug("failed to write raced TLS response to local client")
			}
			return nil
		}
	}

	// Relay
	if watchSniffer != nil {
		defer watchSniffer.Finish()
	}
	if err := RelayTCP(lConnRelay, rLogConn); err != nil {
		return reportRelayOrDialError("RelayTCP", "failed to RelayTCP", err,
			dialOption.Dialer, dialOption.Outbound.Name, src, dst, sniffedDomain, labels)
	}
	// case strings.HasSuffix(err.Error(), "write: broken pipe"),
	// 	strings.HasSuffix(err.Error(), "i/o timeout"),
	// 	strings.HasPrefix(err.Error(), "EOF"),
	// 	strings.HasSuffix(err.Error(), "connection reset by peer"),
	// 	strings.HasSuffix(err.Error(), "canceled by local with error code 0"),
	// 	strings.HasSuffix(err.Error(), "canceled by remote with error code 0"):
	return nil
}

const (
	// relayInitialBufSize is the relay's starting buffer (for r2l) and its
	// shrink floor: 64 bytes keeps an idle connection's footprint minimal.
	relayInitialBufSize = 64
	// relayL2RInitialBufSize starts l2r (client-to-remote) reads at 2 KiB so a
	// TLS ClientHello or HTTP request header fits in the very first read and
	// hits WatchOnlyConnSniffer's zero-alloc fast path in a single syscall.
	relayL2RInitialBufSize = 2048
	// relayMaxBufSize caps the relay buffer (same as io.Copy's 32K).
	relayMaxBufSize = 32 * 1024
	// relayShrinkAfter is the number of consecutive small reads (< curSize/2)
	// before stepping down the relay buffer size, avoiding thrashing between
	// 32 KiB and 64 B on intermittent small frames (e.g. HTTP/2 PING/WINDOW_UPDATE).
	relayShrinkAfter = 8
	// relayDeadlineArmInterval throttles SetReadDeadline / SetWriteDeadline
	// syscalls/runtime-timer mutations on active high-throughput TCP streams.
	relayDeadlineArmInterval = time.Second
)

// nextRelayBufSizeStep returns the relay buffer size to use after reading n
// bytes into a buffer of cur bytes, growing by growFactor when a read filled
// the buffer completely (n == cur) and shrinking down to relayInitialBufSize
// once reads use less than half of cur.
func nextRelayBufSizeStep(cur, n, growFactor int) int {
	if n == cur && cur < relayMaxBufSize {
		return min(cur*growFactor, relayMaxBufSize)
	}
	for cur > relayInitialBufSize && n < cur>>1 {
		cur = cur >> 1
	}
	return cur
}

// nextRelayBufSize returns the relay buffer size to use after reading n bytes
// into a buffer of cur bytes (2x growth step).
func nextRelayBufSize(cur, n int) int {
	return nextRelayBufSizeStep(cur, n, 2)
}

// relayDirection relays src -> dst starting at relayInitialBufSize.
func relayDirection(dst, src net.Conn, readIdle *atomic.Int64) error {
	return relayDirectionWithBuf(dst, src, readIdle, relayInitialBufSize, 2)
}

// relayDirectionWithBuf relays src -> dst. readIdle is the caller-shared read
// bound for this relay session: every re-arm takes time.Now().Add(its
// current value). RelayTCP initializes it before starting any goroutine; when
// either direction ends with a clean io.EOF, it clamps readIdle down to
// DefaultHalfCloseIdleTimeout and immediately arms dst's read deadline (even
// when dst implements CloseWriter) so a silent peer cannot park the opposite
// goroutine on the 60-minute idle timeout. Non-EOF teardowns (write errors,
// timeouts, io.ErrClosedPipe, net.ErrClosed) close dst immediately.
// Callers must store a positive value before arming a relay: a zero or
// negative bound expires immediately.
var (
	relayClockBase     = time.Now()
	relayClockOnce     sync.Once
	relayClockCoarseNs atomic.Int64
)

func clampRelayReadIdle(readIdle *atomic.Int64, bound time.Duration) {
	b := int64(bound)
	for {
		cur := readIdle.Load()
		if cur <= b {
			return
		}
		if readIdle.CompareAndSwap(cur, b) {
			return
		}
	}
}

func relayDeadlineWithSlack(d time.Duration) time.Duration {
	if d >= 5*relayDeadlineArmInterval {
		return d + relayDeadlineArmInterval
	}
	return d
}

type relayReadDeadline struct {
	lastArmNs int64
	lastIdle  time.Duration
}

// arm refreshes src's read deadline at most once per relayDeadlineArmInterval
// (or immediately when readIdle shrinks, or on every read for sub-interval
// timeouts). A single post-set re-check prevents overwriting a concurrent
// half-close clamp that landed between reading readIdle and calling
// SetReadDeadline.
func (d *relayReadDeadline) arm(src net.Conn, readIdle *atomic.Int64) {
	idle := time.Duration(readIdle.Load())
	var coarse int64
	if idle >= relayDeadlineArmInterval {
		coarse = relayCoarseNowNs()
		if d.lastArmNs != 0 && idle >= d.lastIdle && coarse-d.lastArmNs < int64(relayDeadlineArmInterval) {
			return
		}
	}
	src.SetReadDeadline(time.Now().Add(relayDeadlineWithSlack(idle)))
	d.lastArmNs = coarse // 0 for sub-interval timeouts so the next read re-arms
	d.lastIdle = idle
	// Dekker check with the peer's clamp->SetReadDeadline(10s): if the peer
	// clamped before this Load, we re-set 10s; if after, its SetReadDeadline
	// runs strictly after ours above. Either way, 10s wins.
	if cur := time.Duration(readIdle.Load()); cur < idle {
		src.SetReadDeadline(time.Now().Add(relayDeadlineWithSlack(cur)))
		d.lastIdle = cur
		if cur < relayDeadlineArmInterval {
			d.lastArmNs = 0
		}
	}
}

type relayWriteDeadline struct {
	lastArmNs int64
}

func (d *relayWriteDeadline) arm(dst net.Conn, timeout time.Duration) {
	coarse := relayCoarseNowNs()
	if d.lastArmNs != 0 && coarse-d.lastArmNs < int64(relayDeadlineArmInterval) {
		return
	}
	dst.SetWriteDeadline(time.Now().Add(relayDeadlineWithSlack(timeout)))
	d.lastArmNs = coarse
}

// relayCoarseNowNs returns a monotonic nanosecond timestamp (offset from
// relayClockBase, always >= 1) refreshed every 250ms by a single shared ticker,
// avoiding two time.Now() calls per 32 KiB chunk in relayDirectionWithBuf.
func relayCoarseNowNs() int64 {
	relayClockOnce.Do(func() {
		relayClockCoarseNs.Store(int64(time.Since(relayClockBase)) + 1)
		go func() {
			ticker := time.NewTicker(250 * time.Millisecond)
			defer ticker.Stop()
			for range ticker.C {
				relayClockCoarseNs.Store(int64(time.Since(relayClockBase)) + 1)
			}
		}()
	})
	return relayClockCoarseNs.Load()
}

func relayDirectionWithBuf(dst, src net.Conn, readIdle *atomic.Int64, initBufSize, growFactor int) error {
	// As `io.Copy` uses a 32KB buffer.
	// See https://cs.opensource.google/go/go/+/refs/tags/go1.21.5:src/io/io.go;l=419
	// Uses a smaller buffer for less memory blooming. And 2K is enough for tcp dns.
	curSize := initBufSize
	smallReads := 0
	buf := pool.GetBuffer(curSize)
	defer func() { pool.PutBuffer(buf) }()
	var (
		readDL  relayReadDeadline
		writeDL relayWriteDeadline
	)
	for {
		readDL.arm(src, readIdle)
		n, rerr := src.Read(buf)
		if n > 0 {
			writeDL.arm(dst, DefaultTCPWriteTimeout)
			_, werr := dst.Write(buf[:n])
			if werr != nil {
				_ = dst.Close()
				if errors.Is(werr, net.ErrClosed) || errors.Is(werr, io.ErrClosedPipe) {
					return nil
				}
				return werr
			}
			if n == curSize && curSize < relayMaxBufSize {
				smallReads = 0
				if next := nextRelayBufSizeStep(curSize, n, growFactor); next != curSize {
					pool.PutBuffer(buf)
					buf = pool.GetBuffer(next)
					curSize = next
				}
			} else if curSize > relayInitialBufSize && n < curSize>>1 {
				smallReads++
				if smallReads >= relayShrinkAfter {
					smallReads = 0
					if next := nextRelayBufSizeStep(curSize, n, growFactor); next != curSize {
						pool.PutBuffer(buf)
						buf = pool.GetBuffer(next)
						curSize = next
					}
				}
			} else {
				smallReads = 0
			}
		}
		if rerr != nil {
			// Only a clean io.EOF is a true half-close. Timeout, net.ErrClosed,
			// and io.ErrClosedPipe (smux stream/session teardown) mean the
			// tunnel is dead: suppress error logging but close dst immediately
			// so the opposite goroutine cannot remain parked on a silent peer.
			if !errors.Is(rerr, io.EOF) {
				_ = dst.Close()
				var netErr net.Error
				if (errors.As(rerr, &netErr) && netErr.Timeout()) || errors.Is(rerr, io.ErrClosedPipe) || errors.Is(rerr, net.ErrClosed) {
					return nil
				}
				return rerr
			}
			break
		}
	}
	clampRelayReadIdle(readIdle, DefaultHalfCloseIdleTimeout)
	// Arm the peer's half-close read deadline before CloseWrite: on a
	// stalled smux session, CloseWrite can block up to openCloseTimeout
	// (30s) sending cmdFIN.
	dst.SetReadDeadline(time.Now().Add(time.Duration(readIdle.Load())))
	if writeCloser, ok := dst.(netproxy.CloseWriter); ok {
		_ = writeCloser.CloseWrite()
	}
	return nil
}

// Error1 is the error from lConn to rConn
// Error2 is the error from rConn to lConn
// relayMonotonicNano returns positive monotonic nanoseconds since process
// start (>= 1, keeping 0 as the "not yet written" sentinel) so RTT samples are
// immune to wall-clock NTP/RTC jumps.
func relayMonotonicNano() int64 {
	return time.Since(relayClockBase).Nanoseconds() + 1
}

// tcpRelayConn is what DELETE /api/connections/<id> closes for a proxied TCP
// connection: both halves of the relay. Closing only the dialer-side conn is
// not enough: once the upstream direction has ended cleanly (EOF), the relay
// goroutine blocked reading the client keeps waiting for its idle deadline
// (DefaultTCPIdleTimeout = 60 minutes), so the row would stay in the table and
// the connection would look un-closeable. Closing the client side unblocks
// that read, the relay returns and the registry entry is removed.
type tcpRelayConn struct {
	// client is the accepted socket. The relay may read it through a sniff
	// wrapper, but those delegate their Read to this socket, so closing it
	// unblocks the relay without triggering the wrapper's own Close side
	// effects (the watch-only wrapper logs a dial with an empty domain when
	// closed before the peer spoke).
	client net.Conn
	remote net.Conn // dialer side
}

func (c *tcpRelayConn) Close() error {
	cerr := c.client.Close()
	rerr := c.remote.Close()
	if !closeErrIgnorable(cerr) {
		return cerr
	}
	if !closeErrIgnorable(rerr) {
		return rerr
	}
	return nil
}

// closeErrIgnorable reports whether a net.Conn.Close error only says the
// connection/stream was already dead. QUIC transports (TUIC, ...) return
// "close called for canceled stream N" when the peer already sent
// STOP_SENDING/closed its side; smux / proxy streams return io.ErrClosedPipe
// ("io: read/write on closed pipe") when the side was already gone; the stream
// is gone and the relay still tears down, so the API must not report a failed
// close for it (the connection is in fact closed, the panel would otherwise
// alert "关闭失败" for a close that worked).
func closeErrIgnorable(err error) bool {
	if err == nil {
		return true
	}
	if errors.Is(err, net.ErrClosed) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrClosedPipe) {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "use of closed network connection") ||
		strings.Contains(msg, "close called for canceled stream")
}

func RelayTCP(lConn, rConn net.Conn) error {
	var (
		r2lErr   error
		l2rErr   error
		errState atomic.Int32
		readIdle atomic.Int64
		wg       sync.WaitGroup
	)
	readIdle.Store(int64(DefaultTCPIdleTimeout))
	wg.Go(func() {
		// r2l starts at 64B to keep idle footprint tiny and ramps up 4x on
		// full reads (64 -> 256 -> 1024 -> 4096 -> 16384 -> 32768).
		e := relayDirectionWithBuf(lConn, rConn, &readIdle, relayInitialBufSize, 4) // rConn -> lConn
		if e != nil {
			if errState.CompareAndSwap(0, 1) {
				r2lErr = e
			}
		}
	})
	// l2r starts at 2 KiB so TLS ClientHello / HTTP Host fits in the first
	// read and triggers WatchOnlyConnSniffer's zero-alloc fast path.
	e := relayDirectionWithBuf(rConn, lConn, &readIdle, relayL2RInitialBufSize, 2) // lConn -> rConn
	if e != nil {
		if errState.CompareAndSwap(0, 2) {
			l2rErr = e
		}
	}
	wg.Wait()

	switch errState.Load() {
	case 1: // r -> l
		errMsg := r2lErr.Error()
		switch {
		case strings.Contains(errMsg, "write:"): // lConn Write
			return nil
		case strings.HasSuffix(errMsg, "canceled by local with error code 0"),
			strings.HasSuffix(errMsg, "canceled by remote with error code 0"):
			return nil
		default:
			return common.In("rConn -> lConn Relay").Wrap(r2lErr)
		}
	case 2: // l -> r
		if errors.Is(l2rErr, io.EOF) {
			return nil
		}
		errMsg := l2rErr.Error()
		switch {
		case strings.HasSuffix(errMsg, "canceled by remote with error code 0"), // rConn closed
			strings.Contains(errMsg, "read:"): // lConn Read
			return nil
		default:
			return common.In("lConn -> rConn Relay").Wrap(l2rErr)
		}
	}
	return nil
}
