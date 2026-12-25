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
	"github.com/daeuniverse/dae/component/sniffing"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/pool"
	dnsmessage "github.com/miekg/dns"
	log "github.com/sirupsen/logrus"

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
	queryInfo := dnsQueryInfo(data)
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
		dnsRcodeSet(dataToWrite, dnsmessage.RcodeServerFailure)
	}
	if queryInfo.qname == "" {
		log.Warnln("Failed to handle tcp dns request: empty qname")
		servFail()
	} else if dc == nil {
		log.Errorln("Failed to handle tcp dns request: dns controller not initialized")
		servFail()
	} else if err = dc.resolveQuery(data, dq, queryInfo, respData); err != nil {
		log.Errorf("Failed to handle tcp dns request: %v", err)
		servFail()
	} else if respData.respData == nil || !dnsResponse(respData.respData) {
		log.Warnln("tcp dns lookup produced no usable answer; answered SERVFAIL")
		servFail()
	} else {
		dataToWrite = respData.respData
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
	var watchOnlyTimeout time.Duration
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
		if needsBlockingSniff(consts.OutboundIndex(routingResult.Outbound), globalCfg.rerouteMode, globalCfg.dialTargetOverride) {
			// ConnSniffer should be used later, so we cannot close it now.
			sniffer := sniffing.NewConnSniffer(lConn, sniffingTimeout)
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
			watchOnlyTimeout = sniffingTimeout
		}
	}
	// Route
	if err := c.RouteDialOption(src, dst, sniffedDomain, networkType, routingResult, dialOption); err != nil {
		return err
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
		w := sniffing.NewWatchOnlyConnSniffer(lConn, watchOnlyTimeout, func(domain string) {
			LogDial(src, dst, domain, &dialOptSnap, networkType, &snap)
			// The connection table learned nothing about the domain on this
			// path: the entry was registered at accept time and the dial
			// started before the peer spoke. Publish it now so the table
			// matches what the log line reports.
			connEntry.setDomain(domain)
		})
		lConnRelay = w
		// The relay can end without a sniff verdict (peer closes early,
		// unknown protocol); the wrapper's Close only runs on the
		// decided path, so release the sniffer's pooled buffer here.
		defer w.Release()
	} else {
		LogDial(src, dst, sniffedDomain, dialOption, networkType, routingResult)
	}
	// routingResult is not used in following code, recycle it eariler.
	RecycleBpfRoutingResult(routingResult)
	routingResult = nil

	ctx, cancel := context.WithTimeout(context.TODO(), consts.DefaultDialTimeout)
	defer cancel()
	rConn, err := dialOption.Dialer.DialContext(ctx, "tcp", dialOption.DialTarget)
	if err != nil {
		// TODO: UDP 是不是也有Direct Outbound出问题的情况?
		// TODO: Control Plane Routing?
		// TODO: 哪些错误说明节点不工作或GFW在工作?
		// TCP: Connection Reset / Connection Refused
		isNetError, isClosed, isTimeout, isTemporary := GetNetErrorInfo(err)
		if isClosed {
			return nil
		}
		if !isNetError || (!isTimeout && dialOption.Dialer.NeedAliveState()) {
			err = common.
				In("DialContext").
				With("Is NetError", isNetError).
				With("Is Temporary", isTemporary).
				With("Is Timeout", isTimeout).
				With("Outbound", dialOption.Outbound.Name).
				With("Dialer", dialOption.Dialer.Name).
				With("src", src.String()).
				With("dst", dst.String()).
				With("domain", sniffedDomain).
				Wrapf(err, "failed to DialContext")
			common.Metrics.ErrorCount.With5(labels).Inc()
			if !isNetError {
				return err
			}
			// Must be !isTimeout && dialOption.Dialer.NeedAliveState()
			dialOption.Dialer.ReportUnavailable()
			return err
		}
		return nil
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
		rConn.Close()
		lConnRelay.Close()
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
	// Post-dial round trip for the dashboard: the first client payload written
	// to the proxy stream -> the first upstream bytes read back after it.
	rConnWithRTT := &rttConn{Conn: rConn, report: func(d time.Duration) {
		ms := max(d.Milliseconds(), 1)
		common.Metrics.ConnRTTMs.With4([4]string{labels[0], labels[1], labels[2], labels[4]}).Set(ms)
		if connEntry != nil {
			connEntry.rttMS.Store(ms)
		}
	}}
	rLogConn := NewTrafficLogConn(rConnWithRTT, common.Metrics.TrafficBytes.With5(labels), connEntry, onTraffic)
	defer rLogConn.Close()

	// Relay
	if err := RelayTCP(lConnRelay, rLogConn); err != nil {
		isNetError, isClosed, isTimeout, isTemporary := GetNetErrorInfo(err)
		if isClosed {
			return nil
		}
		if !isNetError || (!isTimeout && dialOption.Dialer.NeedAliveState()) {
			err = common.
				In("RelayTCP").
				With("Is NetError", isNetError).
				With("Is Temporary", isTemporary).
				With("Is Timeout", isTimeout).
				With("Outbound", dialOption.Outbound.Name).
				With("Dialer", dialOption.Dialer.Name).
				With("src", src.String()).
				With("dst", dst.String()).
				With("domain", sniffedDomain).
				Wrapf(err, "failed to RelayTCP")
			common.Metrics.ErrorCount.With5(labels).Inc()
			if !isNetError {
				return err
			}
			// Must be !isTimeout && dialOption.Dialer.NeedAliveState()
			dialOption.Dialer.ReportUnavailable()
			return err
		}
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
// current value). RelayTCP initializes it before starting any goroutine
// and drops it to DefaultHalfCloseIdleTimeout after a clean l2r end —
// without that drop, data still in flight when the client disconnects
// keeps resurrecting the idle timeout, and a peer that then goes silent
// without FIN parks this relay for the whole hour. Callers must store a
// positive value before arming a relay: a zero or negative bound expires
// immediately.
var (
	relayClockBase     = time.Now()
	relayClockOnce     sync.Once
	relayClockCoarseNs atomic.Int64
)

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
	var err error
	curSize := initBufSize
	smallReads := 0
	buf := pool.GetBuffer(curSize)
	var lastReadArmNs int64
	var lastReadArm time.Time
	var lastReadIdle time.Duration
	var lastWriteArmNs int64
	for {
		idle := time.Duration(readIdle.Load())
		if idle < relayDeadlineArmInterval {
			// Short-timeout path (e.g. unit tests): arm at most every idle/2
			// (or on every read if idle <= 0) so active flows with idle < 1s
			// never hit an expired read deadline before 1s elapses.
			now := time.Now()
			armInterval := idle / 2
			if lastReadArm.IsZero() || idle < lastReadIdle || armInterval <= 0 || now.Sub(lastReadArm) >= armInterval {
				src.SetReadDeadline(now.Add(idle))
				lastReadArm = now
				lastReadArmNs = 0
				lastReadIdle = idle
			}
		} else {
			coarse := relayCoarseNowNs()
			if lastReadArmNs == 0 || idle < lastReadIdle || coarse-lastReadArmNs >= int64(relayDeadlineArmInterval) {
				now := time.Now()
				slack := time.Duration(0)
				if idle >= 5*relayDeadlineArmInterval {
					slack = relayDeadlineArmInterval
				}
				src.SetReadDeadline(now.Add(idle + slack))
				lastReadArm = now
				lastReadArmNs = coarse
				lastReadIdle = idle
			}
		}
		n, rerr := src.Read(buf)
		if n > 0 {
			coarse := relayCoarseNowNs()
			if lastWriteArmNs == 0 || coarse-lastWriteArmNs >= int64(relayDeadlineArmInterval) {
				wNow := time.Now()
				slack := time.Duration(0)
				if DefaultTCPWriteTimeout >= 5*relayDeadlineArmInterval {
					slack = relayDeadlineArmInterval
				}
				dst.SetWriteDeadline(wNow.Add(DefaultTCPWriteTimeout + slack))
				lastWriteArmNs = coarse
			}
			_, werr := dst.Write(buf[:n])
			if werr != nil {
				if errors.Is(werr, net.ErrClosed) {
					err = nil
				} else {
					err = werr
				}
				break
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
			// Timeout / EOF / Closed is normal.
			// io.ErrClosedPipe is the canonical smux stream/session-closed
			// signal (multiplexed streams die in bulk when a session or a
			// dialer abort tears them down) — same normal-termination class
			// as a plain conn's EOF/net.ErrClosed.
			if netErr, ok := rerr.(net.Error); ok && netErr.Timeout() {
				err = nil
			} else if rerr == io.EOF || rerr == io.ErrClosedPipe {
				err = nil
			} else if errors.Is(rerr, net.ErrClosed) {
				err = nil
			} else {
				err = rerr
			}
			break
		}
	}
	pool.PutBuffer(buf)
	if err != nil {
		dst.Close()
	} else if writeCloser, ok := dst.(netproxy.CloseWriter); ok {
		writeCloser.CloseWrite()
	} else {
		dst.SetReadDeadline(time.Now().Add(DefaultHalfCloseIdleTimeout))
	}
	return err
}

// Error1 is the error from lConn to rConn
// Error2 is the error from rConn to lConn
// rttConn measures one proxied TCP connection's post-dial round trip: the time
// from the first client payload written to the proxy stream to the first
// upstream bytes read back after it. That is a real data round trip through the
// proxy (for a TLS flow, ClientHello -> ServerHello, i.e. ~1 RTT), unlike the
// session handshake (TCP + TLS, ~2 RTT) or the connectivity check (dial + DNS
// round trip). Each connection reports at most once; unsolicited upstream data
// (server-first protocols) is ignored until the client has sent something.
// relayMonotonicNano returns positive monotonic nanoseconds since process
// start (>= 1, keeping 0 as the "not yet written" sentinel) so RTT samples are
// immune to wall-clock NTP/RTC jumps.
func relayMonotonicNano() int64 {
	return time.Since(relayClockBase).Nanoseconds() + 1
}

type rttConn struct {
	net.Conn
	firstWrite atomic.Int64 // monotonic ns from relayMonotonicNano(); 0 = none yet
	done       atomic.Bool
	report     func(time.Duration)
}

func (c *rttConn) Write(p []byte) (int, error) {
	var stamped int64
	if len(p) > 0 && !c.done.Load() && c.firstWrite.Load() == 0 {
		ts := relayMonotonicNano()
		if c.firstWrite.CompareAndSwap(0, ts) {
			stamped = ts
		}
	}
	n, err := c.Conn.Write(p)
	if n == 0 && stamped != 0 && !c.done.Load() {
		c.firstWrite.CompareAndSwap(stamped, 0)
	}
	return n, err
}

// CloseWrite forwards the half-close to the underlying conn when it supports it.
// Without this method the wrapper would hide netproxy.CloseWriter from
// TrafficLogConn (which type-asserts its inner conn), so every half-close of a
// connection that can really half-close (a direct TCP socket, CloseWriter-capable
// proxy streams) would silently degrade to the read-deadline fallback. An inner
// that cannot half-close keeps the same fallback TrafficLogConn uses.
func (c *rttConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Conn.SetReadDeadline(time.Now().Add(DefaultHalfCloseIdleTimeout))
}

func (c *rttConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 && !c.done.Load() {
		if w := c.firstWrite.Load(); w > 0 && c.done.CompareAndSwap(false, true) {
			c.report(time.Duration(relayMonotonicNano() - w))
		}
	}
	return n, err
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
// STOP_SENDING/closed its side; the stream is gone and the relay still tears
// down, so the API must not report a failed close for it.
func closeErrIgnorable(err error) bool {
	if err == nil {
		return true
	}
	if errors.Is(err, net.ErrClosed) || errors.Is(err, io.EOF) {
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
	} else {
		// The l2r direction ended without error: the relay half-closed
		// the peer (CloseWriter) or armed the fallback bound. From now on
		// the r2l re-arms are clamped to the half-close bound.
		readIdle.Store(int64(DefaultHalfCloseIdleTimeout))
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
		if l2rErr == io.EOF {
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
