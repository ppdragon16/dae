/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	log "github.com/daeuniverse/dae/pkg/logger"
	"github.com/daeuniverse/dae/pkg/logger/fastlog"
	"golang.org/x/sys/unix"
)

type DialOption struct {
	DialTarget        string
	Dialer            *dialer.Dialer
	Outbound          *outbound.DialerGroup
	FallbackIpVersion bool
	FallbackDialer    bool
	// Mark          uint32
}

func (o *DialOption) metricLabels(networkType *common.NetworkType) [5]string {
	return [5]string{
		o.Outbound.Name,
		o.Dialer.Property.SubscriptionTag,
		o.Dialer.Name,
		networkType.String(),
		o.Dialer.MetricID(),
	}
}

var dialOptionPool = sync.Pool{New: func() any { return &DialOption{} }}

func ObtainDialOption() *DialOption {
	v := dialOptionPool.Get()
	return v.(*DialOption)
}

func RecycleDialOption(option *DialOption) {
	*option = DialOption{}
	dialOptionPool.Put(option)
}

// reportRelayOrDialError classifies a dial/relay error, bumps ErrorCount, and
// notifies the dialer when a non-timeout net.Error indicates unavailability.
// Returns (wrappedErr, true) if handled (including nil for closed/ignored errors).
func reportRelayOrDialError(
	op, msg string,
	err error,
	d *dialer.Dialer,
	outboundName string,
	src, dst netip.AddrPort,
	domain string,
	labels [5]string,
) error {
	isNetError, isClosed, isTimeout, isTemporary := GetNetErrorInfo(err)
	if isClosed {
		return nil
	}
	if !isNetError || (!isTimeout && d.NeedAliveState()) {
		e := common.
			In(op).
			With("Is NetError", isNetError).
			With("Is Temporary", isTemporary).
			With("Is Timeout", isTimeout)
		if outboundName != "" {
			e = e.With("Outbound", outboundName)
		}
		e = e.With("Dialer", d.Name)
		if src.IsValid() {
			e = e.With("src", src.String()).With("dst", dst.String()).With("domain", domain)
		}
		err = e.Wrapf(err, "%s", msg)
		common.Metrics.ErrorCount.With5(labels).Inc()
		if isNetError {
			// Must be !isTimeout && d.NeedAliveState()
			d.ReportUnavailable()
		}
		return err
	}
	return nil
}

// GetNetErrorInfo decomposes an error into orthogonal net.Error properties.
// isNetError:  true if err implements net.Error.
// isClosed:    true if err wraps net.ErrClosed ("use of closed network connection").
// isTimeout:   true if netErr.Timeout().
// isTemporary: true if netErr.Temporary().
// All fields are false when isNetError is false.
func GetNetErrorInfo(err error) (isNetError bool, isClosed bool, isTimeout bool, isTemporary bool) {
	netErr, ok := errors.AsType[net.Error](err)
	if !ok {
		return false, false, false, false
	}
	//lint:ignore SA1019 Temporary is the upstream classification this helper
	// has always reported; callers only branch logs/relay behaviour on it, and
	// replacing it changes semantics rather than fixing anything.
	return true, errors.Is(err, net.ErrClosed), netErr.Timeout(), netErr.Temporary()
}

func (c *ControlPlane) RouteDialOption(
	src, dst netip.AddrPort,
	domain string,
	networkType *common.NetworkType,
	routingResult *bpfRoutingResult,
	dialOptionOut *DialOption) (err error) {
	if c.closed.Load() {
		return context.Canceled
	}
	outboundIndex := consts.OutboundIndex(routingResult.Outbound)
	// A new connection may carry a verdict for a removed outbound from a
	// cached result (or from rules not yet rebuilt when this connection was
	// classified). Its id is still reserved but no current rule selects it:
	// re-evaluate with the userspace matcher instead of dialing a retired
	// group or failing the connection.
	if c.outboundTable().isRetired(outboundIndex) {
		if log.IsLevelEnabled(log.DebugLevel) {
			log.WithField("outboundId", uint8(outboundIndex)).Debugln("Routing result names a retired outbound; rerouting in control plane")
		}
		outboundIndex = consts.OutboundControlPlaneRouting
	}
	// mark := p.routingResult.Mark

	globalCfg := c.runtimeConfig()
	sv := c.newSniffVerifyState(globalCfg.sniffVerifyMode, src, dst, domain, routingResult)
	switch {
	case globalCfg.rerouteMode == consts.RerouteMode_Force,
		globalCfg.rerouteMode == consts.RerouteMode_WhileNeed && outboundIndex != consts.OutboundControlPlaneRouting && sv.shouldReroute():
		outboundIndex = consts.OutboundControlPlaneRouting
	}

	switch outboundIndex {
	case consts.OutboundDirect:
	case consts.OutboundControlPlaneRouting:
		domain_ := ""
		if sv.isVerified() {
			domain_ = domain
		}
		// if outboundIndex, mark, _, err = c.Route(p.Src, p.Dest, p.Domain, p.networkType.L4Proto.ToL4ProtoType(), p.routingResult); err != nil {
		if outboundIndex, _, _, err = c.Route(src, dst, domain_, networkType.L4Proto.ToL4ProtoType(), routingResult); err != nil {
			return
		}
		if log.IsLevelEnabled(log.TraceLevel) {
			log.Tracef("outbound: %v => <Control Plane Routing>",
				outboundIndex.String(),
			)
		}
	default:
	}
	table := c.outboundTable()
	if table.isRetired(outboundIndex) {
		// The userspace matcher can still return a retired id in the short
		// window between publishing the new outbound table and rebuilding the
		// routing rules. Fail closed rather than resolving the id to a group
		// that may be reused later.
		err = common.Errf("outbound id %v is retired", outboundIndex)
		return
	}
	groups := table.groups
	if int(outboundIndex) >= len(groups) {
		if len(groups) == int(consts.OutboundUserDefinedMin) {
			err = common.Errf("traffic was dropped due to no-load configuration")
			return
		}
		err = common.Errf("outbound id from bpf is out of range: %v not in [0, %v]", outboundIndex, len(groups)-1)
		return
	}
	// Handles outbound redirects
	if redirected, exists := c.lookupOutboundRedirect(outboundIndex); exists {
		outboundIndex = redirected
	}
	if int(outboundIndex) >= len(groups) || groups[outboundIndex] == nil {
		err = common.Errf("outbound id from bpf has no live outbound: %v", outboundIndex)
		return
	}
	outbound := groups[outboundIndex]
	// Notes: no need to override target for direct.
	// Don't override for udp, this fixes a problem that quic connection to google servers.
	// Reproduce: docker run --rm --name curl-http3 ymuski/curl-http3 curl --http3 -o /dev/null -v -L https://i.ytimg.com
	shouldOverride := globalCfg.dialTargetOverride &&
		outboundIndex != consts.OutboundDirect &&
		networkType.L4Proto != consts.L4ProtoStr_UDP &&
		sv.isVerified()
	dialTarget, dialIp := chooseDialTarget(dst, domain, shouldOverride)
	dialer, fallback, err := outbound.SelectFallbackIpVersion(networkType, dialIp)
	fallbackDialer := false
	if err != nil {
		fallbackGroup := groups[globalCfg.noConnectivityOutbound]
		dialer, err = fallbackGroup.Select(networkType)
		if err != nil {
			return common.Errf("fail to get fallback dialer %v(%v): %w", fallbackGroup, globalCfg.noConnectivityOutbound, err)
		}
		fallbackDialer = true
	}
	dialOptionOut.DialTarget = dialTarget
	dialOptionOut.Dialer = dialer
	dialOptionOut.Outbound = outbound
	dialOptionOut.FallbackIpVersion = fallback
	dialOptionOut.FallbackDialer = fallbackDialer
	return nil
}

// couldBeIP reports whether s consists solely of characters that can appear
// in an IP literal (hex digits, dots and colons). It is a cheap pre-filter
// for netip.ParseAddr: ParseAddr allocates on every failure (the boxed
// parseAddrError), and the common case here is a real hostname, so we avoid
// even entering the parser for it.
func couldBeIP(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9', c == '.', c == ':',
			c >= 'a' && c <= 'f', c >= 'A' && c <= 'F':
		default:
			return false
		}
	}
	return true
}

// chooseDialTarget decides what the exit dial should connect to.
//
// domain arrives normalized by sniffing.NormalizeDomain: lowercased, without
// port and without brackets — so it is either a hostname or an IP literal
// string (sniffers extract SNI/Host verbatim and do not reject IPs; see
// VerifySniff for how an IP-literal "domain" gets verified).
//
// Rewriting to the sniffed value only makes sense for a hostname. For an IP
// literal the rewrite is a no-op in every sane case (the client dialed that
// very IP, so it equals dst), so we fall back to the original dst while
// keeping strict IP-version dialer selection (dialIp=true) — same as the
// no-domain case. This also replaces the previous hand-rolled classifier,
// which dialed bare IPv6 literals without a port (guaranteed dial failure)
// and misclassified hex-only hostnames like "beef.cafe" as IPs.
func chooseDialTarget(dst netip.AddrPort, domain string, override bool) (dialTarget string, dialIp bool) {
	if !override || domain == "" {
		return dst.String(), true
	}
	if couldBeIP(domain) {
		if _, err := netip.ParseAddr(domain); err == nil {
			return dst.String(), true
		}
	}
	var targetBuf [264]byte
	b := append(targetBuf[:0], domain...)
	b = append(b, ':')
	b = strconv.AppendUint(b, uint64(dst.Port()), 10)
	dialTarget = string(b)
	if log.IsLevelEnabled(log.DebugLevel) {
		log.WithFields(log.Fields{
			"from": dst.String(),
			"to":   dialTarget,
		}).Debugln("Rewrite dial target to domain")
	}
	return
}

type TrafficLogConn struct {
	net.Conn
	connEntry *connectionEntry
	onTraffic func(dir string, n int64)
	counter   *common.Series

	// Optional post-dial RTT measurement: first client payload written -> first
	// upstream bytes read back after it. Reported once per connection.
	// Scalars sit after pointer-bearing fields to minimize padding and GC scan size.
	rttLabels     [4]string
	rttOutbound   *outbound.DialerGroup
	onRTT         func(time.Duration) // optional hook (tests); nil updates ConnRTTMs + connEntry.rttMS + rttOutbound
	rttFirstWrite atomic.Int64        // monotonic ns from relayMonotonicNano(); 0 = none yet
	rttDone       atomic.Bool
	rttEnabled    bool
}

func NewTrafficLogConn(conn net.Conn, counter *common.Series, connEntry *connectionEntry, onTraffic func(dir string, n int64)) *TrafficLogConn {
	return &TrafficLogConn{
		Conn:      conn,
		connEntry: connEntry,
		onTraffic: onTraffic,
		counter:   counter,
	}
}

// EnableRTT turns on one-shot post-dial RTT measurement for ConnRTTMs,
// outboundGroup's latest connection RTT, and connEntry.rttMS without an extra
// wrapper allocation or closure.
func (tc *TrafficLogConn) EnableRTT(labels [4]string, outboundGroup *outbound.DialerGroup) {
	tc.rttEnabled = true
	tc.rttLabels = labels
	tc.rttOutbound = outboundGroup
}

func (tc *TrafficLogConn) recordRTT(d time.Duration) {
	if tc.onRTT != nil {
		tc.onRTT(d)
		return
	}
	ms := max(d.Milliseconds(), 1)
	common.Metrics.ConnRTTMs.With4(tc.rttLabels).Set(ms)
	tc.rttOutbound.RecordConnRTT(ms)
	tc.rttOutbound = nil
	tc.rttLabels = [4]string{}
	if tc.connEntry != nil {
		tc.connEntry.rttMS.Store(ms)
	}
}

// RecordInitialExchange accounts for an initial client-to-upstream request and
// upstream-to-client response that already occurred before RelayTCP began
// (used by TLS first-byte racing). It records upload/download traffic metrics
// and marks the one-shot post-dial RTT as completed with rtt.
func (tc *TrafficLogConn) recordBytes(up bool, n int64) {
	if tc.connEntry != nil {
		if tc.counter != nil {
			tc.counter.AddStripe(n, tc.connEntry.ID)
		}
		recordTrafficStripe(up, n, tc.connEntry.ID)
		if up {
			tc.connEntry.Up.Add(n)
		} else {
			tc.connEntry.Down.Add(n)
		}
	} else {
		if tc.counter != nil {
			tc.counter.Add(n)
		}
		recordTraffic(up, n)
	}
	if tc.onTraffic != nil {
		if up {
			tc.onTraffic("up", n)
		} else {
			tc.onTraffic("down", n)
		}
	}
}

func (tc *TrafficLogConn) RecordInitialExchange(upBytes, downBytes int64, rtt time.Duration) {
	if tc.rttEnabled && tc.rttDone.CompareAndSwap(false, true) {
		tc.recordRTT(rtt)
	}
	if upBytes > 0 {
		tc.recordBytes(true, upBytes)
	}
	if downBytes > 0 {
		tc.recordBytes(false, downBytes)
	}
}

func (tc *TrafficLogConn) CloseWrite() error {
	if cw, ok := tc.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	// Keep the same logic as in ControlPlane.relayDirection.
	return tc.Conn.SetReadDeadline(time.Now().Add(DefaultHalfCloseIdleTimeout))
}

func (tc *TrafficLogConn) Read(p []byte) (int, error) {
	n, err := tc.Conn.Read(p)
	if n > 0 {
		if tc.rttEnabled && !tc.rttDone.Load() {
			if w := tc.rttFirstWrite.Load(); w > 0 && tc.rttDone.CompareAndSwap(false, true) {
				tc.recordRTT(time.Duration(relayMonotonicNano() - w))
			}
		}
		tc.recordBytes(false, int64(n))
	}
	return n, err
}

func (tc *TrafficLogConn) Write(p []byte) (int, error) {
	var stamped int64
	if tc.rttEnabled && len(p) > 0 && !tc.rttDone.Load() && tc.rttFirstWrite.Load() == 0 {
		ts := relayMonotonicNano()
		if tc.rttFirstWrite.CompareAndSwap(0, ts) {
			stamped = ts
		}
	}
	n, err := tc.Conn.Write(p)
	if n == 0 && stamped != 0 && !tc.rttDone.Load() {
		tc.rttFirstWrite.CompareAndSwap(stamped, 0)
	}
	if n > 0 {
		tc.recordBytes(true, int64(n))
	}
	return n, err
}

func LogDial(src, dst netip.AddrPort, domain string, dialOption *DialOption, networkType *common.NetworkType, routingResult *bpfRoutingResult) {
	if !fastlog.Enabled() {
		return
	}

	outboundName := dialOption.Outbound.Name
	policy := string(dialOption.Outbound.GetSelectionPolicy())
	dialerName := dialOption.Dialer.Name

	fastlog.LogDial(
		src, dst,
		networkType.String(),
		domain,
		routingResult.Pname,
		routingResult.Mac,
		routingResult.Pid,
		routingResult.Ifindex,
		routingResult.Dscp,
		consts.OutboundIndex(routingResult.Outbound) == consts.OutboundControlPlaneRouting,
		dialOption.FallbackIpVersion,
		dialOption.DialTarget,
		dialOption.FallbackDialer,
		outboundName,
		policy,
		dialerName,
		outboundName, // originalOutbound (only used when fallback=true)
		policy,       // originalPolicy (only used when fallback=true)
		dialerName,   // fallbackDialer (only used when fallback=true)
	)
}

func (c *ControlPlane) Route(src, dst netip.AddrPort, domain string, l4proto consts.L4ProtoType, routingResult *bpfRoutingResult) (outboundIndex consts.OutboundIndex, mark uint32, must bool, err error) {
	ipVersion := consts.IpVersionFromAddr(dst.Addr())
	bSrc := src.Addr().As16()
	bDst := dst.Addr().As16()
	var bMac [16]byte
	copy(bMac[10:], routingResult.Mac[:])
	rm := c.routingMatcher.Load()
	if rm == nil {
		return 0, 0, false, errors.New("routing matcher not initialized")
	}
	return rm.Match(
		bSrc,
		bDst,
		src.Port(),
		dst.Port(),
		ipVersion,
		l4proto,
		domain,
		routingResult.Pname,
		routingResult.Ifindex,
		routingResult.Dscp,
		bMac,
	)
}

var bpfTuplesKeyPool = sync.Pool{
	New: func() any { return &bpfTuplesKey{} },
}

var bpfTcpSocketBindingPool = sync.Pool{
	New: func() any { return &bpfTcpSocketBinding{} },
}

const (
	tcpBindingChild            uint32 = 1
	tcpBindingLookupRetries           = 3
	tcpBindingLookupRetryDelay        = time.Millisecond
)

func obtainBpfTuplesKey(src, dst netip.AddrPort, l4Proto uint8) *bpfTuplesKey {
	tuples := bpfTuplesKeyPool.Get().(*bpfTuplesKey)
	tuples.Sip.U6Addr8 = src.Addr().As16()
	tuples.Dip.U6Addr8 = dst.Addr().As16()
	tuples.Sport = common.Htons(src.Port())
	tuples.Dport = common.Htons(dst.Port())
	tuples.L4proto = l4Proto
	tuples.Pad = [3]uint8{}
	return tuples
}

func recycleBpfTuplesKey(tuples *bpfTuplesKey) {
	bpfTuplesKeyPool.Put(tuples)
}

func (c *controlPlaneCore) RetrieveTCPRoutingResult(src, dst netip.AddrPort, outResult *bpfRoutingResult) error {
	if c == nil || c.bpf == nil || c.bpf.RoutingTuplesMap == nil {
		return errors.New("routing tuples map not initialized")
	}
	tuples := obtainBpfTuplesKey(src, dst, unix.IPPROTO_TCP)
	defer recycleBpfTuplesKey(tuples)
	err := c.bpf.RoutingTuplesMap.Lookup(unsafe.Pointer(tuples), unsafe.Pointer(outResult))
	runtime.KeepAlive(tuples)
	runtime.KeepAlive(outResult)
	if err != nil {
		return fmt.Errorf("reading map for tcp: key [%v, tcp, %v]: %w", src.String(), dst.String(), err)
	}
	return nil
}

// RetrieveTCPRoutingResultForConn prefers the immutable routing decision bound
// to the accepted socket FD by the root-cgroup sock_ops hook (eliminating
// 5-tuple aliasing races on rapid reuse or retransmitted SYNs), retrying briefly
// for the accept-queue-to-PASSIVE_ESTABLISHED_CB window, and falls back to
// routing_tuples_map if sock_ops is disabled or did not bind this socket.
func (c *controlPlaneCore) RetrieveTCPRoutingResultForConn(
	ctx context.Context,
	conn net.Conn,
	src, dst netip.AddrPort,
	outResult *bpfRoutingResult,
) error {
	if c == nil || !c.tcpBindingAttached.Load() {
		return c.RetrieveTCPRoutingResult(src, dst, outResult)
	}
	lookupFn := c.tcpBindingLookupFn
	if lookupFn == nil {
		if c.bpf == nil || c.bpf.TcpSocketBindingMap == nil {
			return c.RetrieveTCPRoutingResult(src, dst, outResult)
		}
		m := c.bpf.TcpSocketBindingMap
		lookupFn = func(fd int32, out *bpfTcpSocketBinding) error {
			err := m.Lookup(unsafe.Pointer(&fd), unsafe.Pointer(out))
			runtime.KeepAlive(&fd)
			runtime.KeepAlive(out)
			return err
		}
	}
	sc, ok := conn.(syscall.Conn)
	if !ok {
		return c.RetrieveTCPRoutingResult(src, dst, outResult)
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return c.RetrieveTCPRoutingResult(src, dst, outResult)
	}

	expected := obtainBpfTuplesKey(src, dst, unix.IPPROTO_TCP)
	defer recycleBpfTuplesKey(expected)
	binding := bpfTcpSocketBindingPool.Get().(*bpfTcpSocketBinding)
	defer bpfTcpSocketBindingPool.Put(binding)

	for attempt := 0; attempt < tcpBindingLookupRetries; attempt++ {
		var lookupErr error
		ctrlErr := raw.Control(func(fd uintptr) {
			lookupErr = lookupFn(int32(fd), binding)
		})
		if ctrlErr != nil {
			break
		}
		if lookupErr == nil {
			if binding.Kind == tcpBindingChild && binding.Tuples == *expected {
				*outResult = binding.Result
				return nil
			}
			break
		}
		if !errors.Is(lookupErr, ebpf.ErrKeyNotExist) || attempt+1 == tcpBindingLookupRetries {
			break
		}
		if ctx != nil {
			timer := time.NewTimer(tcpBindingLookupRetryDelay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return c.RetrieveTCPRoutingResult(src, dst, outResult)
			case <-timer.C:
			}
		} else {
			time.Sleep(tcpBindingLookupRetryDelay)
		}
	}

	return c.RetrieveTCPRoutingResult(src, dst, outResult)
}

func (c *controlPlaneCore) RetrieveUDPRoutingResult(src, dst netip.AddrPort, outResult *bpfRoutingResult) error {
	if c == nil || c.bpf == nil || c.bpf.RoutingTuplesMap == nil {
		return errors.New("routing tuples map not initialized")
	}
	tuples := obtainBpfTuplesKey(src, dst, unix.IPPROTO_UDP)
	defer recycleBpfTuplesKey(tuples)
	err := c.bpf.RoutingTuplesMap.Lookup(unsafe.Pointer(tuples), unsafe.Pointer(outResult))
	runtime.KeepAlive(tuples)
	runtime.KeepAlive(outResult)
	if err != nil {
		return fmt.Errorf("reading map for udp: key [%v, udp, %v]: %w", src.String(), dst.String(), err)
	}
	return nil
}

func (c *controlPlaneCore) closeRoutingTuplesEntry(src, dst netip.AddrPort, l4proto uint8, synSeq uint32) {
	if c.bpf == nil || c.bpf.RoutingTuplesMap == nil {
		return
	}
	tuples := obtainBpfTuplesKey(src, dst, l4proto)
	defer recycleBpfTuplesKey(tuples)

	result := ObtainBpfRoutingResult()
	defer RecycleBpfRoutingResult(result)
	err := c.bpf.RoutingTuplesMap.Lookup(unsafe.Pointer(tuples), unsafe.Pointer(result))
	runtime.KeepAlive(tuples)
	runtime.KeepAlive(result)
	if err != nil {
		return // entry doesn't exist or already closed, nothing to do
	}
	// Do not overwrite an already-closing entry or a newer TCP connection that
	// reused the same 4-tuple with a different SYN sequence number.
	if result.State != 0 || (l4proto == unix.IPPROTO_TCP && result.SynSeq != synSeq) {
		return
	}
	result.State = 1 // CLOSING — janitor will delete within 10s
	err = c.bpf.RoutingTuplesMap.Update(unsafe.Pointer(tuples), unsafe.Pointer(result), ebpf.UpdateExist)
	runtime.KeepAlive(tuples)
	runtime.KeepAlive(result)
	if err != nil {
		log.WithError(err).Errorf("closeRoutingTuplesEntry: src=%v dst=%v l4proto=%v", src, dst, l4proto)
	}
}

func RetrieveOriginalDest(oob []byte) netip.AddrPort {
	// 模拟 C 语言中的 CMSG_ALIGN 宏
	// Linux 下对齐大小通常等于指针大小 (SizeofPtr)
	const sizeofPtr = int(unsafe.Sizeof(uintptr(0)))

	for i := 0; i+unix.SizeofCmsghdr <= len(oob); {
		// 1. 获取 CMSG 头部
		h := (*unix.Cmsghdr)(unsafe.Pointer(&oob[i]))

		// 2. 严格的长度校验，防止畸形 OOB 导致无限循环
		cmsgLen := int(h.Len)
		if cmsgLen < unix.SizeofCmsghdr || i+cmsgLen > len(oob) {
			break
		}

		// 3. 提取数据部分 (严格对应 syscall.ParseSocketControlMessage 的逻辑)
		data := oob[i+unix.SizeofCmsghdr : i+cmsgLen]

		// 4. 类型判断 (使用 unix 包常量提高跨架构兼容性)
		// 注意: h.Level 和 h.Type 是 int32，常量是 untyped，可以直接比较
		if h.Level == unix.SOL_IP && h.Type == unix.IP_RECVORIGDSTADDR {
			if len(data) >= 8 { // sockaddr_in 结构
				// data[0:2] 是 Family, data[2:4] 是 Port, data[4:8] 是 Addr
				port := binary.BigEndian.Uint16(data[2:4])
				var addr [4]byte
				copy(addr[:], data[4:8])
				return netip.AddrPortFrom(netip.AddrFrom4(addr), port)
			}
		} else if h.Level == unix.SOL_IPV6 && h.Type == unix.IPV6_RECVORIGDSTADDR {
			if len(data) >= 24 { // sockaddr_in6 结构
				// data[2:4] 是 Port, data[8:24] 是 Addr
				port := binary.BigEndian.Uint16(data[2:4])
				var addr [16]byte
				copy(addr[:], data[8:24])
				return netip.AddrPortFrom(netip.AddrFrom16(addr), port)
			}
		}

		// 5. 关键：跳转到下一个 CMSG 头部
		// 必须进行对齐处理，否则在解析包含多个控制消息（如同时包含 IP_PKTINFO）时会偏移错误
		i += (cmsgLen + sizeofPtr - 1) &^ (sizeofPtr - 1)
	}

	return netip.AddrPort{}
}

func checkIpforward(ifname string, ipversion consts.IpVersionStr) error {
	path := fmt.Sprintf("/proc/sys/net/ipv%v/conf/%v/forwarding", ipversion, ifname)
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if bytes.Equal(bytes.TrimSpace(b), []byte("1")) {
		return nil
	}
	return fmt.Errorf("ipforward on %v is off: %v; see docs of dae for help", ifname, path)
}

func CheckIpforward(ifname string) error {
	if err := checkIpforward(ifname, consts.IpVersionStr_4); err != nil {
		return err
	}
	if err := checkIpforward(ifname, consts.IpVersionStr_6); err != nil {
		return err
	}
	return nil
}

func setForwarding(ifname string, ipversion consts.IpVersionStr, val string) error {
	path := fmt.Sprintf("/proc/sys/net/ipv%v/conf/%v/forwarding", ipversion, ifname)
	err := os.WriteFile(path, []byte(val), 0644)
	if err != nil {
		return err
	}
	return nil
}

func SetIpv4forward(val string) error {
	err := os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte(val), 0644)
	if err != nil {
		return err
	}
	return nil
}

func SetForwarding(ifname string, val string) {
	_ = setForwarding(ifname, consts.IpVersionStr_4, val)
	_ = setForwarding(ifname, consts.IpVersionStr_6, val)
}

// procSysNet is the sysctl tree the kernel-parameter helpers read and write. It
// is a variable rather than a literal so tests can point it at a fixture tree:
// /proc/sys/net is only writable as root, so the write/check pair below would
// otherwise have to ship without an executable contract.
var procSysNet = "/proc/sys/net"

// sendRedirectsSysctls returns the sysctl nodes that together decide whether the
// kernel sends an ICMP redirect out of ifname.
//
// The decision is OR-ed, not AND-ed, and that is the whole point of listing more
// than one node. ip_forward() hands the packet to ip_rt_send_redirect() when
// IN_DEV_TX_REDIRECTS(in_dev) is set, and include/linux/inetdevice.h defines it
// as IN_DEV_ORCONF, i.e.
//
//	IPV4_DEVCONF_ALL_RO(net, SEND_REDIRECTS) || IN_DEV_CONF_GET(in_dev, SEND_REDIRECTS)
//
// Documentation/networking/ip-sysctl.rst states the same in words: redirects for
// an interface are enabled if at least one of conf/{all,interface}/send_redirects
// is TRUE. So the two nodes are alternatives and both have to be 0 to stop them;
// touching only conf/<ifname> is inert while conf/all keeps the kernel default of
// 1, which is a state where the kernel still offers downstream clients a direct
// path around dae. (Port of kdae 852a266d, upstream #1125.)
//
// IPv4 only: there is no IPv6 send_redirects node to mirror this onto.
func sendRedirectsSysctls(ifname string, ipversion consts.IpVersionStr) []string {
	return []string{
		fmt.Sprintf("%v/ipv%v/conf/%v/send_redirects", procSysNet, ipversion, ifname),
		fmt.Sprintf("%v/ipv%v/conf/all/send_redirects", procSysNet, ipversion),
	}
}

// checkSendRedirects fails unless every node that can enable redirects for
// ifname is off. Reading only the per-interface node would inspect the value dae
// itself just wrote and never look at conf/all, so the check could not fail
// while redirects were still being sent.
func checkSendRedirects(ifname string, ipversion consts.IpVersionStr) error {
	for _, path := range sendRedirectsSysctls(ifname, ipversion) {
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if !bytes.Equal(bytes.TrimSpace(b), []byte("0")) {
			return fmt.Errorf("send_redirects is on for %v: %v; see docs of dae for help", ifname, path)
		}
	}
	return nil
}

func CheckSendRedirects(ifname string) error {
	if err := checkSendRedirects(ifname, consts.IpVersionStr_4); err != nil {
		return err
	}
	return nil
}

// setSendRedirects writes val to every node that decides redirection for ifname,
// so that one call actually takes effect; see sendRedirectsSysctls for why the
// per-interface node alone is not enough. Every node is attempted even if an
// earlier write fails, and the first error is returned.
func setSendRedirects(ifname string, ipversion consts.IpVersionStr, val string) error {
	var firstErr error
	for _, path := range sendRedirectsSysctls(ifname, ipversion) {
		if err := os.WriteFile(path, []byte(val), 0644); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func SetSendRedirects(ifname string, val string) {
	_ = setSendRedirects(ifname, consts.IpVersionStr_4, val)
}

func OutboundIndexByName(outbounds []*outbound.DialerGroup, name string) (consts.OutboundIndex, error) {
	for i, o := range outbounds {
		if o != nil && o.Name == name {
			return consts.OutboundIndex(i), nil
		}
	}
	return consts.OutboundIndex(0xFF), common.Errf("outbound not found: %v", name)
}
