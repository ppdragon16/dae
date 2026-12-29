/*
*  SPDX-License-Identifier: AGPL-3.0-only
*  Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/common/dnswire"
	"github.com/daeuniverse/dae/common/netutils"
	"github.com/daeuniverse/dae/component/dns"
	"github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/dae/config"
	log "github.com/daeuniverse/dae/pkg/logger"
	"github.com/daeuniverse/outbound/pool"
	"github.com/daeuniverse/quic-go"
	"github.com/daeuniverse/quic-go/http3"

	utls "github.com/refraction-networking/utls"
)

const (
	udpFailsToSuspend  = 10
	reviveAfterTimeMin = 5 * time.Minute
	reviveAfterTimeMax = 30 * time.Minute
	reviveExtendRatio  = 3
)

// dnsDialerAlive reports whether a DNS forwarder may dial through d. It is
// checked at every dial site so a dialer removed/closed by update-sub fails
// fast instead of burning the DNS dial timeout. A nil dialer (static
// upstreams) is treated as alive.
func dnsDialerAlive(d *dialer.Dialer) bool {
	return d == nil || d.Alive()
}

var (
	udpPoolSizeVal atomic.Int64
	udpPoolTtlVal  atomic.Int64
	tcpPoolSizeVal atomic.Int64
	tcpPoolTtlVal  atomic.Int64
)

const (
	defaultUdpPoolSize = 10
	defaultUdpPoolTtl  = 10 * time.Minute
	defaultTcpPoolSize = 3
	defaultTcpPoolTtl  = 60 * time.Second
)

func init() {
	setDnsPoolConfig(defaultUdpPoolSize, defaultUdpPoolTtl, defaultTcpPoolSize, defaultTcpPoolTtl)
}

func setDnsPoolConfig(udpSize int, udpTtl time.Duration, tcpSize int, tcpTtl time.Duration) {
	if udpTtl <= 0 {
		udpTtl = defaultUdpPoolTtl
	}
	if tcpTtl <= 0 {
		tcpTtl = defaultTcpPoolTtl
	}
	udpPoolSizeVal.Store(int64(max(udpSize, 1)))
	udpPoolTtlVal.Store(int64(udpTtl))
	tcpPoolSizeVal.Store(int64(max(tcpSize, 1)))
	tcpPoolTtlVal.Store(int64(tcpTtl))
}

func getUdpPoolSize() int { return int(max(udpPoolSizeVal.Load(), 1)) }
func getUdpPoolTtl() time.Duration {
	if ttl := time.Duration(udpPoolTtlVal.Load()); ttl > 0 {
		return ttl
	}
	return defaultUdpPoolTtl
}
func getTcpPoolSize() int { return int(max(tcpPoolSizeVal.Load(), 1)) }
func getTcpPoolTtl() time.Duration {
	if ttl := time.Duration(tcpPoolTtlVal.Load()); ttl > 0 {
		return ttl
	}
	return defaultTcpPoolTtl
}

type DnsForwarder interface {
	ForwardDNS(data []byte) ([]byte, error)
}

func newDnsForwarder(upstream *dns.Upstream, dialArgument dialArgument) (DnsForwarder, error) {
	if upstream.Scheme == dns.UpstreamScheme_TCP_UDP {
		// Despite of the network of dialArgument, always use both tcp and udp.
		// The DnsManager will try both and could fallback to tcp if udp is failed for N times.
		return &DoTcpAndUdp{
			doTcp: NewTcpForwarder(dialArgument),
			doUdp: NewUdpForwarder(dialArgument),
		}, nil
	}
	switch dialArgument.networkType.L4Proto {
	case consts.L4ProtoStr_TCP:
		switch upstream.Scheme {
		case dns.UpstreamScheme_TCP:
			return NewTcpForwarder(dialArgument), nil
		case dns.UpstreamScheme_TLS:
			return NewDoTLS(upstream, dialArgument), nil
		case dns.UpstreamScheme_HTTPS:
			return NewDoH(upstream, dialArgument, false), nil
		default:
			return nil, fmt.Errorf("unexpected scheme: %v", upstream.Scheme)
		}
	case consts.L4ProtoStr_UDP:
		switch upstream.Scheme {
		case dns.UpstreamScheme_UDP:
			return NewUdpForwarder(dialArgument), nil
		case dns.UpstreamScheme_QUIC:
			return NewDoQ(upstream, dialArgument), nil
		case dns.UpstreamScheme_H3:
			return NewDoH(upstream, dialArgument, true), nil
		default:
			return nil, fmt.Errorf("unexpected scheme: %v", upstream.Scheme)
		}
	default:
		return nil, fmt.Errorf("unexpected l4proto: %v", dialArgument.networkType.L4Proto)
	}
}

type DoH struct {
	client    *http.Client
	serverURL *url.URL
}

func NewDoH(upstream *dns.Upstream, dialArgument dialArgument, http3 bool) *DoH {
	var roundTripper http.RoundTripper
	if http3 {
		roundTripper = getHttp3RoundTripper(upstream.Hostname, dialArgument.Dialer, dialArgument.Target)
	} else {
		roundTripper = getHttpRoundTripper(upstream.Hostname, dialArgument.Dialer, dialArgument.Target)
	}
	urlHost := dialArgument.Target.String()
	if upstream.Hostname != "" {
		port := dialArgument.Target.Port()
		if port == 0 || port == 443 {
			if strings.Contains(upstream.Hostname, ":") && !strings.HasPrefix(upstream.Hostname, "[") {
				urlHost = "[" + upstream.Hostname + "]"
			} else {
				urlHost = upstream.Hostname
			}
		} else {
			urlHost = net.JoinHostPort(upstream.Hostname, strconv.Itoa(int(port)))
		}
	}
	return &DoH{
		client: &http.Client{
			Transport:     roundTripper,
			Timeout:       dnsForwardTimeout,
			CheckRedirect: netutils.RejectRedirect,
		},
		serverURL: &url.URL{
			Scheme: "https",
			Host:   urlHost,
			Path:   upstream.Path,
		},
	}
}

func (d *DoH) ForwardDNS(data []byte) ([]byte, error) {
	return netutils.ResolveHttp(d.client, d.serverURL, data)
}

func (d *DoH) Close() error {
	switch tr := d.client.Transport.(type) {
	case *http3.Transport:
		return tr.Close()
	case *http.Transport:
		tr.CloseIdleConnections()
	}
	return nil
}

// dnsForwardTimeout bounds one DNS upstream exchange end to end (dial +
// write/read). Without it, a dead-but-not-yet-detected dialer could hold a
// shared UDP worker for an 8s dial plus the manager's 2x(2s+1s) retries.
const dnsForwardTimeout = 3 * time.Second

// dnsUpstreamPhaseTimeout bounds each hang-prone phase of a DoH exchange.
// DoH carries no per-request context to cancel with, so a server that
// finishes the TLS handshake but never answers would otherwise pin this
// upstream indefinitely.
const dnsUpstreamPhaseTimeout = 10 * time.Second

func getHttpRoundTripper(hostname string, dialer *dialer.Dialer, target netip.AddrPort) *http.Transport {
	httpTransport := http.Transport{
		// A custom DialContext/TLSClientConfig otherwise makes net/http fall
		// back to HTTP/1.1. DoH benefits from multiplexing concurrent DNS
		// queries over one inner TLS connection (and one AnyTLS stream).
		ForceAttemptHTTP2: true,
		TLSClientConfig: &tls.Config{
			ServerName:         hostname,
			InsecureSkipVerify: false,
			ClientSessionCache: tls.NewLRUClientSessionCache(8),
		},
		TLSHandshakeTimeout:   dnsUpstreamPhaseTimeout,
		ResponseHeaderTimeout: dnsUpstreamPhaseTimeout,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if !dnsDialerAlive(dialer) {
				return nil, outbound.ErrNoAliveDialer
			}
			conn, err := dialer.DialContext(ctx, "tcp", target.String())
			if err != nil {
				return nil, err
			}
			return conn, nil
		},
	}

	return &httpTransport
}

func getHttp3RoundTripper(hostname string, dialer *dialer.Dialer, target netip.AddrPort) *http3.Transport {
	roundTripper := &http3.Transport{
		TLSClientConfig: &utls.Config{
			ServerName:         hostname,
			NextProtos:         []string{"h3"},
			InsecureSkipVerify: false,
		},
		QUICConfig: &quic.Config{
			KeepAlivePeriod: 30 * time.Second,
			MaxIdleTimeout:  45 * time.Second,
		},
		Dial: func(ctx context.Context, addr string, tlsCfg *utls.Config, cfg *quic.Config) (quic.EarlyConnection, error) {
			if !dnsDialerAlive(dialer) {
				return nil, outbound.ErrNoAliveDialer
			}
			udpAddr := net.UDPAddrFromAddrPort(target)
			conn, err := dialer.ListenPacket(ctx, target.String())
			if err != nil {
				return nil, err
			}
			c, err := quic.DialEarly(ctx, conn, udpAddr, tlsCfg, cfg)
			if err != nil {
				_ = conn.Close()
				return nil, err
			}
			return ownEarlyConnection(c, conn), nil
		},
	}
	return roundTripper
}

type DoQ struct {
	dns.Upstream
	dialArgument        dialArgument
	dialMu              sync.Mutex
	mu                  sync.RWMutex
	closed              bool
	conn                quic.Connection
	consecutiveTimeouts atomic.Int32
}

const doqCloseTimeoutThreshold = 3

// doqTLSClientSessionCache keeps TLS session tickets for DoQ reconnects. DoQ
// connections are normally long-lived, but an idle timeout or a transient
// stream failure otherwise forces a full handshake on the next query. 0-RTT is
// intentionally not enabled; only ordinary session resumption is used.
var doqTLSClientSessionCache = utls.NewLRUClientSessionCache(8)

func NewDoQ(upstream *dns.Upstream, dialArgument dialArgument) *DoQ {
	return &DoQ{
		Upstream:     *upstream,
		dialArgument: dialArgument,
	}
}

func (d *DoQ) createConnection(ctx context.Context) (quic.EarlyConnection, error) {
	if !dnsDialerAlive(d.dialArgument.Dialer) {
		return nil, outbound.ErrNoAliveDialer
	}
	conn, err := d.dialArgument.Dialer.ListenPacket(ctx, d.dialArgument.Target.String())
	if err != nil {
		return nil, err
	}

	tlsCfg := &utls.Config{
		NextProtos:         []string{"doq"},
		InsecureSkipVerify: false,
		ServerName:         d.Upstream.Hostname,
		ClientSessionCache: doqTLSClientSessionCache,
	}
	addr := net.UDPAddrFromAddrPort(d.dialArgument.Target)
	qc, err := quic.DialEarly(ctx, conn, addr, tlsCfg, nil)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return ownEarlyConnection(qc, conn), nil
}

func (d *DoQ) getConnection(ctx context.Context) (quic.Connection, bool, error) {
	d.mu.RLock()
	if d.closed {
		d.mu.RUnlock()
		return nil, false, net.ErrClosed
	}
	if d.conn != nil && d.conn.Context().Err() == nil {
		conn := d.conn
		d.mu.RUnlock()
		return conn, true, nil
	}
	d.mu.RUnlock()

	// Serialize QUIC dials under dialMu without holding d.mu across network
	// I/O so Close() never stalls behind a hanging handshake.
	d.dialMu.Lock()
	defer d.dialMu.Unlock()

	d.mu.RLock()
	if d.closed {
		d.mu.RUnlock()
		return nil, false, net.ErrClosed
	}
	if d.conn != nil && d.conn.Context().Err() == nil {
		conn := d.conn
		d.mu.RUnlock()
		return conn, true, nil
	}
	d.mu.RUnlock()

	conn, err := d.createConnection(ctx)
	if err != nil {
		return nil, false, err
	}

	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		conn.CloseWithError(0x101, "")
		return nil, false, net.ErrClosed
	}
	old := d.conn
	d.conn = conn
	d.consecutiveTimeouts.Store(0)
	d.mu.Unlock()
	if old != nil && old != conn {
		old.CloseWithError(0x101, "")
	}
	return conn, false, nil
}

func isTimeoutErr(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func (d *DoQ) ForwardDNS(data []byte) (resp []byte, err error) {
	deadline := time.Now().Add(dnsForwardTimeout)
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()

	for attempt := range 2 {
		var conn quic.Connection
		var reused bool
		conn, reused, err = d.getConnection(ctx)
		if err != nil {
			return nil, err
		}

		// OpenStreamSync can park forever on a stalled connection; the shared
		// deadline bounds it together with the dial and the exchange below.
		stream, openErr := conn.OpenStreamSync(ctx)
		if openErr != nil {
			d.closeConnIfMatch(conn)
			if reused && attempt == 0 && ctx.Err() == nil {
				continue
			}
			return nil, openErr
		}

		timeout := time.Until(deadline)
		if timeout <= 0 {
			stream.CancelRead(0)
			stream.CancelWrite(0)
			_ = stream.Close()
			if d.consecutiveTimeouts.Add(1) >= doqCloseTimeoutThreshold || conn.Context().Err() != nil {
				d.closeConnIfMatch(conn)
			}
			return nil, context.DeadlineExceeded
		}
		resp, err = netutils.ResolveStreamWithTimeout(stream, data, true, nil, timeout)
		if err == nil {
			d.consecutiveTimeouts.Store(0)
			_ = stream.Close()
			return resp, nil
		}

		stream.CancelRead(0)
		stream.CancelWrite(0)
		_ = stream.Close()

		if isTimeoutErr(err) {
			// A single slow/lame query timeout should not immediately kill a
			// shared QUIC connection carrying healthy concurrent streams.
			if d.consecutiveTimeouts.Add(1) >= doqCloseTimeoutThreshold || conn.Context().Err() != nil {
				d.closeConnIfMatch(conn)
			}
			return nil, err
		}

		d.closeConnIfMatch(conn)
		if reused && attempt == 0 && ctx.Err() == nil {
			continue
		}
		return nil, err
	}
	return nil, err
}

// closeConnIfMatch tears down target and clears d.conn only if d.conn still
// points to target, so an unwinding error on an older QUIC connection never
// kills a healthy replacement connection dialed concurrently.
func (d *DoQ) closeConnIfMatch(target quic.Connection) {
	if target == nil {
		return
	}
	d.mu.Lock()
	if d.conn == target {
		d.conn = nil
	}
	d.mu.Unlock()
	target.CloseWithError(0x101, "")
}

func (d *DoQ) Close() error {
	d.mu.Lock()
	d.closed = true
	conn := d.conn
	d.conn = nil
	d.mu.Unlock()
	if conn != nil {
		// CloseWithError sends a CONNECTION_CLOSE frame; keep d.mu free so
		// concurrent ForwardDNS callers are not stalled behind it.
		conn.CloseWithError(0x101, "")
	}
	return nil
}

type DoTLS struct {
	dns.Upstream
	dialArgument dialArgument
	sessionCache utls.ClientSessionCache

	mu          sync.Mutex
	closed      bool
	maxPoolSize int
	pool        []*utls.Conn
}

var _ io.Closer = (*DoTLS)(nil)

func NewDoTLS(upstream *dns.Upstream, dialArgument dialArgument) *DoTLS {
	maxPool := getTcpPoolSize()
	return &DoTLS{
		Upstream:     *upstream,
		dialArgument: dialArgument,
		sessionCache: utls.NewLRUClientSessionCache(8),
		maxPoolSize:  maxPool,
		pool:         make([]*utls.Conn, 0, maxPool),
	}
}

func (d *DoTLS) createNewConn(ctx context.Context) (*utls.Conn, error) {
	if !dnsDialerAlive(d.dialArgument.Dialer) {
		return nil, outbound.ErrNoAliveDialer
	}
	conn, err := d.dialArgument.Dialer.DialContext(ctx, "tcp", d.dialArgument.Target.String())
	if err != nil {
		return nil, err
	}
	tlsConn := utls.Client(conn, &utls.Config{
		InsecureSkipVerify: false,
		ServerName:         d.Upstream.Hostname,
		ClientSessionCache: d.sessionCache,
	})
	if err = tlsConn.HandshakeContext(ctx); err != nil {
		conn.Close()
		return nil, err
	}
	return tlsConn, nil
}

func (d *DoTLS) getConn(ctx context.Context) (*utls.Conn, error) {
	conn, _, err := d.getConnWithReuse(ctx)
	return conn, err
}

func (d *DoTLS) getConnWithReuse(ctx context.Context) (*utls.Conn, bool, error) {
	d.mu.Lock()
	if n := len(d.pool); n > 0 {
		conn := d.pool[n-1]
		d.pool[n-1] = nil
		d.pool = d.pool[:n-1]
		d.mu.Unlock()
		return conn, true, nil
	}
	closed := d.closed
	d.mu.Unlock()
	if closed {
		return nil, false, net.ErrClosed
	}
	conn, err := d.createNewConn(ctx)
	return conn, false, err
}

func (d *DoTLS) putConn(conn *utls.Conn) {
	d.mu.Lock()
	if d.closed || len(d.pool) >= d.maxPoolSize {
		d.mu.Unlock()
		_ = conn.Close()
		return
	}
	d.pool = append(d.pool, conn)
	d.mu.Unlock()
}

func (d *DoTLS) ForwardDNS(data []byte) (resp []byte, err error) {
	deadline := time.Now().Add(dnsForwardTimeout)
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()

	var firstErr error
	for attempt := range 2 {
		var conn *utls.Conn
		var reused bool
		if attempt == 0 {
			conn, reused, err = d.getConnWithReuse(ctx)
		} else {
			d.mu.Lock()
			closed := d.closed
			d.mu.Unlock()
			if closed || time.Until(deadline) <= 0 {
				return nil, firstErr
			}
			conn, err = d.createNewConn(ctx)
		}
		if err != nil {
			if attempt > 0 {
				return nil, firstErr
			}
			return nil, err
		}
		timeout := time.Until(deadline)
		if timeout <= 0 {
			_ = conn.Close()
			return nil, context.DeadlineExceeded
		}
		resp, err = netutils.ResolveStreamWithTimeout(conn, data, false, nil, timeout)
		if err == nil {
			d.putConn(conn)
			return resp, nil
		}
		_ = conn.Close()
		if !reused || attempt > 0 {
			return nil, err
		}
		// Reused pooled TLS connection may have been closed while idle;
		// retry once on a fresh connection within the remaining deadline.
		firstErr = err
	}
	return nil, firstErr
}

func (d *DoTLS) Close() error {
	d.mu.Lock()
	d.closed = true
	conns := d.pool
	d.pool = nil
	d.mu.Unlock()
	for _, conn := range conns {
		_ = conn.Close()
	}
	return nil
}

type DoTcpOrUdp struct {
	dialArgument dialArgument
	dnsManager   []atomic.Pointer[DnsManager]
	network      string // "tcp" or "udp"
	mu           []sync.Mutex
	next         atomic.Uint32
	active       int32
	closed       atomic.Bool
	timer        *time.Timer
	timerMu      sync.Mutex
	ttl          time.Duration
}

func NewTcpForwarder(dialArg dialArgument) *DoTcpOrUdp {
	tcpSize := getTcpPoolSize()
	return &DoTcpOrUdp{
		dialArgument: dialArg,
		network:      "tcp",
		dnsManager:   make([]atomic.Pointer[DnsManager], tcpSize),
		mu:           make([]sync.Mutex, tcpSize),
		ttl:          getTcpPoolTtl(),
	}
}

func NewUdpForwarder(dialArg dialArgument) *DoTcpOrUdp {
	udpSize := getUdpPoolSize()
	return &DoTcpOrUdp{
		dialArgument: dialArg,
		network:      "udp",
		dnsManager:   make([]atomic.Pointer[DnsManager], udpSize),
		mu:           make([]sync.Mutex, udpSize),
		ttl:          getUdpPoolTtl(),
	}
}

func (d *DoTcpOrUdp) ForwardDNS(data []byte) (resp []byte, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), dnsForwardTimeout)
	defer cancel()
	return d.forwardWithRetry(ctx, data)
}

// forwardWithRetry executes one DNS exchange and retries once on net.ErrClosed
// (which can occur when a pooled DnsManager closes concurrently with Resolve).
func (d *DoTcpOrUdp) forwardWithRetry(ctx context.Context, data []byte) (resp []byte, err error) {
	const maxRetries = 1
	for i := 0; i <= maxRetries; i++ {
		if d.closed.Load() {
			return nil, net.ErrClosed
		}
		resp, err = d.forwardDnsWithContext(ctx, data)
		if !errors.Is(err, net.ErrClosed) || d.closed.Load() || ctx.Err() != nil {
			break
		}
	}
	return resp, err
}

func (d *DoTcpOrUdp) ensureIdleTimer() {
	if atomic.LoadInt32(&d.active) == 0 && atomic.SwapInt32(&d.active, 1) == 0 {
		d.timerMu.Lock()
		if !d.closed.Load() && d.timer == nil {
			var t *time.Timer
			t = time.AfterFunc(d.ttl, func() {
				d.timerMu.Lock()
				defer d.timerMu.Unlock()
				if d.closed.Load() || d.timer != t {
					return
				}
				if atomic.SwapInt32(&d.active, 0) == 0 {
					d.closeDnsManagers()
					d.timer = nil
				} else {
					t.Reset(d.ttl)
				}
			})
			d.timer = t
		}
		d.timerMu.Unlock()
	}
}

func (d *DoTcpOrUdp) forwardDnsWithContext(ctx context.Context, data []byte) ([]byte, error) {
	if d.closed.Load() {
		return nil, net.ErrClosed
	}
	if len(d.mu) == 0 || len(d.dnsManager) < len(d.mu) {
		return nil, errors.New("dns forwarder pool is empty")
	}
	if !dnsDialerAlive(d.dialArgument.Dialer) {
		return nil, outbound.ErrNoAliveDialer
	}
	d.ensureIdleTimer()
	index := int((d.next.Add(1) - 1) % uint32(len(d.dnsManager)))
	mgr := d.dnsManager[index].Load()
	if mgr == nil || mgr.IsClosed() {
		d.mu[index].Lock()
		if d.closed.Load() {
			d.mu[index].Unlock()
			return nil, net.ErrClosed
		}
		created := false
		mgr = d.dnsManager[index].Load()
		if mgr == nil || mgr.IsClosed() {
			conn, err := d.dialArgument.Dialer.DialContext(ctx, d.network, d.dialArgument.Target.String())
			if err != nil {
				d.mu[index].Unlock()
				return nil, err
			}
			if d.closed.Load() {
				d.mu[index].Unlock()
				_ = conn.Close()
				return nil, net.ErrClosed
			}
			mgr = NewDnsManager(conn, d.network == "tcp", d.dialArgument.Dialer.Name)
			d.dnsManager[index].Store(mgr)
			created = true
		}
		d.mu[index].Unlock()
		if created {
			// Re-ensure the idle timer after releasing d.mu[index] (preserving the
			// timerMu -> d.mu[i] lock order) so a concurrent reset() that cleared
			// d.timer before we acquired d.mu[index] cannot orphan this manager.
			d.ensureIdleTimer()
		}
	}

	resp, err := mgr.Resolve(ctx, data)
	isNetError, isClosed, isTimeout, _ := GetNetErrorInfo(err)
	if isClosed {
		mgr.Close()
	} else if isNetError && !isTimeout {
		// Reset pooled dns managers & timer on transient network errors
		// (e.g. WAN IP changed) without permanently closing the forwarder.
		d.reset()
	}
	return resp, err
}

func (d *DoTcpOrUdp) closeDnsManagers() (err error) {
	count := 0
	for i := range d.mu {
		d.mu[i].Lock()
		if mgr := d.dnsManager[i].Swap(nil); mgr != nil {
			if !mgr.IsClosed() {
				err = mgr.Close()
				count++
			}
		}
		d.mu[i].Unlock()
	}
	if count > 0 {
		dialerName := ""
		if d.dialArgument.Dialer != nil {
			dialerName = d.dialArgument.Dialer.Name
		}
		log.Infof("Closed %d %s dns managers, dialer: %s, target: %v",
			count, d.network, dialerName, d.dialArgument.Target)
	}
	return
}

func (d *DoTcpOrUdp) reset() (err error) {
	d.timerMu.Lock()
	if d.timer != nil {
		d.timer.Stop()
		d.timer = nil
	}
	atomic.StoreInt32(&d.active, 0)
	d.timerMu.Unlock()
	return d.closeDnsManagers()
}

func (d *DoTcpOrUdp) Close() (err error) {
	d.closed.Store(true)
	return d.reset()
}

type DoTcpAndUdp struct {
	doTcp *DoTcpOrUdp
	doUdp *DoTcpOrUdp

	udpFails       int32
	reviveTime     int64
	lastReviveTime int64
}

type dnsResult struct {
	tcp      bool
	respData []byte
	err      error
}

func (d *DoTcpAndUdp) ForwardDNS(data []byte) ([]byte, error) {
	canUseUdp := true
	now := time.Now().Unix()
	rt := atomic.LoadInt64(&d.reviveTime)
	if rt != 0 {
		if now < rt {
			canUseUdp = false
		} else {
			d.maybeReviveUdp()
		}
	}

	if !canUseUdp {
		return d.doTcp.ForwardDNS(data)
	}

	resCh := make(chan dnsResult, 2)

	// TCP gets its own cancelable timeout so a UDP win aborts it, while UDP
	// runs with its own independent timeout via ForwardDNS: a TCP win must not
	// cancel UDP, otherwise a blackholed UDP upstream would never trip
	// maybeSuspendUdp().
	tcpCtx, tcpCancel := context.WithTimeout(context.Background(), dnsForwardTimeout)
	defer tcpCancel()

	// Copy data synchronously before spawning either goroutine: whichever leg
	// wins first lets our caller recycle data immediately, while the losing leg
	// may still be dialing or writing.
	tcpData := pool.GetBuffer(len(data))
	copy(tcpData, data)
	go func() {
		defer pool.PutBuffer(tcpData)
		r, err := d.doTcp.forwardWithRetry(tcpCtx, tcpData)
		resCh <- dnsResult{true, r, err}
	}()

	udpData := pool.GetBuffer(len(data))
	copy(udpData, data)
	go func() {
		defer pool.PutBuffer(udpData)
		var r []byte
		var e error
		if r, e = d.doUdp.ForwardDNS(udpData); e != nil {
			if !errors.Is(e, context.Canceled) {
				d.maybeSuspendUdp()
			}
		} else {
			d.maybeReviveUdp()
		}
		resCh <- dnsResult{false, r, e}
	}()

	var respData []byte
	var firstErr error
	for i := 0; i < 2; i++ {
		res := <-resCh
		if res.err == nil {
			// Cancel only the TCP goroutine (see above).
			tcpCancel()
			respData = res.respData
			if log.IsLevelEnabled(log.DebugLevel) {
				qInfo := dnsQueryInfo(data)
				log.Debugf("tcp+udp dns resp, tcp: %v, qname: %v, qtype: %v", res.tcp, qInfo.qname, qInfo.qtype)
			}
			return respData, nil
		}
		firstErr = res.err
	}

	return respData, firstErr
}

func (d *DoTcpAndUdp) maybeSuspendUdp() {
	if fails := atomic.AddInt32(&d.udpFails, 1); fails >= udpFailsToSuspend {
		now := time.Now()
		lrt := atomic.LoadInt64(&d.lastReviveTime)
		stableDuration := now.Sub(time.Unix(lrt, 0))
		reduction := time.Duration(int64(stableDuration) / reviveExtendRatio)
		suspendDuration := max(reviveAfterTimeMin, reviveAfterTimeMax-reduction)
		atomic.StoreInt64(&d.reviveTime, now.Add(suspendDuration).Unix())
		log.Warnf("udp dns consecutive fails %v, suspend for %v, stable duration: %v", fails, suspendDuration, stableDuration)
	}
}

func (d *DoTcpAndUdp) maybeReviveUdp() {
	atomic.StoreInt32(&d.udpFails, 0)
	if atomic.SwapInt64(&d.reviveTime, 0) != 0 {
		atomic.StoreInt32(&d.udpFails, 0)
		atomic.StoreInt64(&d.lastReviveTime, time.Now().Unix())
		log.Warnf("Udp dns revived!")
	}
}

func (d *DoTcpAndUdp) Close() error {
	return errors.Join(d.doTcp.Close(), d.doUdp.Close())
}

type staticEntryCache struct {
	entry *config.DnsStaticEntry
	ttl   uint32
	a     [][4]byte
	aaaa  [][16]byte
	txt   [][]byte
}

type StaticForwarder struct {
	name    string
	routing *dns.Dns
	parsed  atomic.Pointer[staticEntryCache]
}

func (s *StaticForwarder) parsedEntry(entry *config.DnsStaticEntry) *staticEntryCache {
	if p := s.parsed.Load(); p != nil && p.entry == entry {
		return p
	}
	ttl := entry.TTL
	if ttl == 0 {
		ttl = 300
	}
	p := &staticEntryCache{
		entry: entry,
		ttl:   ttl,
	}
	if len(entry.A) > 0 {
		p.a = make([][4]byte, 0, len(entry.A))
		for _, ip := range entry.A {
			if addr, err := netip.ParseAddr(ip); err == nil && addr.Is4() {
				p.a = append(p.a, addr.As4())
			}
		}
	}
	if len(entry.AAAA) > 0 {
		p.aaaa = make([][16]byte, 0, len(entry.AAAA))
		for _, ip := range entry.AAAA {
			if addr, err := netip.ParseAddr(ip); err == nil && addr.Is6() {
				p.aaaa = append(p.aaaa, addr.As16())
			}
		}
	}
	if len(entry.TXT) > 0 {
		p.txt = make([][]byte, 0, len(entry.TXT))
		for _, txt := range entry.TXT {
			rdata, err := dnswire.EncodeTXTRdata(txt)
			if err != nil {
				log.WithError(err).Warnf("static DNS entry %q: skipping invalid TXT record", s.name)
				continue
			}
			p.txt = append(p.txt, rdata)
		}
	}
	s.parsed.Store(p)
	return p
}

// validateEDNS0TLVs verifies that the RDATA inside an OPT RR consists of
// complete (code, length, data) TLVs.
func validateEDNS0TLVs(optRaw []byte) bool {
	if len(optRaw) < 11 {
		return false
	}
	rdlen := int(binary.BigEndian.Uint16(optRaw[9:11]))
	if 11+rdlen != len(optRaw) {
		return false
	}
	rdata := optRaw[11:]
	for off := 0; off < len(rdata); {
		if off+4 > len(rdata) {
			return false
		}
		n := int(binary.BigEndian.Uint16(rdata[off+2 : off+4]))
		off += 4
		if off+n > len(rdata) {
			return false
		}
		off += n
	}
	return true
}

// buildStaticWireResponse encodes a static DNS response directly onto the wire
// (A, AAAA, TXT, ANY, or empty-answer for other query types). When optRaw is
// non-empty, it is echoed verbatim as the sole additional record so EDNS0
// UDP payload size, DO bit, and options are preserved.
func buildStaticWireResponse(data []byte, qdcount uint16, qEnd int, qtype uint16, optRaw []byte, p *staticEntryCache) ([]byte, error) {
	var (
		nA    int
		nAAAA int
		nTXT  int
	)
	if qtype == dnswire.TypeA || qtype == dnswire.TypeANY {
		nA = len(p.a)
	}
	if qtype == dnswire.TypeAAAA || qtype == dnswire.TypeANY {
		nAAAA = len(p.aaaa)
	}
	txtLen := 0
	if qtype == dnswire.TypeTXT || qtype == dnswire.TypeANY {
		nTXT = len(p.txt)
		for _, rdata := range p.txt {
			txtLen += 12 + len(rdata)
		}
	}
	ansTotal := nA + nAAAA + nTXT
	if ansTotal > 0xffff {
		return nil, fmt.Errorf("too many static DNS answers: %d", ansTotal)
	}
	arcount := uint16(0)
	if len(optRaw) > 0 {
		arcount = 1
	}
	totalLen := qEnd + nA*16 + nAAAA*28 + txtLen + len(optRaw)
	resp := make([]byte, qEnd, totalLen)
	copy(resp, data[:qEnd])
	// Preserve ID (0..1) and RD/Opcode from flags[2], set QR=1, AA=0, TC=0, RA=1, RCODE=0.
	resp[2] = (data[2] & 0x79) | 0x80
	resp[3] = 0x80
	binary.BigEndian.PutUint16(resp[4:6], qdcount)
	binary.BigEndian.PutUint16(resp[6:8], uint16(ansTotal))
	binary.BigEndian.PutUint16(resp[8:10], 0)
	binary.BigEndian.PutUint16(resp[10:12], arcount)

	for i := range nA {
		var rr [16]byte
		rr[0], rr[1] = 0xc0, 0x0c // compression pointer to QNAME at offset 12
		binary.BigEndian.PutUint16(rr[2:4], dnswire.TypeA)
		binary.BigEndian.PutUint16(rr[4:6], dnswire.ClassINET)
		binary.BigEndian.PutUint32(rr[6:10], p.ttl)
		binary.BigEndian.PutUint16(rr[10:12], 4)
		copy(rr[12:16], p.a[i][:])
		resp = append(resp, rr[:]...)
	}
	for i := range nAAAA {
		var rr [28]byte
		rr[0], rr[1] = 0xc0, 0x0c
		binary.BigEndian.PutUint16(rr[2:4], dnswire.TypeAAAA)
		binary.BigEndian.PutUint16(rr[4:6], dnswire.ClassINET)
		binary.BigEndian.PutUint32(rr[6:10], p.ttl)
		binary.BigEndian.PutUint16(rr[10:12], 16)
		copy(rr[12:28], p.aaaa[i][:])
		resp = append(resp, rr[:]...)
	}
	for i := range nTXT {
		var hdr [12]byte
		hdr[0], hdr[1] = 0xc0, 0x0c
		binary.BigEndian.PutUint16(hdr[2:4], dnswire.TypeTXT)
		binary.BigEndian.PutUint16(hdr[4:6], dnswire.ClassINET)
		binary.BigEndian.PutUint32(hdr[6:10], p.ttl)
		binary.BigEndian.PutUint16(hdr[10:12], uint16(len(p.txt[i])))
		resp = append(resp, hdr[:]...)
		resp = append(resp, p.txt[i]...)
	}
	if len(optRaw) > 0 {
		resp = append(resp, optRaw...)
	}
	return resp, nil
}

func (s *StaticForwarder) ForwardDNS(data []byte) ([]byte, error) {
	entry, ok := s.routing.GetStaticEntry(s.name)
	if !ok {
		return nil, fmt.Errorf("failed to get static entry")
	}

	// Fast wire path for single-question queries with no answer/authority and
	// at most one EDNS0 OPT record in additional.
	if len(data) >= 17 &&
		binary.BigEndian.Uint16(data[4:6]) == 1 &&
		binary.BigEndian.Uint16(data[6:8]) == 0 &&
		binary.BigEndian.Uint16(data[8:10]) == 0 {
		arcount := binary.BigEndian.Uint16(data[10:12])
		if arcount <= 1 {
			if nameEnd, err := dnswire.SkipName(data, 12); err == nil && nameEnd+4 <= len(data) {
				qEnd := nameEnd + 4
				qtype := binary.BigEndian.Uint16(data[nameEnd : nameEnd+2])
				if arcount == 0 && qEnd == len(data) {
					return buildStaticWireResponse(data, 1, qEnd, qtype, nil, s.parsedEntry(entry))
				}
				if arcount == 1 &&
					qEnd+11 <= len(data) &&
					data[qEnd] == 0x00 &&
					binary.BigEndian.Uint16(data[qEnd+1:qEnd+3]) == dnswire.TypeOPT {
					optRaw := data[qEnd:]
					if validateEDNS0TLVs(optRaw) {
						return buildStaticWireResponse(data, 1, qEnd, qtype, optRaw, s.parsedEntry(entry))
					}
				}
			}
		}
	}

	// General wire path: validate header, all questions, and all RRs.
	if len(data) < 12 {
		return nil, fmt.Errorf("failed to unpack DNS request: truncated header")
	}
	qdcount := binary.BigEndian.Uint16(data[4:6])
	ancount := int(binary.BigEndian.Uint16(data[6:8]))
	nscount := int(binary.BigEndian.Uint16(data[8:10]))
	arcount := int(binary.BigEndian.Uint16(data[10:12]))
	if qdcount == 0 {
		return nil, fmt.Errorf("DNS request has no question section")
	}

	off := 12
	var q0Type uint16
	for i := range int(qdcount) {
		nameEnd, err := dnswire.SkipName(data, off)
		if err != nil {
			return nil, fmt.Errorf("failed to unpack DNS request: %w", err)
		}
		if nameEnd+4 > len(data) {
			return nil, fmt.Errorf("failed to unpack DNS request: truncated question")
		}
		if i == 0 {
			q0Type = binary.BigEndian.Uint16(data[nameEnd : nameEnd+2])
		}
		off = nameEnd + 4
	}
	qEnd := off

	for range ancount + nscount {
		next, err := dnswire.SkipRR(data, off)
		if err != nil {
			return nil, fmt.Errorf("failed to unpack DNS request: %w", err)
		}
		off = next
	}

	var optRaw []byte
	for range arcount {
		rrStart := off
		nameEnd, err := dnswire.SkipName(data, rrStart)
		if err != nil {
			return nil, fmt.Errorf("failed to unpack DNS request: %w", err)
		}
		if nameEnd+10 > len(data) {
			return nil, fmt.Errorf("failed to unpack DNS request: truncated additional record")
		}
		rrtype := binary.BigEndian.Uint16(data[nameEnd : nameEnd+2])
		rdlen := int(binary.BigEndian.Uint16(data[nameEnd+8 : nameEnd+10]))
		rrEnd := nameEnd + 10 + rdlen
		if rrEnd > len(data) {
			return nil, fmt.Errorf("failed to unpack DNS request: truncated additional rdata")
		}
		if data[rrStart] == 0x00 && rrtype == dnswire.TypeOPT {
			cand := data[rrStart:rrEnd]
			if !validateEDNS0TLVs(cand) {
				return nil, fmt.Errorf("failed to unpack DNS request: malformed EDNS0 OPT")
			}
			if optRaw == nil {
				optRaw = cand
			}
		}
		off = rrEnd
	}
	return buildStaticWireResponse(data, qdcount, qEnd, q0Type, optRaw, s.parsedEntry(entry))
}
