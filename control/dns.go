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
	"github.com/daeuniverse/dae/common/netutils"
	"github.com/daeuniverse/dae/component/dns"
	"github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/dae/config"
	"github.com/daeuniverse/outbound/pool"
	"github.com/daeuniverse/quic-go"
	"github.com/daeuniverse/quic-go/http3"
	dnsmessage "github.com/miekg/dns"
	log "github.com/sirupsen/logrus"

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
	forwarder, err := func() (DnsForwarder, error) {
		if upstream.Scheme == dns.UpstreamScheme_TCP_UDP {
			// Despite of the network of dialArgument, always use both tcp and udp.
			// The DnsManager will try both and could fallback to tcp if udp is failed for N times.
			doTcp := NewTcpForwarder(dialArgument)
			doUdp := NewUdpForwarder(dialArgument)
			return &DoTcpAndUdp{doTcp: doTcp, doUdp: doUdp}, nil
		}
		switch dialArgument.networkType.L4Proto {
		case consts.L4ProtoStr_TCP:
			switch upstream.Scheme {
			case dns.UpstreamScheme_TCP, dns.UpstreamScheme_TCP_UDP:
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
			case dns.UpstreamScheme_UDP, dns.UpstreamScheme_TCP_UDP:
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
	}()
	if err != nil {
		return nil, err
	}
	return forwarder, nil
}

type DoH struct {
	http3     bool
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
		http3: http3,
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
	if d.http3 {
		if tr, ok := d.client.Transport.(*http3.Transport); ok {
			return tr.Close()
		}
	} else {
		if tr, ok := d.client.Transport.(*http.Transport); ok {
			tr.CloseIdleConnections()
		}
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
	conn, reused, err := d.getConnWithReuse(ctx)
	if err != nil {
		return nil, err
	}

	timeout := time.Until(deadline)
	if timeout <= 0 {
		conn.Close()
		return nil, context.DeadlineExceeded
	}
	resp, err = netutils.ResolveStreamWithTimeout(conn, data, false, nil, timeout)
	if err != nil {
		conn.Close()
		if reused {
			// Reused pooled TLS connection may have been closed while idle;
			// retry once on a fresh connection within the remaining deadline.
			d.mu.Lock()
			closed := d.closed
			d.mu.Unlock()
			if !closed && time.Until(deadline) > 0 {
				freshConn, dialErr := d.createNewConn(ctx)
				if dialErr != nil {
					return nil, err
				}
				rem := time.Until(deadline)
				if rem <= 0 {
					freshConn.Close()
					return nil, context.DeadlineExceeded
				}
				resp, err = netutils.ResolveStreamWithTimeout(freshConn, data, false, nil, rem)
				if err != nil {
					freshConn.Close()
					return nil, err
				}
				d.putConn(freshConn)
				return resp, nil
			}
		}
		return nil, err
	}
	d.putConn(conn)
	return resp, nil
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
	dnsManager   []*DnsManager
	network      string // "tcp" or "udp"
	mu           []sync.Mutex
	next         int32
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
		dnsManager:   make([]*DnsManager, tcpSize),
		mu:           make([]sync.Mutex, tcpSize),
		ttl:          getTcpPoolTtl(),
	}
}

func NewUdpForwarder(dialArg dialArgument) *DoTcpOrUdp {
	udpSize := getUdpPoolSize()
	return &DoTcpOrUdp{
		dialArgument: dialArg,
		network:      "udp",
		dnsManager:   make([]*DnsManager, udpSize),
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
	if atomic.SwapInt32(&d.active, 1) == 0 {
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
	index := atomic.LoadInt32(&d.next)
	atomic.CompareAndSwapInt32(&d.next, index, (index+1)%int32(len(d.mu)))
	d.mu[index].Lock()
	if d.closed.Load() {
		d.mu[index].Unlock()
		return nil, net.ErrClosed
	}
	if d.dnsManager[index] == nil || d.dnsManager[index].IsClosed() {
		ctxTimeout, cancel := context.WithTimeout(ctx, consts.DefaultDialTimeout)
		conn, err := d.dialArgument.Dialer.DialContext(ctxTimeout, d.network, d.dialArgument.Target.String())
		cancel()
		if err != nil {
			d.mu[index].Unlock()
			return nil, err
		}
		if d.closed.Load() {
			d.mu[index].Unlock()
			_ = conn.Close()
			return nil, net.ErrClosed
		}
		d.dnsManager[index] = NewDnsManager(conn, d.network == "tcp", d.dialArgument.Dialer.Name)
	}
	mgr := d.dnsManager[index]
	d.mu[index].Unlock()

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
		if d.dnsManager[i] != nil {
			if !d.dnsManager[i].IsClosed() {
				err = d.dnsManager[i].Close()
				count++
			}
			d.dnsManager[i] = nil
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

	n := 1
	if canUseUdp {
		n = 2
	}
	resCh := make(chan dnsResult, n)

	// Both exchanges share one end-to-end budget. TCP gets a cancelable child
	// so a UDP win aborts it, while UDP only sees the deadline: cancelling it
	// on a TCP win would be misread as a UDP failure.
	deadlineCtx, deadlineCancel := context.WithTimeout(context.Background(), dnsForwardTimeout)
	defer deadlineCancel()
	tcpCtx, tcpCancel := context.WithCancel(deadlineCtx)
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

	if canUseUdp {
		udpData := pool.GetBuffer(len(data))
		copy(udpData, data)
		go func() {
			defer pool.PutBuffer(udpData)
			var r []byte
			var e error
			if r, e = d.doUdp.forwardWithRetry(deadlineCtx, udpData); e != nil {
				// The TCP-success cancel is not a UDP failure.
				if !errors.Is(e, context.Canceled) {
					d.maybeSuspendUdp()
				}
			} else {
				d.maybeReviveUdp()
			}
			resCh <- dnsResult{false, r, e}
		}()
	}

	var respData []byte
	var firstErr error
	for i := 0; i < n; i++ {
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
	s.parsed.Store(p)
	return p
}

// buildStaticWireResponse encodes a single-question A/AAAA (or empty-answer
// non-TXT/non-ANY) static DNS response directly onto the wire without full
// miekg/dns Unpack/Pack reflection and RR allocations. When hasOPT is true, the
// caller has verified that data[qEnd:qEnd+11] is an empty, zero-flag EDNS0 OPT
// record (RDLEN == 0, TTL/flags == 0), which is echoed verbatim so behavior
// matches the miekg/dns fallback path (including UDP payload size).
func buildStaticWireResponse(data []byte, qEnd int, qtype uint16, hasOPT bool, p *staticEntryCache) []byte {
	var (
		nA    int
		nAAAA int
	)
	switch qtype {
	case dnsmessage.TypeA:
		nA = len(p.a)
	case dnsmessage.TypeAAAA:
		nAAAA = len(p.aaaa)
	}
	optLen := 0
	arcount := uint16(0)
	if hasOPT {
		optLen = 11
		arcount = 1
	}
	totalLen := qEnd + nA*16 + nAAAA*28 + optLen
	resp := make([]byte, qEnd, totalLen)
	copy(resp, data[:qEnd])
	// Preserve ID (0..1) and RD/Opcode from flags[2], set QR=1, AA=0, TC=0, RA=1, RCODE=0.
	resp[2] = (data[2] & 0x79) | 0x80
	resp[3] = 0x80
	binary.BigEndian.PutUint16(resp[4:6], 1)
	binary.BigEndian.PutUint16(resp[6:8], uint16(nA+nAAAA))
	binary.BigEndian.PutUint16(resp[8:10], 0)
	binary.BigEndian.PutUint16(resp[10:12], arcount)

	for i := range nA {
		var rr [16]byte
		rr[0], rr[1] = 0xc0, 0x0c // compression pointer to QNAME at offset 12
		binary.BigEndian.PutUint16(rr[2:4], dnsmessage.TypeA)
		binary.BigEndian.PutUint16(rr[4:6], dnsmessage.ClassINET)
		binary.BigEndian.PutUint32(rr[6:10], p.ttl)
		binary.BigEndian.PutUint16(rr[10:12], 4)
		copy(rr[12:16], p.a[i][:])
		resp = append(resp, rr[:]...)
	}
	for i := range nAAAA {
		var rr [28]byte
		rr[0], rr[1] = 0xc0, 0x0c
		binary.BigEndian.PutUint16(rr[2:4], dnsmessage.TypeAAAA)
		binary.BigEndian.PutUint16(rr[4:6], dnsmessage.ClassINET)
		binary.BigEndian.PutUint32(rr[6:10], p.ttl)
		binary.BigEndian.PutUint16(rr[10:12], 16)
		copy(rr[12:28], p.aaaa[i][:])
		resp = append(resp, rr[:]...)
	}
	if hasOPT {
		resp = append(resp, data[qEnd:qEnd+11]...)
	}
	return resp
}

func (s *StaticForwarder) ForwardDNS(data []byte) ([]byte, error) {
	entry, ok := s.routing.GetStaticEntry(s.name)
	if !ok {
		return nil, fmt.Errorf("failed to get static entry")
	}

	// Fast wire path for single-question non-TXT/non-ANY queries (99.9% of
	// static lookups: A, AAAA, HTTPS, SVCB, etc.), including bare EDNS0 OPT
	// queries (version 0, flags/DO == 0, RDLEN == 0). Queries with EDNS0
	// options (Cookie, ECS, padding, etc.) or non-zero flags (DO bit) fall back
	// to miekg/dns so their OPT record is preserved verbatim.
	if len(data) >= 17 &&
		binary.BigEndian.Uint16(data[4:6]) == 1 &&
		binary.BigEndian.Uint16(data[6:8]) == 0 &&
		binary.BigEndian.Uint16(data[8:10]) == 0 {
		arcount := binary.BigEndian.Uint16(data[10:12])
		if arcount <= 1 {
			if nameEnd, err := dnsSkipDomain(data, 12); err == nil && nameEnd+4 <= len(data) {
				qEnd := nameEnd + 4
				qtype := binary.BigEndian.Uint16(data[nameEnd : nameEnd+2])
				if qtype != dnsmessage.TypeTXT && qtype != dnsmessage.TypeANY {
					if arcount == 0 && qEnd == len(data) {
						return buildStaticWireResponse(data, qEnd, qtype, false, s.parsedEntry(entry)), nil
					}
					if arcount == 1 &&
						qEnd+11 == len(data) &&
						data[qEnd] == 0x00 &&
						binary.BigEndian.Uint16(data[qEnd+1:qEnd+3]) == dnsmessage.TypeOPT &&
						binary.BigEndian.Uint32(data[qEnd+5:qEnd+9]) == 0 &&
						binary.BigEndian.Uint16(data[qEnd+9:qEnd+11]) == 0 {
						return buildStaticWireResponse(data, qEnd, qtype, true, s.parsedEntry(entry)), nil
					}
				}
			}
		}
	}

	// Fallback to miekg/dns for TXT, ANY, EDNS0 additional records, or unusual packets.
	var msg dnsmessage.Msg
	if err := msg.Unpack(data); err != nil {
		return nil, fmt.Errorf("failed to unpack DNS request: %w", err)
	}

	if len(msg.Question) == 0 {
		return nil, fmt.Errorf("DNS request has no question section")
	}

	q := msg.Question[0]
	qname := q.Name
	qtype := q.Qtype

	var answers []dnsmessage.RR
	// Use configured TTL or default (300)
	ttl := entry.TTL
	if ttl == 0 {
		ttl = 300
	}

	// Add A records
	if qtype == dnsmessage.TypeA || qtype == dnsmessage.TypeANY {
		for _, ip := range entry.A {
			addr, err := netip.ParseAddr(ip)
			if err != nil {
				continue
			}
			if !addr.Is4() {
				continue
			}
			answers = append(answers, &dnsmessage.A{
				Hdr: dnsmessage.RR_Header{
					Name:   qname,
					Rrtype: dnsmessage.TypeA,
					Class:  dnsmessage.ClassINET,
					Ttl:    ttl,
				},
				A: addr.AsSlice(),
			})
		}
	}

	// Add AAAA records
	if qtype == dnsmessage.TypeAAAA || qtype == dnsmessage.TypeANY {
		for _, ip := range entry.AAAA {
			addr, err := netip.ParseAddr(ip)
			if err != nil {
				continue
			}
			if !addr.Is6() {
				continue
			}
			answers = append(answers, &dnsmessage.AAAA{
				Hdr: dnsmessage.RR_Header{
					Name:   qname,
					Rrtype: dnsmessage.TypeAAAA,
					Class:  dnsmessage.ClassINET,
					Ttl:    ttl,
				},
				AAAA: addr.AsSlice(),
			})
		}
	}

	// Add TXT records
	if qtype == dnsmessage.TypeTXT || qtype == dnsmessage.TypeANY {
		for _, txt := range entry.TXT {
			answers = append(answers, &dnsmessage.TXT{
				Hdr: dnsmessage.RR_Header{
					Name:   qname,
					Rrtype: dnsmessage.TypeTXT,
					Class:  dnsmessage.ClassINET,
					Ttl:    ttl,
				},
				Txt: []string{txt},
			})
		}
	}

	msg.Answer = answers
	msg.Rcode = dnsmessage.RcodeSuccess
	msg.Response = true
	msg.RecursionAvailable = true
	msg.Truncated = false

	// Pack the response
	resp, err := msg.Pack()
	if err != nil {
		return nil, fmt.Errorf("failed to pack DNS response: %w", err)
	}

	return resp, nil
}
