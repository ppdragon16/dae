package control

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"net"
	"sync"
	"time"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/outbound/pkg/fastrand"
	"github.com/daeuniverse/outbound/pool"
	log "github.com/sirupsen/logrus"
)

const (
	dnsRetryInterval = 1 * time.Second
	dnsRetryCount    = 2

	// maxDnsIdRandomAttempts bounds the random draws used to find a free
	// transaction id before falling back to a deterministic linear probe.
	maxDnsIdRandomAttempts = 8

	// defaultDNSAttemptDeadline bounds a single DNS attempt's write
	// AND read against the upstream. Note: writing the underlying quic
	// stream could got stuck on not alive dialer's connection.
	defaultDNSAttemptDeadline = 2 * time.Second

	// streamCloseTimeoutThreshold is the number of consecutive upstream query
	// timeouts (with no intervening responses received on the stream) required
	// to tear down a shared TCP DnsManager while other queries are still in
	// flight. Avoids a single slow/lame query killing concurrent healthy queries
	// while still reaping genuinely blackholed TCP connections.
	streamCloseTimeoutThreshold = 2
)

type leveledError struct {
	err   error
	level log.Level
}

func (e *leveledError) Error() string {
	return e.err.Error()
}

func (e *leveledError) Unwrap() error {
	return e.err
}

func (e *leveledError) Level() log.Level {
	return e.level
}

// ErrDisabled is returned by AsXxx when the log level is disabled.
// It is used to trigger error handling without allocating a real error.
var ErrDisabled = errors.New("disabled")

var leveledErrorPool = sync.Pool{
	New: func() any {
		return &leveledError{}
	},
}

func getLeveledError(err error, level log.Level) error {
	if err == nil {
		return nil
	}
	le := leveledErrorPool.Get().(*leveledError)
	le.err = err
	le.level = level
	return le
}

func AsInfo(err error, format string, args ...any) error {
	if !log.IsLevelEnabled(log.InfoLevel) {
		return ErrDisabled
	}
	var wrappedErr error
	if err == nil {
		wrappedErr = common.Errf(format, args...)
	} else {
		wrappedErr = common.Wrap(err, format, args...)
	}
	return getLeveledError(wrappedErr, log.InfoLevel)
}
func AsWarn(err error, format string, args ...any) error {
	if !log.IsLevelEnabled(log.WarnLevel) {
		return ErrDisabled
	}
	var wrappedErr error
	if err == nil {
		wrappedErr = common.Errf(format, args...)
	} else {
		wrappedErr = common.Wrap(err, format, args...)
	}
	return getLeveledError(wrappedErr, log.WarnLevel)
}
func AsError(err error, format string, args ...any) error {
	if !log.IsLevelEnabled(log.ErrorLevel) {
		return ErrDisabled
	}
	var wrappedErr error
	if err == nil {
		wrappedErr = common.Errf(format, args...)
	} else {
		wrappedErr = common.Wrap(err, format, args...)
	}
	return getLeveledError(wrappedErr, log.ErrorLevel)
}
func AsDebug(err error, format string, args ...any) error {
	if !log.IsLevelEnabled(log.DebugLevel) {
		return ErrDisabled
	}
	var wrappedErr error
	if err == nil {
		wrappedErr = common.Errf(format, args...)
	} else {
		wrappedErr = common.Wrap(err, format, args...)
	}
	return getLeveledError(wrappedErr, log.DebugLevel)
}
func AsTrace(err error, format string, args ...any) error {
	if !log.IsLevelEnabled(log.TraceLevel) {
		return ErrDisabled
	}
	var wrappedErr error
	if err == nil {
		wrappedErr = common.Errf(format, args...)
	} else {
		wrappedErr = common.Wrap(err, format, args...)
	}
	return getLeveledError(wrappedErr, log.TraceLevel)
}

type DnsManager struct {
	conn    net.Conn
	mu      sync.Mutex
	writeMu sync.Mutex
	recvMap map[uint16]chan []byte
	ctx     context.Context
	cancel  context.CancelFunc

	// udpReadBuf is exclusively used by the single read() goroutine for plain
	// UDP upstream replies, avoiding per-packet outbound/pool mutex locks.
	udpReadBuf [consts.EthernetMtu]byte

	// recvSeq and consecutiveTimeouts track stream liveness under m.mu.
	// recvSeq increments on every valid response received in feed(), proving
	// the shared connection is making forward progress.
	recvSeq             uint64
	consecutiveTimeouts int

	stream bool
	dialer string
}

func NewDnsManager(conn net.Conn, stream bool, dialer string) *DnsManager {
	ctx, cancel := context.WithCancel(context.TODO())
	m := &DnsManager{
		conn:    conn,
		recvMap: make(map[uint16]chan []byte),
		ctx:     ctx,
		cancel:  cancel,
		stream:  stream,
		dialer:  dialer,
	}
	go m.run()
	return m
}

func (m *DnsManager) run() {
	for {
		var data []byte
		var err error
		if data, err = m.read(); err != nil {
			if le, ok := err.(*leveledError); ok {
				if log.IsLevelEnabled(le.Level()) {
					log.WithError(err).Logf(le.Level(), "DnsManager closed, dialer: %v", m.dialer)
				}
				le.err = nil
				leveledErrorPool.Put(le)
			}
			m.Close()
			return
		}
		m.feed(data)
	}
}

func (m *DnsManager) read() (data []byte, err error) {
	if m.stream {
		var lenBuf [2]byte
		// Read two byte length.
		if _, err = io.ReadFull(m.conn, lenBuf[:]); err != nil {
			return nil, AsDebug(err, "failed to read tcp DNS resp payload length")
		}
		msgLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		// Defensive bound: the two-byte length field cannot encode more than
		// consts.DnsMaxMessageSize, so this only trips if the framing changes.
		if msgLen > consts.DnsMaxMessageSize {
			return nil, AsWarn(err, "tcp dns msg len too large: %d > %d", msgLen, consts.DnsMaxMessageSize)
		}
		data = make([]byte, msgLen)
		if _, err = io.ReadFull(m.conn, data); err != nil {
			return nil, AsDebug(err, "failed to read tcp DNS resp payload")
		}
	} else {
		// MTU-sized on purpose: the upstream-facing query is clamped to
		// dnsUDPPayloadCap (1232) before it is sent, so a plain UDP upstream
		// can never legitimately answer with more than fits this bucket —
		// anything larger comes back over TCP via the TC bit instead. Keep
		// the two in sync: raising the clamp without raising this buffer
		// silently truncates answers again.
		buf := m.udpReadBuf[:]
		var n int
		if n, err = m.conn.Read(buf); err != nil {
			return nil, AsDebug(err, "failed to read udp DNS resp payload")
		}
		data = make([]byte, n)
		copy(data, buf[:n])
	}
	return data, nil
}

func (m *DnsManager) feed(data []byte) {
	if len(data) < 12 {
		log.Errorf("Wrong DNS response: length %d too short, data: %v", len(data), data)
		return
	}
	id := dnsId(data)
	// The lookup AND the delivery must happen under m.mu. Resolve removes its
	// entry, drains the channel and returns it to recvChannelPool under the
	// same lock; if the send were done after unlocking, a response arriving in
	// that window would be pushed into a recycled channel and then handed to an
	// unrelated Resolve call, which would return this foreign response (for a
	// different question) as its own answer.
	m.mu.Lock()
	m.recvSeq++
	m.consecutiveTimeouts = 0
	ch, ok := m.recvMap[id]
	if !ok {
		m.mu.Unlock()
		if log.IsLevelEnabled(log.DebugLevel) {
			log.Debugf("Unknown dns resp msg, stream: %v, id: %v", m.stream, id)
		}
		// Ignore message from unknown session
		return
	}

	select {
	case ch <- data:
		// OK
	default:
		if log.IsLevelEnabled(log.DebugLevel) {
			log.Debugf("Drop dns resp msg, stream: %v, id: %v", m.stream, id)
		}
		// Channel full, drop the message
	}
	m.mu.Unlock()
}

func (m *DnsManager) Close() error {
	m.cancel()
	return m.conn.Close()
}

func (m *DnsManager) IsClosed() bool {
	return m.ctx.Err() != nil
}

func (m *DnsManager) writeFrame(wireBuf []byte) error {
	m.writeMu.Lock()
	defer m.writeMu.Unlock()
	_ = m.conn.SetWriteDeadline(time.Now().Add(defaultDNSAttemptDeadline))
	_, err := m.conn.Write(wireBuf)
	return err
}

var recvChannelPool = sync.Pool{
	New: func() any {
		return make(chan []byte, 1)
	},
}

var resolveTimerPool = sync.Pool{
	New: func() any {
		timer := time.NewTimer(time.Hour)
		timer.Stop()
		return timer
	},
}

// claimDnsIdLocked returns a transaction id that is not currently registered
// in recvMap. It must be called with m.mu held. A few random draws find a free
// slot immediately in practice (recvMap holds only in-flight queries); the
// linear probe guarantees termination even under pathological density.
func claimDnsIdLocked(recvMap map[uint16]chan []byte) uint16 {
	for range maxDnsIdRandomAttempts {
		id := uint16(fastrand.Intn(math.MaxUint16))
		if _, dup := recvMap[id]; !dup {
			return id
		}
	}
	for id := 0; id <= math.MaxUint16; id++ {
		if _, dup := recvMap[uint16(id)]; !dup {
			return uint16(id)
		}
	}
	// recvMap is full (65536 in-flight queries on one manager); fall back to a
	// random id rather than deadlocking.
	return uint16(fastrand.Intn(math.MaxUint16))
}

func (m *DnsManager) Resolve(ctx context.Context, data []byte) (resp []byte, err error) {
	if len(data) < 2 {
		return nil, errors.New("dns query too short")
	}
	if m.stream && len(data) > consts.DnsMaxMessageSize {
		return nil, errors.New("dns query too large for stream framing")
	}

	recvCh := recvChannelPool.Get().(chan []byte)
	m.mu.Lock()
	// recvMap keys the demultiplexer, so a duplicate id silently steals the
	// other in-flight query's channel: both responses for that id are then
	// delivered to whichever query registered last. That is how a client can
	// receive a well-formed answer to a *different* question (e.g. an A answer
	// in reply to its AAAA query). Claim a free id instead of overwriting.
	newId := claimDnsIdLocked(m.recvMap)
	m.recvMap[newId] = recvCh
	startRecvSeq := m.recvSeq
	m.mu.Unlock()

	// Build the wire frame in a dedicated pooled buffer so we never mutate the
	// caller's shared query slice and so stream writes coalesce the 2-byte
	// length prefix and payload into one write under m.writeMu.
	var wireBuf []byte
	if m.stream {
		wireBuf = pool.GetBuffer(len(data) + 2)
		binary.BigEndian.PutUint16(wireBuf[0:2], uint16(len(data)))
		copy(wireBuf[2:], data)
		dnsIdSet(wireBuf[2:], newId)
	} else {
		wireBuf = pool.GetBuffer(len(data))
		copy(wireBuf, data)
		dnsIdSet(wireBuf, newId)
	}
	defer pool.PutBuffer(wireBuf)

	var timer *time.Timer
	var upstreamTimedOut bool
	var writeFailed bool
	defer func() {
		// Cleanup timer
		if timer != nil {
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			resolveTimerPool.Put(timer)
		}
		m.mu.Lock()
		delete(m.recvMap, newId)
		remaining := len(m.recvMap)
		// A write failure on a length-framed TCP stream may have left a
		// partial prefix/payload on the wire, desynchronizing all future
		// multiplexed frames; tear down the stream immediately.
		closeStream := m.stream && writeFailed
		healthyTimeout := false
		if upstreamTimedOut {
			if m.recvSeq == startRecvSeq {
				m.consecutiveTimeouts++
				if m.stream && (remaining == 0 || m.consecutiveTimeouts >= streamCloseTimeoutThreshold) {
					closeStream = true
				}
			} else {
				// Another response arrived while this query waited, so the
				// shared stream is healthy and only this query timed out.
				m.consecutiveTimeouts = 0
				healthyTimeout = true
			}
		}
		clearDeadline := remaining == 0 && (err == nil || healthyTimeout || (!upstreamTimedOut && ctx.Err() != nil))
		if clearDeadline {
			// Clear the attempt read deadline only when the exchange succeeded,
			// the stream proved healthy during an isolated slow query, or the
			// caller's context ended (e.g. DoTcpAndUdp race loser) and no
			// queries remain in flight. On silent upstream timeout or write
			// failure, leave the deadline armed so blackholed connections are reaped.
			_ = m.conn.SetReadDeadline(time.Time{})
		}
		m.mu.Unlock()
		if closeStream {
			m.Close()
		}
		// Cleanup recvCh
		select {
		case <-recvCh:
		default:
		}
		recvChannelPool.Put(recvCh)
	}()

	if m.stream {
		// TCP is already reliable and ordered: retransmitting the same query
		// over the same stream causes duplicate upstream replies. Send once and
		// wait up to the full attempt timeout budget. Give the socket read
		// deadline headroom past the per-query timer so a healthy shared stream's
		// read loop does not time out and close before the timed-out query's
		// defer can observe recvSeq progress and clear the deadline.
		if err := m.writeFrame(wireBuf); err != nil {
			writeFailed = true
			return nil, err
		}
		streamBudget := time.Duration(dnsRetryCount) * dnsRetryInterval
		m.mu.Lock()
		_ = m.conn.SetReadDeadline(time.Now().Add(streamBudget + dnsRetryInterval))
		m.mu.Unlock()
		timer = resolveTimerPool.Get().(*time.Timer)
		timer.Reset(streamBudget)

		select {
		case <-m.ctx.Done():
			return nil, net.ErrClosed
		case <-ctx.Done():
			return nil, ctx.Err()
		case recvMsg := <-recvCh:
			return recvMsg, nil
		case <-timer.C:
		}
	} else {
		for range dnsRetryCount {
			if err := m.writeFrame(wireBuf); err != nil {
				writeFailed = true
				return nil, err
			}
			m.mu.Lock()
			_ = m.conn.SetReadDeadline(time.Now().Add(defaultDNSAttemptDeadline))
			m.mu.Unlock()
			if timer == nil {
				timer = resolveTimerPool.Get().(*time.Timer)
			}
			timer.Reset(dnsRetryInterval)

			select {
			case <-m.ctx.Done():
				return nil, net.ErrClosed
			case <-ctx.Done():
				return nil, ctx.Err()
			case recvMsg := <-recvCh:
				return recvMsg, nil
			case <-timer.C:
			}
		}
	}

	// Pool-level visibility only: this connection is shared by every client,
	// so the requester is unknowable here -- the client-facing warning with
	// src/dst lives in DnsController.Handle, which owns that context.
	if log.IsLevelEnabled(log.DebugLevel) {
		qInfo := dnsQueryInfo(data)
		log.Debugf("dns timeout, stream: %v, qname: %v, qtype: %v", m.stream, qInfo.qname, qInfo.qtype)
	}
	upstreamTimedOut = true
	return nil, context.DeadlineExceeded
}
