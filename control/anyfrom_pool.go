/*
*  SPDX-License-Identifier: AGPL-3.0-only
*  Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	log "github.com/daeuniverse/dae/pkg/logger"

	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/outbound/pool"
)

// mmsghdr mirrors Linux struct mmsghdr for sendmmsg(2).
// Not defined in x/sys/unix, so we define it here.
// Trailing alignment padding is supplied automatically by the compiler to match
// the kernel ABI on both 64-bit (64 B) and 32-bit (32 B) targets, LE and BE.
type mmsghdr struct {
	hdr    unix.Msghdr
	msgLen uint32
}

const (
	sendBufSlots   = 16
	sendBufTimeout = 10 * time.Millisecond

	// batchThreshold is the number of direct writes before the
	// connection switches permanently from direct sendto to batched
	// sendmmsg.  Below this threshold, writes go directly to avoid
	// the timer latency for sparse traffic like H3 page loads.
	batchThreshold = sendBufSlots / 2 // 8

	// anyfromRefClosed is stored in Anyfrom.refCount (via CAS from 0 on expiry
	// or Store on pool shutdown) to permanently prevent fast-path Obtain from
	// acquiring an entry that is being closed.
	anyfromRefClosed int32 = -1 << 30
)

type sendReq struct {
	data []byte // pool buffer, freed after flush
	dst  netip.AddrPort
}

// fastBuf is a timer-free batch used by latency-sensitive senders (DNS
// replies). The goroutine that finds no flush in progress drains the whole
// queue with sendmmsg, so a lone reply goes out immediately while a busy
// socket amortizes several replies over one syscall.
type fastBuf struct {
	mu       sync.Mutex
	n        int
	flushing bool
	closed   bool
	reqs     [sendBufSlots]sendReq
}

type sendBuf struct {
	mu          sync.Mutex
	reqs        [sendBufSlots]sendReq
	lastDst     netip.AddrPort
	count       int
	closed      bool
	flushing    bool          // true while one goroutine is draining via sendBatch
	flushWanted bool          // true when flushSendBuf/timer asked to drain partial batches too
	flushDone   chan struct{} // lazily created & closed when flushing finishes or queue space frees
	timerArmed  bool          // true while timer is scheduled to fire onSendBufTimer
	timer       *time.Timer   // fires sendBufTimeout after first request
}

// sendBatchOp holds the sendmmsg(2) scratch arrays for one flush. Pooling it
// keeps sendBatch allocation-free even though rawConn.Control takes a closure
// across an interface boundary.
type sendBatchOp struct {
	msgs     [sendBufSlots]mmsghdr
	iovs     [sendBufSlots]unix.Iovec
	rawAddrs [sendBufSlots][28]byte
	addrLens [sendBufSlots]uint32
	n        int
	sent     uintptr
	errno    syscall.Errno
	fn       func(uintptr)
}

func (op *sendBatchOp) run(fd uintptr) {
	op.sent, _, op.errno = unix.Syscall6(
		unix.SYS_SENDMMSG,
		fd,
		uintptr(unsafe.Pointer(&op.msgs[0])),
		uintptr(op.n),
		0, 0, 0,
	)
}

var sendBatchOpPool = sync.Pool{
	New: func() any {
		op := &sendBatchOp{}
		op.fn = op.run
		return op
	},
}

type Anyfrom struct {
	*net.UDPConn
	deadlineTimer *time.Timer
	ttl           time.Duration
	refCount      int32
	// sawActivity replaces per-Recycle time.Now().UnixNano() stores with a
	// read-first atomic flag: steady-state DNS traffic does zero time.Now()
	// calls and zero MESI cache-line writes on this field.
	sawActivity atomic.Bool
	timerArmed  atomic.Bool

	// rawConn is resolved once from SyscallConn(). sendBatch executes
	// sendmmsg(2) inside rawConn.Control so Go's internal/poll.FD holds an
	// active fd reference for the duration of the syscall and cannot close or
	// recycle the OS fd while a flush is in flight.
	rawConnOnce sync.Once
	rawConn     syscall.RawConn
	rawConnErr  error
	closed      atomic.Bool

	// sBufPending lets sparse WriteToAddrPort skip sBuf.mu.Lock() when no
	// batched packets are queued.
	sBufPending atomic.Bool
	_           [64]byte // isolate hot fastBuf from refCount/sawActivity
	sBuf        sendBuf
	fastBuf     fastBuf

	// Burst detection: writes are counted in a sliding sendBufTimeout
	// window.  Below batchThreshold they go direct; above it they switch
	// to batched sendmmsg.  When the gap since the last write exceeds
	// sendBufTimeout the counter resets.  Pending batch data is always
	// flushed by the timer, so no lock is needed here.
	singleWriteCount atomic.Int64
	lastWriteNano    atomic.Int64
}

const (
	anyfromShardCount = 64
	anyfromShardMask  = anyfromShardCount - 1
)

type anyfromShard struct {
	// fastSnap is an immutable CoW mirror of pool: avoids sync.Map.Load's
	// 24B netip.AddrPort -> any heap boxing on every DNS query.
	fastSnap atomic.Pointer[map[netip.AddrPort]*Anyfrom]
	_        [64 - unsafe.Sizeof(atomic.Pointer[byte]{})]byte
	mu       sync.RWMutex
	pool     map[netip.AddrPort]*Anyfrom
	_        [64]byte
}

func (s *anyfromShard) publishSnapLocked() {
	if len(s.pool) == 0 {
		s.fastSnap.Store(nil)
		return
	}
	snap := make(map[netip.AddrPort]*Anyfrom, len(s.pool))
	for k, v := range s.pool {
		snap[k] = v
	}
	s.fastSnap.Store(&snap)
}

func anyfromShardIdx(addr netip.AddrPort) uint64 {
	b := addr.Addr().As16()
	h := binary.LittleEndian.Uint64(b[0:8]) ^ binary.LittleEndian.Uint64(b[8:16]) ^ uint64(addr.Port())*0x9e3779b97f4a7c15
	h ^= h >> 33
	h *= 0xff51afd7ed558ccd
	return (h >> 32) & anyfromShardMask
}

// AnyfromPool is a full-cone udp listener pool
type AnyfromPool struct {
	shards   [anyfromShardCount]anyfromShard
	afReqCh  chan *afRequest
	done     chan struct{}
	stopOnce sync.Once
}

func (p *AnyfromPool) shardFor(lAddr netip.AddrPort) *anyfromShard {
	return &p.shards[anyfromShardIdx(lAddr)]
}

var defaultAnyfromPool atomic.Pointer[AnyfromPool]

func getDefaultAnyfromPool() *AnyfromPool {
	return defaultAnyfromPool.Load()
}

func setDefaultAnyfromPool(p *AnyfromPool) {
	defaultAnyfromPool.Store(p)
}

func NewAnyfromPool() *AnyfromPool {
	p := &AnyfromPool{
		afReqCh: make(chan *afRequest, 128),
		done:    make(chan struct{}),
	}
	for i := range p.shards {
		p.shards[i].pool = make(map[netip.AddrPort]*Anyfrom, 4)
	}
	return p
}

type afResponse struct {
	conn *net.UDPConn
	err  error
}

type afRequest struct {
	lAddr     string
	afResCh   chan *afResponse
	cancelled atomic.Bool
}

func (p *AnyfromPool) Start(ctx context.Context) {
	if ctx.Err() != nil {
		p.stopOnce.Do(func() {
			if p.done != nil {
				close(p.done)
			}
		})
		return
	}
	lc := net.ListenConfig{
		Control: func(network string, address string, c syscall.RawConn) error {
			return dialer.TransparentControl(c)
		},
		KeepAlive: 0,
	}
	GetDaeNetns().With(func() error {
		defer func() {
			p.stopOnce.Do(func() {
				if p.done != nil {
					close(p.done)
				}
			})
			for i := range p.shards {
				s := &p.shards[i]
				s.mu.Lock()
				for _, af := range s.pool {
					atomic.StoreInt32(&af.refCount, anyfromRefClosed)
					if af.deadlineTimer != nil {
						af.deadlineTimer.Stop()
						af.deadlineTimer = nil
					}
					af.Close()
				}
				s.pool = make(map[netip.AddrPort]*Anyfrom)
				s.fastSnap.Store(nil)
				s.mu.Unlock()
			}
		}()
		for {
			select {
			case <-ctx.Done():
				return nil
			case req, ok := <-p.afReqCh:
				if !ok {
					return nil
				}
				if req.cancelled.Load() {
					continue
				}
				pc, err := lc.ListenPacket(ctx, "udp", req.lAddr)
				if err != nil {
					req.afResCh <- &afResponse{conn: nil, err: err}
				} else {
					conn := pc.(*net.UDPConn)
					req.afResCh <- &afResponse{conn: conn, err: nil}
					// Dekker pair with createAnyfrom cancellation: if the caller
					// already timed out or stopped, reclaim the unread conn and close it.
					if req.cancelled.Load() {
						select {
						case r := <-req.afResCh:
							if r.conn != nil {
								_ = r.conn.Close()
							}
						default:
						}
					}
				}
			}
		}
	})
}

func (p *AnyfromPool) createAnyfrom(lAddr netip.AddrPort, ttl time.Duration) (*Anyfrom, error) {
	afResCh := make(chan *afResponse, 1)
	req := &afRequest{lAddr: lAddr.String(), afResCh: afResCh}
	timer := time.NewTimer(1 * time.Second)
	defer timer.Stop()
	select {
	case <-p.done:
		return nil, net.ErrClosed
	case p.afReqCh <- req:
	case <-timer.C:
		return nil, errors.New("timeout to create UDP conn for Anyfrom")
	}
	cancelReq := func() {
		req.cancelled.Store(true)
		select {
		case afRes := <-afResCh:
			if afRes.conn != nil {
				_ = afRes.conn.Close()
			}
		default:
		}
	}
	select {
	case <-p.done:
		cancelReq()
		return nil, net.ErrClosed
	case afRes := <-afResCh:
		if afRes.err != nil {
			return nil, afRes.err
		}

		initialRefCount := int32(1)
		if ttl == 0 {
			// zero-ttl means "immortal".
			initialRefCount = 2
		}
		af := &Anyfrom{
			UDPConn:  afRes.conn,
			ttl:      ttl,
			refCount: initialRefCount,
		}
		af.sawActivity.Store(true)

		s := p.shardFor(lAddr)
		s.pool[lAddr] = af
		s.publishSnapLocked()
		return af, nil
	case <-timer.C:
		cancelReq()
		return nil, errors.New("timeout to create UDP conn for Anyfrom")
	}
}

func (af *Anyfrom) tryAcquire() bool {
	for {
		rc := atomic.LoadInt32(&af.refCount)
		if rc < 0 {
			return false
		}
		if atomic.CompareAndSwapInt32(&af.refCount, rc, rc+1) {
			return true
		}
	}
}

func (p *AnyfromPool) Obtain(lAddr netip.AddrPort, ttl time.Duration) (conn *Anyfrom, err error) {
	s := p.shardFor(lAddr)
	if snap := s.fastSnap.Load(); snap != nil {
		if af, ok := (*snap)[lAddr]; ok && af.tryAcquire() {
			return af, nil
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if af, ok := s.pool[lAddr]; ok {
		if af.tryAcquire() {
			return af, nil
		}
		delete(s.pool, lAddr)
		s.publishSnapLocked()
	}

	return p.createAnyfrom(lAddr, ttl)
}

// ensureRawConn lazily resolves syscall.RawConn from UDPConn.
func (af *Anyfrom) ensureRawConn() (syscall.RawConn, error) {
	af.rawConnOnce.Do(func() {
		if af.UDPConn == nil {
			af.rawConnErr = net.ErrClosed
			return
		}
		af.rawConn, af.rawConnErr = af.UDPConn.SyscallConn()
	})
	return af.rawConn, af.rawConnErr
}

// BatchWriteToAddrPort queues b for the next sendmmsg(2) batch, which goes out
// after at most sendBufTimeout. Batching 8 requests reduces syscall count while
// keeping worst-case latency bounded to 10 ms.
//
// b is owned by Anyfrom from the moment this method is called: it is sent
// asynchronously and returned to the pool after the flush, so the caller must
// not touch or recycle it. Ownership transfers even when an error is returned.
func (af *Anyfrom) BatchWriteToAddrPort(b []byte, dst netip.AddrPort) (int, error) {
	if af.closed.Load() {
		pool.PutBuffer(b)
		return 0, net.ErrClosed
	}
	if _, err := af.ensureRawConn(); err != nil {
		pool.PutBuffer(b)
		return 0, err
	}

	data := b

	af.sBuf.mu.Lock()
	for af.sBuf.count >= sendBufSlots && !af.sBuf.closed {
		// Another full batch filled reqs while an earlier sendBatch is still
		// in flight; wait for the active flusher to drain it in FIFO order.
		af.waitSendBufLocked()
	}
	if af.sBuf.closed {
		af.sBuf.mu.Unlock()
		pool.PutBuffer(b)
		return 0, net.ErrClosed
	}

	idx := af.sBuf.count
	// If same destination as previous slot, zero the dst so
	// sendBatch can reuse the previous sockaddr encoding.
	if idx > 0 && af.sBuf.lastDst == dst {
		af.sBuf.reqs[idx] = sendReq{data: data}
	} else {
		af.sBuf.reqs[idx] = sendReq{data: data, dst: dst}
		af.sBuf.lastDst = dst
	}
	af.sBuf.count++
	// Any queued or in-flight batched datagram keeps sBufPending true so a
	// subsequent direct WriteToAddrPort waits for sendBatch to finish first.
	af.sBufPending.Store(true)

	if af.sBuf.count >= sendBufSlots && !af.sBuf.flushing {
		// Buffer full and no flusher active: become the single ordered flusher,
		// copy out to a stack array, and release sBuf.mu before sendmmsg(2) so
		// concurrent producers can keep filling reqs without blocking on the
		// syscall while sBufPending stays true until sendBatch completes.
		var batch [sendBufSlots]sendReq
		n := af.takeSendBufLocked(&batch)
		af.sBuf.flushing = true
		af.sBuf.mu.Unlock()
		af.drainSendBuf(batch[:n])
		return len(b), nil
	}

	if af.sBuf.count == 1 && !af.sBuf.timerArmed {
		// First request in a partial batch with no timer armed: arm the lazy
		// flush timer. If already armed from an earlier batch, leave it be.
		af.sBuf.timerArmed = true
		if af.sBuf.timer == nil {
			af.sBuf.timer = time.AfterFunc(sendBufTimeout, af.onSendBufTimer)
		} else {
			af.sBuf.timer.Reset(sendBufTimeout)
		}
	}

	af.sBuf.mu.Unlock()
	return len(b), nil
}

// WriteToAddrPort writes b to dst, choosing between direct sendto and
// batched sendmmsg automatically.  Writes are counted in a sliding
// sendBufTimeout window.  Below batchThreshold they go direct; above
// it they go batched for the remainder of the window.  When the gap
// since the last write exceeds sendBufTimeout the counter resets,
// preventing low-frequency flows (e.g. DoQ) from entering batch mode.
// Pending batch data is flushed by the timer — no explicit flush is
// needed on window expiry.
// Callers that must bypass batching (e.g. DNS, games) can use the
// promoted WriteToUDPAddrPort directly.
//
// Like BatchWriteToAddrPort, b is owned by Anyfrom: it is either sent
// synchronously and recycled here, or queued for the next batch. The caller
// must not touch or recycle it, including on error.
func (af *Anyfrom) WriteToAddrPort(b []byte, dst netip.AddrPort) (int, error) {
	now := time.Now().UnixNano()
	if now-af.lastWriteNano.Load() > sendBufTimeout.Nanoseconds() {
		af.singleWriteCount.Store(0)
	}
	af.lastWriteNano.Store(now)

	if af.singleWriteCount.Add(1) <= batchThreshold {
		// Flush any pending batch data from a previous window to
		// preserve packet ordering.  Normally the timer has already
		// fired, but scheduling delays can leave data stranded.
		if af.sBufPending.Load() {
			af.flushSendBuf()
		}
		n, err := af.UDPConn.WriteToUDPAddrPort(b, dst)
		pool.PutBuffer(b)
		return n, err
	}
	return af.BatchWriteToAddrPort(b, dst)
}

// wakeSendBufWaitersLocked wakes any goroutines waiting for sBuf flushing to
// finish or for queue space to free up. Caller must hold af.sBuf.mu.
func (af *Anyfrom) wakeSendBufWaitersLocked() {
	if af.sBuf.flushDone != nil {
		close(af.sBuf.flushDone)
		af.sBuf.flushDone = nil
	}
}

// waitSendBufLocked releases af.sBuf.mu, waits for a wake signal, and
// re-acquires af.sBuf.mu. Caller must hold af.sBuf.mu.
func (af *Anyfrom) waitSendBufLocked() {
	ch := af.sBuf.flushDone
	if ch == nil {
		ch = make(chan struct{})
		af.sBuf.flushDone = ch
	}
	af.sBuf.mu.Unlock()
	<-ch
	af.sBuf.mu.Lock()
}

// takeSendBufLocked copies queued requests into dst and resets the queue.
// Caller must hold af.sBuf.mu.
func (af *Anyfrom) takeSendBufLocked(dst *[sendBufSlots]sendReq) int {
	n := af.sBuf.count
	copy(dst[:n], af.sBuf.reqs[:n])
	clear(af.sBuf.reqs[:n])
	af.sBuf.lastDst = netip.AddrPort{}
	af.sBuf.count = 0
	return n
}

// drainSendBuf sends first and any subsequent full (or requested partial)
// batches in strict FIFO order without holding af.sBuf.mu across sendmmsg(2).
// Caller must have set af.sBuf.flushing = true and af.sBufPending = true.
func (af *Anyfrom) drainSendBuf(first []sendReq) {
	af.sendBatch(first)
	var batch [sendBufSlots]sendReq
	for {
		af.sBuf.mu.Lock()
		if af.sBuf.closed {
			af.sBuf.flushing = false
			af.sBuf.flushWanted = false
			af.sBufPending.Store(false)
			af.wakeSendBufWaitersLocked()
			af.sBuf.mu.Unlock()
			return
		}
		if af.sBuf.count >= sendBufSlots || (af.sBuf.flushWanted && af.sBuf.count > 0) {
			n := af.takeSendBufLocked(&batch)
			af.sBuf.flushWanted = false
			// Free queue space for any producer waiting on a full buffer.
			af.wakeSendBufWaitersLocked()
			af.sBuf.mu.Unlock()
			af.sendBatch(batch[:n])
			continue
		}
		af.sBuf.flushing = false
		af.sBuf.flushWanted = false
		af.sBufPending.Store(af.sBuf.count > 0)
		af.wakeSendBufWaitersLocked()
		af.sBuf.mu.Unlock()
		return
	}
}

// flushSendBuf ensures all currently queued and in-flight timed-batch packets
// have completed sendmmsg(2) before returning, preserving strict ordering ahead
// of a subsequent direct WriteToAddrPort without holding sBuf.mu across syscalls.
func (af *Anyfrom) flushSendBuf() {
	af.sBuf.mu.Lock()
	for {
		if af.sBuf.closed {
			af.sBuf.mu.Unlock()
			return
		}
		if af.sBuf.flushing {
			if af.sBuf.count > 0 {
				af.sBuf.flushWanted = true
			}
			af.waitSendBufLocked()
			continue
		}
		if af.sBuf.count == 0 {
			af.sBufPending.Store(false)
			af.sBuf.mu.Unlock()
			return
		}
		var batch [sendBufSlots]sendReq
		n := af.takeSendBufLocked(&batch)
		af.sBuf.flushing = true
		af.sBuf.mu.Unlock()
		af.drainSendBuf(batch[:n])
		return
	}
}

// onSendBufTimer is the lazy flush timer callback; it runs in its own
// goroutine, disarms the timer flag, and drains any remaining partial batch
// (or asks an active flusher to drain it next, preserving strict FIFO order).
func (af *Anyfrom) onSendBufTimer() {
	af.sBuf.mu.Lock()
	af.sBuf.timerArmed = false
	if af.sBuf.closed {
		af.sBuf.mu.Unlock()
		return
	}
	if af.sBuf.flushing {
		if af.sBuf.count > 0 {
			af.sBuf.flushWanted = true
		}
		af.sBuf.mu.Unlock()
		return
	}
	if af.sBuf.count == 0 {
		af.sBufPending.Store(false)
		af.sBuf.mu.Unlock()
		return
	}
	var batch [sendBufSlots]sendReq
	n := af.takeSendBufLocked(&batch)
	af.sBuf.flushing = true
	af.sBuf.mu.Unlock()
	af.drainSendBuf(batch[:n])
}

// sendBatch sends reqs in a single sendmmsg(2) call and recycles their
// buffers. It never blocks on any lock: callers pass a batch they own.
func (af *Anyfrom) sendBatch(reqs []sendReq) {
	n := len(reqs)
	if n == 0 {
		return
	}
	defer func() {
		for i := range reqs {
			putDnsRespBuf(reqs[i].data)
			reqs[i].data = nil
		}
	}()

	rawConn, err := af.ensureRawConn()
	if err != nil {
		return
	}

	op := sendBatchOpPool.Get().(*sendBatchOp)
	op.n = n
	op.sent = 0
	op.errno = 0

	lastValid := 0
	for i := range n {
		req := &reqs[i]

		// A zero-length datagram is legal, and the pool hands out an empty
		// (non-nil) slice for it: &req.data[0] would panic on that, in this
		// flush -- which runs on the batch timer or the packet goroutine, so
		// the panic takes the process down. sendmsg sends an empty datagram
		// when iov_len is 0 and the base is nil.
		var base *byte
		if len(req.data) > 0 {
			base = &req.data[0]
		}
		op.iovs[i] = unix.Iovec{Base: base}
		// Len is uint32 on 32-bit Linux and uint64 on 64-bit, so a literal
		// uint64 conversion does not compile for 386/arm/mips*; SetLen is the
		// portable setter the standard library uses for the same struct.
		op.iovs[i].SetLen(len(req.data))

		if req.dst.IsValid() {
			// Encode sockaddr for this slot, clearing any bytes left over from
			// an earlier pooled batch (e.g. IPv4 -> IPv6 reuse).
			op.rawAddrs[i] = [28]byte{}
			addr := req.dst.Addr()
			port := req.dst.Port()
			if addr.Is4() {
				binary.NativeEndian.PutUint16(op.rawAddrs[i][0:2], unix.AF_INET)
				binary.BigEndian.PutUint16(op.rawAddrs[i][2:4], port)
				a4 := addr.As4()
				copy(op.rawAddrs[i][4:8], a4[:])
				op.addrLens[i] = 16
			} else {
				binary.NativeEndian.PutUint16(op.rawAddrs[i][0:2], unix.AF_INET6)
				binary.BigEndian.PutUint16(op.rawAddrs[i][2:4], port)
				a16 := addr.As16()
				copy(op.rawAddrs[i][8:24], a16[:])
				op.addrLens[i] = 28
			}
			lastValid = i
			op.msgs[i] = mmsghdr{
				hdr: unix.Msghdr{
					Name:    &op.rawAddrs[i][0],
					Namelen: op.addrLens[i],
					Iov:     &op.iovs[i],
					Iovlen:  1,
				},
			}
		} else {
			// Same destination as a previous slot; reuse its sockaddr.
			op.msgs[i] = mmsghdr{
				hdr: unix.Msghdr{
					Name:    &op.rawAddrs[lastValid][0],
					Namelen: op.addrLens[lastValid],
					Iov:     &op.iovs[i],
					Iovlen:  1,
				},
			}
		}
	}

	ctrlErr := rawConn.Control(op.fn)
	sent := op.sent
	e := op.errno

	for i := range n {
		op.iovs[i].Base = nil
		op.msgs[i] = mmsghdr{}
	}
	sendBatchOpPool.Put(op)

	if ctrlErr != nil {
		if log.IsLevelEnabled(log.DebugLevel) && !errors.Is(ctrlErr, net.ErrClosed) {
			log.Debugf("[sendmmsg] control error: %v", ctrlErr)
		}
		return
	}
	if e != 0 {
		if log.IsLevelEnabled(log.DebugLevel) {
			log.Debugf("[sendmmsg] flush error: %v", e)
		}
	} else if int(sent) != n && log.IsLevelEnabled(log.DebugLevel) {
		// A partial batch: sendmmsg stops at the first datagram the kernel
		// refuses (EMSGSIZE for an oversized one), and the remainder is dropped
		// on purpose -- re-queueing it would duplicate the accepted prefix and
		// reorder datagrams, while UDP applications retransmit. Report the
		// shortfall rather than discarding it silently, since a silently short
		// flush is invisible in production. The level check keeps the common
		// full-flush path from paying logrus's argument boxing per batch.
		log.Debugf("[sendmmsg] flushed %d of %d datagrams", sent, n)
	}
}

// WriteToAddrPortBatched queues b for an immediate batched send. Ownership of b
// transfers to Anyfrom: it is recycled after the flush, so the caller must not
// touch it (including on error). If no flush is in progress the caller becomes
// the flusher and sends every queued reply, including ones enqueued by other
// goroutines; otherwise it returns immediately and a flusher picks the packet
// up. Unlike the timer-based path there is no added latency for a lone reply.
func (af *Anyfrom) WriteToAddrPortBatched(b []byte, dst netip.AddrPort) (int, error) {
	if af.closed.Load() {
		putDnsRespBuf(b)
		return 0, net.ErrClosed
	}
	if _, err := af.ensureRawConn(); err != nil {
		putDnsRespBuf(b)
		return 0, err
	}
	q := &af.fastBuf
	q.mu.Lock()
	if q.closed {
		q.mu.Unlock()
		putDnsRespBuf(b)
		return 0, net.ErrClosed
	}
	for q.n == sendBufSlots {
		// Full: pop and send the full batch directly, then re-check under the
		// lock so concurrent senders refilling the queue cannot push q.n past
		// sendBufSlots.
		var batch [sendBufSlots]sendReq
		copy(batch[:], q.reqs[:])
		clear(q.reqs[:])
		q.n = 0
		q.mu.Unlock()
		af.sendBatch(batch[:])
		q.mu.Lock()
		if q.closed {
			q.mu.Unlock()
			putDnsRespBuf(b)
			return 0, net.ErrClosed
		}
	}
	q.reqs[q.n] = sendReq{data: b, dst: dst}
	q.n++
	leader := !q.flushing
	if leader {
		q.flushing = true
	}
	q.mu.Unlock()
	if leader {
		af.drainFast()
	}
	return len(b), nil
}

// drainFast sends every queued datagram, looping until the queue is empty. It
// stays the flusher until it observes an empty queue while holding the lock, so
// a packet enqueued during a send is always picked up.
func (af *Anyfrom) drainFast() {
	q := &af.fastBuf
	for {
		q.mu.Lock()
		n := q.n
		if n == 0 {
			q.flushing = false
			q.mu.Unlock()
			return
		}
		var batch [sendBufSlots]sendReq
		copy(batch[:n], q.reqs[:n])
		clear(q.reqs[:n])
		q.n = 0
		q.mu.Unlock()
		af.sendBatch(batch[:n])
	}
}

// releaseSendBuf returns any pending batched data buffers to the pool without
// sending them. It is used on Close, where flushing over the wire is pointless
// and the pooled buffers would otherwise be leaked. Must hold af.sBuf.mu.
func (af *Anyfrom) releaseSendBuf() {
	for i := range af.sBuf.count {
		pool.PutBuffer(af.sBuf.reqs[i].data)
		af.sBuf.reqs[i] = sendReq{}
	}
	af.sBuf.lastDst = netip.AddrPort{}
	af.sBuf.count = 0
	af.sBufPending.Store(false)
}

func (af *Anyfrom) Close() error {
	af.closed.Store(true)
	if af.deadlineTimer != nil {
		af.deadlineTimer.Stop()
		af.deadlineTimer = nil
	}
	af.sBuf.mu.Lock()
	af.sBuf.closed = true
	af.sBuf.timerArmed = false
	if af.sBuf.timer != nil {
		af.sBuf.timer.Stop()
		af.sBuf.timer = nil
	}
	af.releaseSendBuf()
	af.wakeSendBufWaitersLocked()
	af.sBuf.mu.Unlock()
	// Pending opportunistic batches are owned by Anyfrom; a close racing with
	// a flush must not leak them.
	af.fastBuf.mu.Lock()
	af.fastBuf.closed = true
	for i := range af.fastBuf.n {
		putDnsRespBuf(af.fastBuf.reqs[i].data)
		af.fastBuf.reqs[i] = sendReq{}
	}
	af.fastBuf.n = 0
	af.fastBuf.mu.Unlock()
	if af.UDPConn == nil {
		return nil
	}
	return af.UDPConn.Close()
}

func (p *AnyfromPool) Recycle(lAddr netip.AddrPort, af *Anyfrom) {
	// Mark activity with a read-first check so steady-state DNS replies avoid
	// both time.Now() and MESI cache-line invalidation.
	if !af.sawActivity.Load() {
		af.sawActivity.Store(true)
	}
	if atomic.AddInt32(&af.refCount, -1) > 0 {
		return
	}
	// Fast path: the lazy expiry timer is already armed (or af is closing).
	// The timer callback checks sawActivity when it fires and re-arms itself,
	// avoiding p.mu.Lock() + Timer.Reset() on every zero-ref transition.
	if af.timerArmed.Load() || af.closed.Load() {
		return
	}
	p.armExpiryTimer(lAddr, af)
}

func (p *AnyfromPool) armExpiryTimer(lAddr netip.AddrPort, af *Anyfrom) {
	s := p.shardFor(lAddr)
	s.mu.Lock()
	defer s.mu.Unlock()
	if af.closed.Load() || af.deadlineTimer != nil {
		return
	}
	af.deadlineTimer = time.AfterFunc(af.ttl, func() {
		p.onAnyfromExpire(lAddr, af)
	})
	af.timerArmed.Store(true)
}

func (p *AnyfromPool) onAnyfromExpire(lAddr netip.AddrPort, af *Anyfrom) {
	s := p.shardFor(lAddr)
	s.mu.Lock()
	defer s.mu.Unlock()
	if af.closed.Load() || af.deadlineTimer == nil {
		return
	}
	if atomic.LoadInt32(&af.refCount) > 0 || af.sawActivity.Swap(false) {
		af.deadlineTimer.Reset(af.ttl)
		return
	}
	if !atomic.CompareAndSwapInt32(&af.refCount, 0, anyfromRefClosed) {
		if !af.closed.Load() && atomic.LoadInt32(&af.refCount) >= 0 {
			af.deadlineTimer.Reset(af.ttl)
		}
		return
	}
	if s.pool[lAddr] == af {
		delete(s.pool, lAddr)
		s.publishSnapLocked()
	}
	af.Close()
}
