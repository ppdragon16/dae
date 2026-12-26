/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"runtime"
	"syscall"
	"unsafe"

	"github.com/daeuniverse/dae/common"
	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"
)

const (
	// udpRecvBatchSize is the maximum number of datagrams drained per
	// recvmmsg(2) syscall. Matches Anyfrom's sendBufSlots (16): keeps per-reader
	// pre-armed buffer memory tiny (~28 KiB per loopUdp goroutine) while cutting
	// kernel transitions by up to 16x during bursts.
	udpRecvBatchSize = 16

	// udpOobSize is the per-slot ancillary data buffer size for
	// IP_RECVORIGDSTADDR / IPV6_RECVORIGDSTADDR. Must be a multiple of 8 so
	// every slot's Cmsghdr is properly aligned on both 32-bit and 64-bit Linux.
	udpOobSize = 128

	// udpRawAddrSize holds a Linux sockaddr_in (16 B) or sockaddr_in6 (28 B),
	// padded to 32 B for natural 8-byte alignment across slots.
	udpRawAddrSize = 32
)

// udpBatchReceiver owns the pre-armed recvmmsg(2) scratch arrays and RX buffers
// for one loopUdp reader goroutine. It is not safe for concurrent use across
// goroutines.
type udpBatchReceiver struct {
	msgs     [udpRecvBatchSize]mmsghdr
	iovs     [udpRecvBatchSize]unix.Iovec
	oobs     [udpRecvBatchSize][udpOobSize]byte
	rawAddrs [udpRecvBatchSize][udpRawAddrSize]byte
	bufs     [udpRecvBatchSize][]byte

	// Bound once at construction so rawConn.Read(r.readFn) does not allocate a
	// closure per batch.
	readFn func(fd uintptr) bool
	count  int
	errno  syscall.Errno
}

func newUdpBatchReceiver() *udpBatchReceiver {
	r := &udpBatchReceiver{}
	r.readFn = r.readOnce
	for i := range udpRecvBatchSize {
		buf := getUdpRxBuf()
		r.bufs[i] = buf
		r.iovs[i].Base = &buf[0]
		r.iovs[i].SetLen(len(buf))
		r.msgs[i] = mmsghdr{
			hdr: unix.Msghdr{
				Name:    &r.rawAddrs[i][0],
				Namelen: udpRawAddrSize,
				Iov:     &r.iovs[i],
				Control: &r.oobs[i][0],
			},
		}
		r.msgs[i].hdr.SetIovlen(1)
		r.msgs[i].hdr.SetControllen(udpOobSize)
	}
	return r
}

// close returns all currently-armed RX buffers to udpRxBufPool and clears
// pointers so nothing leaks when loopUdp exits.
func (r *udpBatchReceiver) close() {
	for i := range udpRecvBatchSize {
		if r.bufs[i] != nil {
			putUdpRxBuf(r.bufs[i])
			r.bufs[i] = nil
		}
		r.iovs[i].Base = nil
		r.msgs[i] = mmsghdr{}
	}
}

// resetSlotKeepBuf resets the kernel-written header fields for slot i while
// keeping its already-armed RX buffer in place (used for dropped packets).
func (r *udpBatchReceiver) resetSlotKeepBuf(i int) {
	r.msgs[i].hdr.Namelen = udpRawAddrSize
	r.msgs[i].hdr.SetControllen(udpOobSize)
	r.msgs[i].hdr.Flags = 0
	r.msgs[i].msgLen = 0
}

// rearmSlot replaces the RX buffer for slot i (whose previous buffer was handed
// off to a worker) and resets its mmsghdr fields for the next recvmmsg call.
func (r *udpBatchReceiver) rearmSlot(i int) {
	buf := getUdpRxBuf()
	r.bufs[i] = buf
	r.iovs[i].Base = &buf[0]
	r.iovs[i].SetLen(len(buf))
	r.resetSlotKeepBuf(i)
}

// readOnce is the callback passed to syscall.RawConn.Read. Passing MSG_DONTWAIT
// with a NULL timeout guarantees recvmmsg(2) never blocks an OS thread: when
// the socket queue is empty it returns EAGAIN (so Go's netpoller parks the
// goroutine until data, deadline, or close); when 1..udpRecvBatchSize datagrams
// are queued it drains them in a single syscall.
func (r *udpBatchReceiver) readOnce(fd uintptr) bool {
	for {
		n, _, errno := unix.Syscall6(
			unix.SYS_RECVMMSG,
			fd,
			uintptr(unsafe.Pointer(&r.msgs[0])),
			uintptr(udpRecvBatchSize),
			uintptr(unix.MSG_DONTWAIT),
			0, // timeout = NULL (non-blocking drain)
			0,
		)
		runtime.KeepAlive(r)
		if errno == unix.EINTR {
			continue
		}
		if errno == unix.EAGAIN || errno == unix.EWOULDBLOCK {
			return false
		}
		if errno != 0 {
			r.count = 0
			r.errno = errno
			return true
		}
		r.count = int(n)
		r.errno = 0
		return true
	}
}

// recvBatch drains up to udpRecvBatchSize datagrams from rawConn via
// recvmmsg(2), validates each packet (dropping MSG_TRUNC and malformed OOB
// datagrams in place), and writes valid *udpRoutineParam entries into out[:n]
// in exact kernel arrival order.
//
// Only slots 0..r.count-1 are touched by the kernel and re-armed here; the
// remaining slots stay pre-armed for the next call.
func (r *udpBatchReceiver) recvBatch(rawConn syscall.RawConn, out *[udpRecvBatchSize]*udpRoutineParam) (int, error) {
	r.count = 0
	r.errno = 0
	if err := rawConn.Read(r.readFn); err != nil {
		return 0, err
	}
	if r.errno != 0 {
		return 0, r.errno
	}

	n := 0
	for i := range r.count {
		msg := &r.msgs[i]
		flags := msg.hdr.Flags
		msgLen := int(msg.msgLen)
		src, srcOK := parseRawSockaddr(r.rawAddrs[i][:], msg.hdr.Namelen)

		if flags&unix.MSG_TRUNC != 0 || msgLen > len(r.bufs[i]) {
			log.Warnf("Dropping truncated TPROXY UDP datagram from %v (exceeded %d-byte receive buffer)", src, len(r.bufs[i]))
			r.resetSlotKeepBuf(i)
			continue
		}
		if !srcOK {
			log.Errorf("Invalid src sockaddr from recvmmsg: namelen=%d", msg.hdr.Namelen)
			r.resetSlotKeepBuf(i)
			continue
		}

		oobn := min(int(msg.hdr.Controllen), udpOobSize)
		dst := RetrieveOriginalDest(r.oobs[i][:oobn])
		if !dst.IsValid() {
			log.Errorf("Invalid dst from oob: %v, cap: %d", r.oobs[i][:oobn], udpOobSize)
			r.resetSlotKeepBuf(i)
			continue
		}

		param := udpRoutineParamPool.Get().(*udpRoutineParam)
		param.buf = r.bufs[i][:msgLen]
		param.src = common.ConvergeAddrPort(src)
		param.dst = common.ConvergeAddrPort(dst)
		out[n] = param
		n++

		r.rearmSlot(i)
	}
	return n, nil
}

// isRecvmmsgUnsupported reports whether recvmmsg(2) is unavailable or blocked
// by the runtime environment (e.g., restrictive container seccomp policy), in
// which case loopUdp falls back transparently to ReadMsgUDPAddrPort.
func isRecvmmsgUnsupported(err error) bool {
	return errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EPERM) || errors.Is(err, unix.EOPNOTSUPP)
}

// parseRawSockaddr decodes a Linux sockaddr_in or sockaddr_in6 written by
// recvmmsg(2) into a netip.AddrPort without heap allocation in the common case.
func parseRawSockaddr(raw []byte, n uint32) (netip.AddrPort, bool) {
	if n < 2 || int(n) > len(raw) {
		return netip.AddrPort{}, false
	}
	family := binary.NativeEndian.Uint16(raw[0:2])
	switch family {
	case unix.AF_INET:
		if n < 8 {
			return netip.AddrPort{}, false
		}
		port := binary.BigEndian.Uint16(raw[2:4])
		addr := netip.AddrFrom4([4]byte(raw[4:8]))
		return netip.AddrPortFrom(addr, port), true
	case unix.AF_INET6:
		if n < 24 {
			return netip.AddrPort{}, false
		}
		port := binary.BigEndian.Uint16(raw[2:4])
		addr := netip.AddrFrom16([16]byte(raw[8:24]))
		if n >= 28 {
			if scopeID := binary.NativeEndian.Uint32(raw[24:28]); scopeID != 0 && !addr.Is4In6() {
				if ifi, err := net.InterfaceByIndex(int(scopeID)); err == nil {
					addr = addr.WithZone(ifi.Name)
				}
			}
		}
		return netip.AddrPortFrom(addr, port), true
	default:
		return netip.AddrPort{}, false
	}
}
