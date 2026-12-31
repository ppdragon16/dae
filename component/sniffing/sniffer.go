/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package sniffing

import (
	"errors"
	"fmt"
	"io"
	"net"
	"sync"

	"github.com/daeuniverse/dae/component/sniffing/internal/quicutils"
	"github.com/daeuniverse/outbound/pool"
)

type Sniffer struct {
	// Stream / pointer-bearing fields first to minimize padding and GC scan area.
	r                io.Reader
	dataError        error
	sniffed          string
	buf              *pool.PooledBuffer
	borrowed         []byte
	pktLens          []int
	quicCryptos      []*quicutils.CryptoFrameOffset
	quicLocator      *quicutils.LinearLocator
	quicKeys         *quicutils.Keys
	plaintextBufs    [][]byte
	readMu           sync.Mutex
	quicNextRead     int
	pktLensBuf       [4]int
	quicCryptosBuf   [4]*quicutils.CryptoFrameOffset
	plaintextBufsBuf [4][]byte
	// stream marks a byte-stream source (bytes still arriving) as opposed to a
	// single datagram. Only a stream can complete a prefix that arrived split
	// across reads, so only a stream may answer ErrNeedMore for one.
	stream   bool
	closed   bool
	needMore bool
	// quicRaceUnsafe records that at least one datagram fed into this sniffer
	// failed IsRaceSafeQuicInitialDatagram (e.g. coalesced 0-RTT/Handshake or
	// non-Initial packet) or failed decryption/closed, disallowing replay.
	quicRaceUnsafe bool
}

func NewStreamSniffer(r io.Reader) *Sniffer {
	buffer := pool.NewPooledBuffer()
	s := &Sniffer{
		r:      r,
		buf:    buffer,
		stream: true,
	}
	return s
}

// NewPacketSniffer wraps one datagram for sniffing. UDP sniffing has no wait:
// there is nothing to block on, and a QUIC exchange split across datagrams is
// continued by feeding each later datagram into the same session (bounded by
// the session TTL), not by a timeout.
func NewPacketSniffer(data []byte) *Sniffer {
	buffer := pool.NewPooledBuffer()
	buffer.Write(data)
	s := &Sniffer{
		buf:            buffer,
		quicRaceUnsafe: !IsRaceSafeQuicInitialDatagram(data),
	}
	s.pktLensBuf[0] = len(data)
	s.pktLens = s.pktLensBuf[:1]
	s.quicCryptos = s.quicCryptosBuf[:0]
	s.plaintextBufs = s.plaintextBufsBuf[:0]
	return s
}

// NewPacketSnifferInPlace constructs a Sniffer that inspects data without
// borrowing a PooledBuffer or copying. Callers that retain the Sniffer past
// the lifetime of data (e.g. when NeedMore() is true) must call Materialize().
func NewPacketSnifferInPlace(data []byte) *Sniffer {
	s := &Sniffer{
		borrowed:       data,
		quicRaceUnsafe: !IsRaceSafeQuicInitialDatagram(data),
	}
	s.pktLensBuf[0] = len(data)
	s.pktLens = s.pktLensBuf[:1]
	s.quicCryptos = s.quicCryptosBuf[:0]
	s.plaintextBufs = s.plaintextBufsBuf[:0]
	return s
}

func (s *Sniffer) rawBytes() []byte {
	if s.buf != nil {
		return s.buf.Bytes()
	}
	return s.borrowed
}

// Materialize copies a borrowed datagram into an owned PooledBuffer so the
// Sniffer can safely outlive the caller's packet buffer.
func (s *Sniffer) Materialize() {
	if s.buf != nil || len(s.borrowed) == 0 {
		return
	}
	buf := pool.NewPooledBuffer()
	buf.Write(s.borrowed)
	s.buf = buf
	s.borrowed = nil
}

// sniffHeadBytes bounds the leading-bytes snapshot SniffProgress returns.
const sniffHeadBytes = 16

// SniffProgress reports how far the sniffer got before it gave up: the number of
// accumulated bytes and a copy of the first at most sniffHeadBytes of them (nil
// when none arrived). It exists so a failed sniff can say which shape it saw --
// no peer data at all, a TLS record that never completed, a stalled header
// block -- instead of only that it timed out.
func (s *Sniffer) SniffProgress() (n int, head []byte) {
	if s == nil {
		return 0, nil
	}
	s.readMu.Lock()
	defer s.readMu.Unlock()
	if s.buf == nil {
		return 0, nil
	}
	b := s.buf.Bytes()
	n = len(b)
	if n == 0 {
		return 0, nil
	}
	if n > sniffHeadBytes {
		b = b[:sniffHeadBytes]
	}
	head = make([]byte, len(b))
	copy(head, b)
	return n, head
}

func (s *Sniffer) SniffTcp() (d string, err error) {
	if s.sniffed != "" {
		return s.sniffed, nil
	}
	defer func() {
		if err == nil {
			s.sniffed = d
		}
	}()
	var oerr error
	defer func() {
		// Only attach the previous error when there is one: wrapping a nil
		// error formats as "%!w(<nil>)" and garbles every plain failure.
		if err != nil && oerr != nil {
			err = fmt.Errorf("%w: %w", oerr, err)
		}
	}()
	buf := pool.GetBuffer(2048)
	defer pool.PutBuffer(buf)
	for {
		n, rerr := s.r.Read(buf)
		s.readMu.Lock()
		if s.buf == nil {
			s.readMu.Unlock()
			return "", ErrNotApplicable
		}
		if n > 0 {
			s.buf.Write(buf[:n])
		}
		bufLen := s.buf.Len()
		if bufLen > 0 {
			d, err = sniffTcpBuffer(s.buf.Bytes())
			s.readMu.Unlock()
			if err == nil {
				return d, nil
			}
			if !errors.Is(err, ErrNeedMore) {
				return "", err
			}
		} else {
			s.readMu.Unlock()
		}

		if rerr != nil {
			// A timeout here is the sniff window's deadline, not a stream
			// error: the relay phase replays dataError as its first read and
			// takes a timeout as normal termination, so storing it would close
			// the connection at the moment sniffing gave up. Only a real read
			// error belongs in dataError.
			var netErr net.Error
			if !errors.As(rerr, &netErr) || !netErr.Timeout() {
				s.dataError = rerr
			}
			return "", rerr
		}

		if bufLen == 0 {
			return "", ErrNotApplicable
		}

		oerr = err
	}
}

func (s *Sniffer) SniffUdp() (d string, err error) {
	raw := s.rawBytes()
	if s.buf == nil && s.borrowed == nil {
		return "", ErrNotApplicable
	}
	if s.sniffed != "" {
		return s.sniffed, nil
	}
	defer func() {
		if err == nil {
			s.sniffed = d
		}
	}()

	if len(raw) == 0 {
		return "", ErrNotApplicable
	}

	d, err = s.SniffQuic()
	if err != nil {
		return "", err
	}
	if d = NormalizeDomain(d); d == "" {
		return "", ErrNotFound
	}
	return d, nil
}

func (s *Sniffer) AppendData(data []byte) {
	if s.buf == nil {
		if len(s.borrowed) == 0 {
			return
		}
		s.Materialize()
	}
	s.needMore = false
	if !IsRaceSafeQuicInitialDatagram(data) {
		s.quicRaceUnsafe = true
	}
	s.buf.Write(data)
	s.pktLens = append(s.pktLens, len(data))
}

// Data returns the accumulated datagrams sliced freshly from s.buf so growth of
// the underlying PooledBuffer cannot leave stale references to a recycled
// backing array. Callers must not retain the returned slices past the next
// AppendData or Close.
func (s *Sniffer) Data() [][]byte {
	raw := s.rawBytes()
	if len(raw) == 0 || len(s.pktLens) == 0 {
		return nil
	}
	out := make([][]byte, len(s.pktLens))
	off := 0
	for i, n := range s.pktLens {
		out[i] = raw[off : off+n]
		off += n
	}
	return out
}

// PendingLen returns the number of accumulated datagrams excluding the latest one.
func (s *Sniffer) PendingLen() int {
	if len(s.pktLens) <= 1 {
		return 0
	}
	return len(s.pktLens) - 1
}

// ForEachPending invokes fn for each accumulated datagram except the latest one
// without allocating a [][]byte slice header.
func (s *Sniffer) ForEachPending(fn func(pkt []byte)) {
	raw := s.rawBytes()
	if len(raw) == 0 || len(s.pktLens) <= 1 {
		return
	}
	off := 0
	for _, n := range s.pktLens[:len(s.pktLens)-1] {
		fn(raw[off : off+n])
		off += n
	}
}

func (s *Sniffer) NeedMore() bool {
	return s.needMore
}

func (s *Sniffer) Read(p []byte) (n int, err error) {
	s.readMu.Lock()
	defer s.readMu.Unlock()

	if s.buf != nil {
		if s.buf.Len() > 0 {
			n, err = s.buf.Read(p)
			if s.buf.Len() == 0 {
				s.buf.Reset()
				s.buf = nil
			}
			return n, err
		}
		s.buf.Reset()
		s.buf = nil
	}

	if s.dataError != nil {
		err = s.dataError
		s.dataError = nil
		return 0, err
	}

	return s.r.Read(p)
}

// IsDrained reports whether the sniffer has consumed all buffered sniff data
// and any saved read error, and is now just a pass-through to the underlying reader.
func (s *Sniffer) IsDrained() bool {
	s.readMu.Lock()
	drained := s.buf == nil && s.dataError == nil
	s.readMu.Unlock()
	return drained
}

// HasBufferedData reports whether Read will return buffered bytes or a saved
// read error without blocking on the underlying reader.
func (s *Sniffer) HasBufferedData() bool {
	s.readMu.Lock()
	has := (s.buf != nil && s.buf.Len() > 0) || s.dataError != nil
	s.readMu.Unlock()
	return has
}

func (s *Sniffer) IsClosed() bool {
	if s == nil {
		return true
	}
	s.readMu.Lock()
	closed := s.closed
	s.readMu.Unlock()
	return closed
}

func (s *Sniffer) Close() (err error) {
	s.readMu.Lock()
	defer s.readMu.Unlock()
	s.closed = true
	s.needMore = false
	if s.buf != nil {
		s.buf.Reset()
		s.buf = nil
	}
	s.borrowed = nil
	s.pktLens = nil
	if s.quicKeys != nil {
		s.quicKeys.Close()
		s.quicKeys = nil
	}
	for _, b := range s.plaintextBufs {
		pool.PutBuffer(b)
	}
	s.plaintextBufs = nil
	s.quicCryptos = nil
	s.quicLocator = nil
	s.quicNextRead = 0
	return nil
}

// SniffTcpBytes runs the TCP sniffer (TLS then HTTP) against an already-read
// byte slice without touching any underlying connection.
func SniffTcpBytes(b []byte) (string, error) {
	return sniffTcpBuffer(b)
}

// sniffTcpBuffer mirrors SniffTcp's parser order over an explicit buffer.
func sniffTcpBuffer(b []byte) (d string, err error) {
	if d, err = sniffTlsBuffer(b, true); err == nil {
		if d = NormalizeDomain(d); d == "" {
			return "", ErrNotFound
		}
		return d, nil
	} else if !errors.Is(err, ErrNotApplicable) {
		return "", err
	}
	if d, err = sniffHTTPBuffer(b, true); err == nil {
		if d = NormalizeDomain(d); d == "" {
			return "", ErrNotFound
		}
		return d, nil
	} else if !errors.Is(err, ErrNotApplicable) {
		return "", err
	}
	return "", ErrNotApplicable
}
