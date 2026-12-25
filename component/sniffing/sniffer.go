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
	"time"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/sniffing/internal/quicutils"
	"github.com/daeuniverse/outbound/pool"
)

type Sniffer struct {
	// Stream
	r         io.Reader
	dataError error
	readMu    sync.Mutex
	// stream marks a byte-stream source (bytes still arriving) as opposed to a
	// single datagram. Only a stream can complete a prefix that arrived split
	// across reads, so only a stream may answer ErrNeedMore for one.
	stream bool

	// Common
	closed  bool
	sniffed string
	buf     *pool.PooledBuffer

	// Packet
	pktLens      []int
	needMore     bool
	quicNextRead int
	quicCryptos  []*quicutils.CryptoFrameOffset
	// quicLocator is reused across SniffQuic calls to avoid allocating a new
	// LinearLocator each time. It is Reset (not reallocated) on reuse.
	quicLocator *quicutils.LinearLocator
	// quicKeys caches the derived QUIC Initial keys (and their AES/GCM
	// ciphers) for the connection's destination connection id, so repeated
	// Initial packets of the same connection reuse them instead of
	// re-deriving per packet.
	quicKeys *quicutils.Keys
	// plaintextBufs tracks the pooled plaintext buffers returned by
	// PayloadDecrypt. The crypto frames slice these buffers, so they must stay
	// alive until the sniffer is done and are released in Close.
	plaintextBufs [][]byte
}

func NewStreamSniffer(r io.Reader, timeout time.Duration) *Sniffer {
	buffer := pool.NewPooledBuffer()
	buffer.Grow(AssumedTlsClientHelloMaxLength)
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
		r:       nil,
		buf:     buffer,
		pktLens: []int{len(data)},
	}
	return s
}

type sniff func() (d string, err error)

func sniffGroup(sniffs ...sniff) (d string, err error) {
	for _, sniffer := range sniffs {
		d, err = sniffer()
		if err == nil {
			// A malformed authority is not a domain: reporting "" as a
			// successful sniff would hand routing an empty rule key.
			if d = NormalizeDomain(d); d == "" {
				return "", ErrNotFound
			}
			return d, nil
		}
		if err != ErrNotApplicable {
			return "", err
		}
	}
	return "", ErrNotApplicable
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
	buf := pool.GetBuffer(consts.EthernetMtu)
	defer pool.PutBuffer(buf)
	for {
		n, rerr := s.r.Read(buf)
		if n > 0 {
			if s.buf != nil {
				s.buf.Write(buf[:n])
			}
		}

		if s.buf.Len() > 0 {
			d, err = sniffGroup(s.SniffTls, s.SniffHttp)
			if err == nil {
				return d, nil
			}
			if !errors.Is(err, ErrNeedMore) {
				return "", err
			}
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

		if s.buf.Len() == 0 {
			return "", ErrNotApplicable
		}

		oerr = err
	}
}

func (s *Sniffer) SniffUdp() (d string, err error) {
	if s.buf == nil {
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

	if s.buf.Len() == 0 {
		return "", ErrNotApplicable
	}

	return sniffGroup(
		s.SniffQuic,
	)
}

func (s *Sniffer) AppendData(data []byte) {
	if s.buf == nil {
		return
	}
	s.needMore = false
	s.buf.Write(data)
	s.pktLens = append(s.pktLens, len(data))
}

// Data returns the accumulated datagrams sliced freshly from s.buf so growth of
// the underlying PooledBuffer cannot leave stale references to a recycled
// backing array. Callers must not retain the returned slices past the next
// AppendData or Close.
func (s *Sniffer) Data() [][]byte {
	if s.buf == nil || len(s.pktLens) == 0 {
		return nil
	}
	raw := s.buf.Bytes()
	out := make([][]byte, len(s.pktLens))
	off := 0
	for i, n := range s.pktLens {
		out[i] = raw[off : off+n]
		off += n
	}
	return out
}

func (s *Sniffer) NeedMore() bool {
	return s.needMore
}

func (s *Sniffer) BufLen() int {
	if s.buf == nil {
		return 0
	}
	return s.buf.Len()
}

func (s *Sniffer) Read(p []byte) (n int, err error) {
	s.readMu.Lock()
	defer s.readMu.Unlock()

	if s.buf != nil {
		if s.buf.Len() > 0 {
			return s.buf.Read(p)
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
// and is now just a pass-through to the underlying reader.
func (s *Sniffer) IsDrained() bool {
	s.readMu.Lock()
	drained := s.buf == nil
	s.readMu.Unlock()
	return drained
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
	s.pktLens = nil
	if s.quicKeys != nil {
		s.quicKeys.Close()
		s.quicKeys = nil
	}
	for _, b := range s.plaintextBufs {
		pool.PutBuffer(b)
	}
	s.plaintextBufs = nil
	return nil
}

// AppendTcpData accumulates relay-served bytes for background classification.
// Accumulation stops at the cap; the parsers give up past it on their own.
func (s *Sniffer) AppendTcpData(p []byte) {
	if s.buf == nil || len(p) == 0 || s.buf.Len() >= sniffHTTPMaxBufferedSize {
		return
	}
	s.buf.Write(p)
}

// SniffTcpData classifies the accumulated bytes. ErrNeedMore means the shape is
// still open and more stream should be fed; anything else is terminal.
func (s *Sniffer) SniffTcpData() (d string, err error) {
	if s.buf.Len() == 0 {
		return "", ErrNotApplicable
	}
	return sniffTcpBuffer(s.buf.Bytes())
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
