/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package sniffing

import (
	"errors"
	"net"
	"sync"
	"sync/atomic"

	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/pool"
)

type ConnSnifferInterface interface {
	net.Conn
	SniffTcp() (string, error)
	// SniffProgress reports the accumulated byte count and a snapshot of the
	// leading bytes, so a failed sniff can be reported with what it saw.
	SniffProgress() (int, []byte)
}

type ConnSniffer struct {
	net.Conn
	sniffer atomic.Pointer[Sniffer]
}

type ConnSnifferCloseWriter struct {
	ConnSniffer
}

func (c *ConnSnifferCloseWriter) CloseWrite() error {
	return c.Conn.(netproxy.CloseWriter).CloseWrite()
}

func NewConnSniffer(conn net.Conn) ConnSnifferInterface {
	sn := NewStreamSniffer(conn)
	if _, ok := conn.(netproxy.CloseWriter); ok {
		c := &ConnSnifferCloseWriter{
			ConnSniffer: ConnSniffer{Conn: conn},
		}
		c.sniffer.Store(sn)
		return c
	}
	s := &ConnSniffer{Conn: conn}
	s.sniffer.Store(sn)
	return s
}

// HasBufferedSniffData reports whether the sniffer still holds unread buffered
// bytes or a saved read error.
func (s *ConnSniffer) HasBufferedSniffData() bool {
	sn := s.sniffer.Load()
	return sn != nil && sn.HasBufferedData()
}

func (s *ConnSniffer) SniffTcp() (string, error) {
	if sniffer := s.sniffer.Load(); sniffer != nil {
		return sniffer.SniffTcp()
	}
	return "", ErrNotApplicable
}

func (s *ConnSniffer) SniffProgress() (int, []byte) {
	return s.sniffer.Load().SniffProgress()
}

func (s *ConnSniffer) Read(p []byte) (n int, err error) {
	sniffer := s.sniffer.Load()
	if sniffer == nil {
		return s.Conn.Read(p)
	}
	n, err = sniffer.Read(p)
	// Once the sniffer has served all buffered sniff data, it becomes a
	// useless pass-through — detach it so subsequent reads hit s.Conn
	// directly without overhead.
	if sniffer.IsDrained() {
		if s.sniffer.CompareAndSwap(sniffer, nil) {
			_ = sniffer.Close()
		}
	}
	return
}

func (s *ConnSniffer) Close() error {
	if sniffer := s.sniffer.Swap(nil); sniffer != nil {
		// Close the underlying conn first so any blocked sniffer.Read returns
		// and releases sniffer.readMu before sniffer.Close acquires it.
		return errors.Join(s.Conn.Close(), sniffer.Close())
	}
	return s.Conn.Close()
}

type WatchOnlyConnSnifferInterface interface {
	net.Conn
	Release()
	Finish()
}

type WatchOnlyConnSnifferCloseWriter struct {
	WatchOnlyConnSniffer
}

func (c *WatchOnlyConnSnifferCloseWriter) CloseWrite() error {
	return c.Conn.(netproxy.CloseWriter).CloseWrite()
}

// WatchOnlyConnSniffer relays the connection untouched and classifies the
// stream on the way out: every read's bytes are accumulated and parsed until a
// verdict is reached, and the verdict -- the sniffed domain, empty when none
// was learned -- is reported to onDomain exactly once (also when the
// connection closes before a verdict). It is observability only: the domain
// never influences routing or the dial target.
type WatchOnlyConnSniffer struct {
	net.Conn
	mu       sync.Mutex
	buf      *pool.PooledBuffer
	onDomain func(domain string)
	decided  atomic.Bool
}

// NewWatchOnlyConnSniffer returns a conn that relays immediately and
// classifies the stream on its reads. When the underlay supports a
// half-close, the returned conn keeps that capability (a wrapper that faked
// CloseWrite would tell the relay the peer received a FIN it never got).
func NewWatchOnlyConnSniffer(conn net.Conn, onDomain func(domain string)) WatchOnlyConnSnifferInterface {
	if _, ok := conn.(netproxy.CloseWriter); ok {
		return &WatchOnlyConnSnifferCloseWriter{
			WatchOnlyConnSniffer: WatchOnlyConnSniffer{
				Conn:     conn,
				onDomain: onDomain,
			},
		}
	}
	return &WatchOnlyConnSniffer{
		Conn:     conn,
		onDomain: onDomain,
	}
}

func (w *WatchOnlyConnSniffer) Read(p []byte) (n int, err error) {
	n, err = w.Conn.Read(p)
	if n == 0 || w.decided.Load() {
		return n, err
	}
	w.mu.Lock()
	if w.decided.Load() {
		w.mu.Unlock()
		return n, err
	}
	var (
		d       string
		serr    error
		decided bool
		buf     *pool.PooledBuffer
		cb      func(string)
	)
	if w.buf == nil {
		// Fast path: classify the first read directly in place without
		// borrowing a 4 KiB pooled buffer. Only fall back to buffering when
		// the ClientHello/HTTP request spans multiple reads (ErrNeedMore).
		d, serr = sniffTcpBuffer(p[:n])
		decided = !errors.Is(serr, ErrNeedMore) || n >= sniffHTTPMaxBufferedSize
		if decided {
			cb = w.onDomain
			w.onDomain = nil
			w.decided.Store(true)
		} else {
			w.buf = pool.NewPooledBuffer()
			w.buf.Grow(AssumedTlsClientHelloMaxLength)
			w.buf.Write(p[:n])
		}
	} else {
		if rem := sniffHTTPMaxBufferedSize - w.buf.Len(); rem > 0 {
			w.buf.Write(p[:min(n, rem)])
		}
		d, serr = sniffTcpBuffer(w.buf.Bytes())
		decided = !errors.Is(serr, ErrNeedMore) || w.buf.Len() >= sniffHTTPMaxBufferedSize
		if decided {
			buf = w.buf
			w.buf = nil
			cb = w.onDomain
			w.onDomain = nil
			w.decided.Store(true)
		}
	}
	w.mu.Unlock()
	if decided {
		// The verdict is final: report it once and release any lazily-allocated
		// pooled buffer.
		if cb != nil {
			cb(d) // empty on a terminal verdict
		}
		if buf != nil {
			buf.Reset()
		}
	}
	return n, err
}

// Release frees the pooled buffer without running the connection
// teardown callback. handleConn uses it to cover a relay that ends before the
// sniff verdict is final; Close alone would also report an empty domain and
// close the underlying conn.
func (w *WatchOnlyConnSniffer) Release() {
	w.mu.Lock()
	buf := w.buf
	w.buf = nil
	w.onDomain = nil
	w.decided.Store(true)
	w.mu.Unlock()
	if buf != nil {
		buf.Reset()
	}
}

// Finish reports an empty domain once if no sniff verdict was reached and
// releases the pooled buffer without closing the underlying conn.
func (w *WatchOnlyConnSniffer) Finish() {
	w.mu.Lock()
	decided := w.decided.Swap(true)
	buf := w.buf
	w.buf = nil
	cb := w.onDomain
	w.onDomain = nil
	w.mu.Unlock()
	if !decided && cb != nil {
		cb("")
	}
	if buf != nil {
		buf.Reset()
	}
}

func (w *WatchOnlyConnSniffer) Close() error {
	w.Finish()
	return w.Conn.Close()
}
