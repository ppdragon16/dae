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
	"time"

	"github.com/daeuniverse/outbound/netproxy"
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
	*ConnSniffer
}

func (c *ConnSnifferCloseWriter) CloseWrite() error {
	return c.Conn.(netproxy.CloseWriter).CloseWrite()
}

func NewConnSniffer(conn net.Conn, timeout time.Duration) ConnSnifferInterface {
	s := &ConnSniffer{
		Conn: conn,
	}
	s.sniffer.Store(NewStreamSniffer(conn, timeout))
	if _, ok := conn.(netproxy.CloseWriter); ok {
		return &ConnSnifferCloseWriter{
			ConnSniffer: s,
		}
	}
	return s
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
}

type WatchOnlyConnSnifferCloseWriter struct {
	*WatchOnlyConnSniffer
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
	sniffer  *Sniffer
	timeout  time.Duration
	onDomain func(domain string)
	decided  atomic.Bool
}

// NewWatchOnlyConnSniffer returns a conn that relays immediately and
// classifies the stream on its reads. When the underlay supports a
// half-close, the returned conn keeps that capability (a wrapper that faked
// CloseWrite would tell the relay the peer received a FIN it never got).
func NewWatchOnlyConnSniffer(conn net.Conn, timeout time.Duration, onDomain func(domain string)) WatchOnlyConnSnifferInterface {
	w := &WatchOnlyConnSniffer{
		Conn:     conn,
		timeout:  timeout,
		onDomain: onDomain,
	}
	if w.onDomain == nil {
		w.onDomain = func(string) {}
	}
	if _, ok := conn.(netproxy.CloseWriter); ok {
		return &WatchOnlyConnSnifferCloseWriter{
			WatchOnlyConnSniffer: w,
		}
	}
	return w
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
		sniffer *Sniffer
	)
	if w.sniffer == nil {
		// Fast path: classify the first read directly in place without
		// allocating a Sniffer or borrowing a 4 KiB pooled buffer. Only fall
		// back to buffering when the ClientHello/HTTP request spans multiple
		// reads (ErrNeedMore).
		d, serr = sniffTcpBuffer(p[:n])
		decided = !errors.Is(serr, ErrNeedMore)
		if decided {
			w.decided.Store(true)
		} else {
			w.sniffer = NewStreamSniffer(w.Conn, w.timeout)
			w.sniffer.AppendTcpData(p[:n])
		}
	} else {
		w.sniffer.AppendTcpData(p[:n])
		d, serr = w.sniffer.SniffTcpData()
		decided = !errors.Is(serr, ErrNeedMore) || w.sniffer.BufLen() >= sniffHTTPMaxBufferedSize
		if decided {
			sniffer = w.sniffer
			w.sniffer = nil
			w.decided.Store(true)
		}
	}
	w.mu.Unlock()
	if decided {
		// The verdict is final: report it once and release any lazily-allocated
		// sniffer buffer.
		w.onDomain(d) // empty on a terminal verdict
		if sniffer != nil {
			_ = sniffer.Close()
		}
	}
	return n, err
}

// Release frees the sniffer's pooled buffer without running the connection
// teardown callback. handleConn uses it to cover a relay that ends before the
// sniff verdict is final; Close alone would also report an empty domain and
// close the underlying conn.
func (w *WatchOnlyConnSniffer) Release() {
	w.mu.Lock()
	sniffer := w.sniffer
	w.sniffer = nil
	w.decided.Store(true)
	w.mu.Unlock()
	if sniffer != nil {
		_ = sniffer.Close()
	}
}

func (w *WatchOnlyConnSniffer) Close() error {
	w.mu.Lock()
	decided := w.decided.Swap(true)
	sniffer := w.sniffer
	w.sniffer = nil
	w.mu.Unlock()
	if !decided {
		w.onDomain("")
	}
	if sniffer != nil {
		_ = sniffer.Close()
	}
	return w.Conn.Close()
}
