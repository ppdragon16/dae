package control

import (
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// errConn returns err from every Read, passing everything else through.
type errConn struct {
	net.Conn
	readErr error
}

func (c *errConn) Read(p []byte) (int, error) { return 0, c.readErr }

// TestRelayDirectionSwallowsClosedPipe pins that io.ErrClosedPipe — the
// canonical smux stream/session-closed signal — is treated as normal
// termination like EOF/net.ErrClosed, instead of surfacing in the
// "handleConn: RelayTCP" error log.
func TestRelayDirectionSwallowsClosedPipe(t *testing.T) {
	l1, l2 := net.Pipe()
	defer l1.Close()
	defer l2.Close()

	// readIdle is a required, pre-armed shared bound (see relayDirection).
	var readIdle atomic.Int64
	readIdle.Store(int64(DefaultTCPIdleTimeout))
	src := func(readErr error) *errConn { return &errConn{Conn: l2, readErr: readErr} }

	if err := relayDirection(l1, src(io.ErrClosedPipe), &readIdle); err != nil {
		t.Fatalf("io.ErrClosedPipe should be swallowed, got %v", err)
	}
	if err := relayDirection(l1, src(io.EOF), &readIdle); err != nil {
		t.Fatalf("io.EOF should be swallowed, got %v", err)
	}
	if err := relayDirection(l1, src(net.ErrClosed), &readIdle); err != nil {
		t.Fatalf("net.ErrClosed should be swallowed, got %v", err)
	}
	// Real errors must keep surfacing.
	boom := errors.New("boom")
	if err := relayDirection(l1, src(boom), &readIdle); !errors.Is(err, boom) {
		t.Fatalf("unexpected error should surface, got %v", err)
	}
}

// deadlineConn records every SetReadDeadline and returns (n, nil) reads from
// pending until drained, then hangs until its tracked read deadline fires
// (timeout error) or blocking is closed (clean EOF).
type deadlineConn struct {
	deadline     []time.Time
	readDeadline time.Time
	pending      [][]byte
	blocking     chan struct{}
	hung         chan struct{}
	hungOnce     sync.Once
}

func (c *deadlineConn) SetReadDeadline(t time.Time) error {
	c.deadline = append(c.deadline, t)
	c.readDeadline = t
	return nil
}

func (c *deadlineConn) Read(p []byte) (int, error) {
	if len(c.pending) > 0 {
		n := copy(p, c.pending[0])
		c.pending = c.pending[1:]
		return n, nil
	}
	c.hungOnce.Do(func() { close(c.hung) })
	if !c.readDeadline.IsZero() {
		timer := time.NewTimer(time.Until(c.readDeadline))
		defer timer.Stop()
		select {
		case <-c.blocking:
		case <-timer.C:
			return 0, os.ErrDeadlineExceeded
		}
	} else {
		<-c.blocking
	}
	return 0, io.EOF
}

func (c *deadlineConn) Write(p []byte) (int, error) { return len(p), nil }

func (c *deadlineConn) SetDeadline(t time.Time) error    { return c.SetReadDeadline(t) }
func (c *deadlineConn) SetWriteDeadline(time.Time) error { return nil }
func (c *deadlineConn) Close() error                     { return nil }
func (c *deadlineConn) LocalAddr() net.Addr              { return nil }
func (c *deadlineConn) RemoteAddr() net.Addr             { return nil }

// writeRecorder swallows writes, recording their payload.
type writeRecorder struct {
	written []byte
}

func (w *writeRecorder) Read(p []byte) (int, error) { return 0, io.EOF }
func (w *writeRecorder) Write(p []byte) (int, error) {
	w.written = append(w.written, p...)
	return len(p), nil
}
func (w *writeRecorder) Close() error                     { return nil }
func (w *writeRecorder) SetDeadline(time.Time) error      { return nil }
func (w *writeRecorder) SetReadDeadline(time.Time) error  { return nil }
func (w *writeRecorder) SetWriteDeadline(time.Time) error { return nil }
func (w *writeRecorder) LocalAddr() net.Addr              { return nil }
func (w *writeRecorder) RemoteAddr() net.Addr             { return nil }

// TestRelayDirectionClampsReArmAfterHalfClose pins the half-close re-arm
// clamp: once the l2r direction has ended cleanly, relay data still in
// flight must not resurrect the full idle timeout — the read bound stays at
// the half-close scale so a peer that goes silent without FIN cannot park
// the relay for an hour.
func TestRelayDirectionClampsReArmAfterHalfClose(t *testing.T) {
	for _, tc := range []struct {
		name       string
		halfClosed bool
		want       time.Duration
	}{
		{"live stream keeps idle timeout", false, DefaultTCPIdleTimeout},
		{"half-closed stream is clamped", true, DefaultHalfCloseIdleTimeout},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dst := &writeRecorder{}
			src := &deadlineConn{
				pending:  [][]byte{[]byte("chunk")},
				blocking: make(chan struct{}),
				hung:     make(chan struct{}),
			}
			var readIdle atomic.Int64
			readIdle.Store(int64(DefaultTCPIdleTimeout))
			if tc.halfClosed {
				readIdle.Store(int64(DefaultHalfCloseIdleTimeout))
			}

			done := make(chan error, 1)
			go func() { done <- relayDirection(dst, src, &readIdle) }()

			// Wait until the relay has consumed the in-flight chunk,
			// re-armed, and hung on its next read.
			select {
			case <-src.hung:
			case <-time.After(5 * time.Second):
				t.Fatal("relay never hung on its next read")
			}
			if string(dst.written) != "chunk" {
				t.Fatalf("expected in-flight chunk to be relayed, got %q", dst.written)
			}

			if len(src.deadline) < 1 {
				t.Fatalf("expected at least initial read deadline arm, got %d", len(src.deadline))
			}
			rearm := src.deadline[len(src.deadline)-1]
			if rearm.After(time.Now().Add(tc.want).Add(2 * time.Second)) {
				t.Fatalf("re-arm %v exceeds %v bound", rearm, tc.want)
			}

			if tc.halfClosed {
				// The clamped deadline must actually break the hung read:
				// the relay exits on its own within the grace, not an hour.
				select {
				case <-done:
				case <-time.After(DefaultHalfCloseIdleTimeout + 5*time.Second):
					t.Fatal("half-closed relay was not bounded by the grace")
				}
			} else {
				close(src.blocking)
				<-done
			}
		})
	}
}

// closeRecorder records Close calls and returns a canned error.
type closeRecorder struct {
	net.Conn
	err    error
	closed bool
}

func (c *closeRecorder) Close() error {
	c.closed = true
	return c.err
}

// TestTCPRelayConnClose pins what DELETE /api/connections/<id> closes for a
// TCP relay: both halves (a relay goroutine blocked reading the client would
// otherwise keep the row for the 60-minute idle timeout), and a QUIC
// "close called for canceled stream" from the dialer side counts as success
// (the stream is already dead).
func TestTCPRelayConnClose(t *testing.T) {
	t.Run("both halves", func(t *testing.T) {
		client := &closeRecorder{}
		remote := &closeRecorder{}
		if err := (&tcpRelayConn{client: client, remote: remote}).Close(); err != nil {
			t.Fatalf("Close() = %v, want nil", err)
		}
		if !client.closed || !remote.closed {
			t.Fatalf("client closed=%v remote closed=%v, want both true", client.closed, remote.closed)
		}
	})
	t.Run("canceled QUIC stream is not an error", func(t *testing.T) {
		remote := &closeRecorder{err: errors.New("close called for canceled stream 448")}
		if err := (&tcpRelayConn{client: &closeRecorder{}, remote: remote}).Close(); err != nil {
			t.Fatalf("Close() = %v, want nil for an already-canceled stream", err)
		}
	})
	t.Run("real error surfaces", func(t *testing.T) {
		remote := &closeRecorder{err: errors.New("boom")}
		if err := (&tcpRelayConn{client: &closeRecorder{}, remote: remote}).Close(); err == nil {
			t.Fatal("Close() = nil, want the remote error")
		}
	})
	t.Run("client already closed", func(t *testing.T) {
		client := &closeRecorder{err: net.ErrClosed}
		if err := (&tcpRelayConn{client: client, remote: &closeRecorder{}}).Close(); err != nil {
			t.Fatalf("Close() = %v, want nil for an already-closed client", err)
		}
	})
	t.Run("closed pipe on the remote is not an error", func(t *testing.T) {
		// smux / proxy streams write their FIN to an io.Pipe; when the other
		// side is already gone that is io.ErrClosedPipe. The connection is
		// closed, so DELETE /api/connections/<id> must not report a failure.
		remote := &closeRecorder{err: io.ErrClosedPipe}
		if err := (&tcpRelayConn{client: &closeRecorder{}, remote: remote}).Close(); err != nil {
			t.Fatalf("Close() = %v, want nil for an already-closed pipe", err)
		}
	})
}

// noHalfCloseConn models an inner conn that cannot half-close (an h2 stream,
// a pipe): it only records the fallback deadline.
type noHalfCloseConn struct {
	net.Conn
	deadline time.Time
}

func (c *noHalfCloseConn) SetReadDeadline(t time.Time) error {
	c.deadline = t
	return nil
}

// TestTrafficLogConnCloseWriteFallback pins the fallback for an inner conn without
// CloseWriter: TrafficLogConn must arm DefaultHalfCloseIdleTimeout instead of
// reporting a half-close that cannot happen.
func TestTrafficLogConnCloseWriteFallback(t *testing.T) {
	inner := &noHalfCloseConn{}
	if err := NewTrafficLogConn(inner, nil, nil, nil).CloseWrite(); err != nil {
		t.Fatalf("CloseWrite() = %v, want nil (fallback deadline)", err)
	}
	if inner.deadline.IsZero() {
		t.Fatal("fallback read deadline was not armed")
	}
	if d := time.Until(inner.deadline); d < 5*time.Second || d > 15*time.Second {
		t.Fatalf("fallback deadline %v, want ~10s", d)
	}
}

// TestConnRTT pins the post-dial round-trip measurement: the first client
// write to the first upstream read after it is reported once; unsolicited
// upstream data (server-first protocols) is ignored until the client has sent
// something.
func TestConnRTT(t *testing.T) {
	proxySide, targetSide := net.Pipe()
	defer proxySide.Close()
	defer targetSide.Close()

	var got time.Duration
	var calls atomic.Int32
	rc := &TrafficLogConn{Conn: proxySide, rttEnabled: true, onRTT: func(d time.Duration) {
		got = d
		calls.Add(1)
	}}

	// The "target": read the client's first payload, wait, answer.
	go func() {
		buf := make([]byte, 16)
		if n, err := targetSide.Read(buf); err != nil || n == 0 {
			return
		}
		time.Sleep(40 * time.Millisecond)
		_, _ = targetSide.Write([]byte("pong"))
	}()

	if _, err := rc.Write([]byte("ping")); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, 16)
	if _, err := rc.Read(buf); err != nil {
		t.Fatalf("read: %v", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("report calls = %d, want 1", calls.Load())
	}
	if got < 30*time.Millisecond {
		t.Fatalf("rtt = %v, want the ~40ms target delay", got)
	}

	// A second round trip must not report again (one sample per connection).
	go func() {
		buf := make([]byte, 16)
		if _, err := targetSide.Read(buf); err != nil {
			return
		}
		_, _ = targetSide.Write([]byte("pong2"))
	}()
	if _, err := rc.Write([]byte("ping2")); err != nil {
		t.Fatalf("write2: %v", err)
	}
	if _, err := rc.Read(buf); err != nil {
		t.Fatalf("read2: %v", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("report calls after second exchange = %d, want 1", calls.Load())
	}

	// Server-first: upstream data before any client write is ignored, and the
	// first round trip after the client writes is still measured.
	proxySide2, targetSide2 := net.Pipe()
	defer proxySide2.Close()
	defer targetSide2.Close()
	var got2 time.Duration
	n2 := 0
	rc2 := &TrafficLogConn{Conn: proxySide2, rttEnabled: true, onRTT: func(d time.Duration) { got2 = d; n2++ }}
	go func() {
		// server greeting
		_, _ = targetSide2.Write([]byte("welcome"))
		buf := make([]byte, 16)
		if n, err := targetSide2.Read(buf); err != nil || n == 0 {
			return
		}
		time.Sleep(30 * time.Millisecond)
		_, _ = targetSide2.Write([]byte("reply"))
	}()
	if _, err := rc2.Read(buf); err != nil {
		t.Fatalf("greeting read: %v", err)
	}
	if n2 != 0 {
		t.Fatalf("unsolicited upstream data reported a sample (%d)", n2)
	}
	if _, err := rc2.Write([]byte("cmd")); err != nil {
		t.Fatalf("write after greeting: %v", err)
	}
	if _, err := rc2.Read(buf); err != nil {
		t.Fatalf("reply read: %v", err)
	}
	if n2 != 1 || got2 < 20*time.Millisecond {
		t.Fatalf("server-first round trip: n=%d rtt=%v, want one sample of ~30ms", n2, got2)
	}
}

type closeWriteSpyConn struct {
	mu           sync.Mutex
	readCh       chan readEvent
	closedCh     chan struct{}
	closeOnce    sync.Once
	closed       bool
	closeWrites  int
	readDeadline time.Time
	deadlines    []time.Time
	deadlineSet  chan time.Time
	inRead       chan struct{}
	inReadOnce   sync.Once
}

type readEvent struct {
	data []byte
	err  error
}

func newCloseWriteSpyConn() *closeWriteSpyConn {
	return &closeWriteSpyConn{
		readCh:      make(chan readEvent, 4),
		closedCh:    make(chan struct{}),
		deadlineSet: make(chan time.Time, 8),
		inRead:      make(chan struct{}),
	}
}

func (c *closeWriteSpyConn) Read(p []byte) (int, error) {
	c.inReadOnce.Do(func() { close(c.inRead) })
	select {
	case ev := <-c.readCh:
		if len(ev.data) > 0 {
			return copy(p, ev.data), ev.err
		}
		return 0, ev.err
	case <-c.closedCh:
		return 0, net.ErrClosed
	}
}

func (c *closeWriteSpyConn) Write(p []byte) (int, error) { return len(p), nil }

func (c *closeWriteSpyConn) Close() error {
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	c.closeOnce.Do(func() { close(c.closedCh) })
	return nil
}

func (c *closeWriteSpyConn) CloseWrite() error {
	c.mu.Lock()
	c.closeWrites++
	c.mu.Unlock()
	return nil
}

func (c *closeWriteSpyConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadline = t
	c.deadlines = append(c.deadlines, t)
	c.mu.Unlock()
	select {
	case c.deadlineSet <- t:
	default:
	}
	return nil
}

func (c *closeWriteSpyConn) SetWriteDeadline(time.Time) error { return nil }
func (c *closeWriteSpyConn) SetDeadline(t time.Time) error    { return c.SetReadDeadline(t) }
func (c *closeWriteSpyConn) LocalAddr() net.Addr              { return nil }
func (c *closeWriteSpyConn) RemoteAddr() net.Addr             { return nil }

func (c *closeWriteSpyConn) snapshot() (closed bool, closeWrites int, readDeadline time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closed, c.closeWrites, c.readDeadline
}

func TestRelayDirectionHalfCloseArmsDeadlineWithCloseWriter(t *testing.T) {
	dst := newCloseWriteSpyConn()
	src := &errConn{Conn: &noHalfCloseConn{}, readErr: io.EOF}
	var readIdle atomic.Int64
	readIdle.Store(int64(DefaultTCPIdleTimeout))

	if err := relayDirection(dst, src, &readIdle); err != nil {
		t.Fatalf("relayDirection(EOF) = %v, want nil", err)
	}
	closed, closeWrites, dl := dst.snapshot()
	if closed {
		t.Fatal("expected clean EOF half-close not to call dst.Close()")
	}
	if closeWrites != 1 {
		t.Fatalf("CloseWrite calls = %d, want 1", closeWrites)
	}
	if got := time.Duration(readIdle.Load()); got != DefaultHalfCloseIdleTimeout {
		t.Fatalf("readIdle = %v, want %v", got, DefaultHalfCloseIdleTimeout)
	}
	if dl.IsZero() {
		t.Fatal("expected SetReadDeadline to be armed after CloseWrite")
	}
	if rem := time.Until(dl); rem < DefaultHalfCloseIdleTimeout-3*time.Second || rem > DefaultHalfCloseIdleTimeout+3*time.Second {
		t.Fatalf("half-close read deadline remaining = %v, want ~%v", rem, DefaultHalfCloseIdleTimeout)
	}
}

func TestRelayDirectionAbnormalTerminationClosesDst(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"ErrClosedPipe", io.ErrClosedPipe},
		{"NetErrClosed", net.ErrClosed},
		{"DeadlineExceeded", os.ErrDeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dst := newCloseWriteSpyConn()
			src := &errConn{Conn: &noHalfCloseConn{}, readErr: tc.err}
			var readIdle atomic.Int64
			readIdle.Store(int64(DefaultTCPIdleTimeout))

			if err := relayDirection(dst, src, &readIdle); err != nil {
				t.Fatalf("relayDirection(%v) = %v, want nil (suppressed)", tc.err, err)
			}
			closed, closeWrites, _ := dst.snapshot()
			if !closed {
				t.Fatalf("expected dst.Close() on %s", tc.name)
			}
			if closeWrites != 0 {
				t.Fatalf("CloseWrite calls on %s = %d, want 0", tc.name, closeWrites)
			}
		})
	}

	t.Run("RelayTCP wakes silent client when remote returns ErrClosedPipe", func(t *testing.T) {
		client := newCloseWriteSpyConn()
		remote := newCloseWriteSpyConn()

		done := make(chan error, 1)
		go func() { done <- RelayTCP(client, remote) }()

		<-client.inRead
		<-remote.inRead
		remote.readCh <- readEvent{err: io.ErrClosedPipe}

		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("RelayTCP = %v, want nil", err)
			}
		case <-time.After(500 * time.Millisecond):
			t.Fatal("RelayTCP hung after remote returned io.ErrClosedPipe")
		}
		closed, closeWrites, _ := client.snapshot()
		if !closed || closeWrites != 0 {
			t.Fatalf("client closed=%v closeWrites=%d, want closed=true closeWrites=0", closed, closeWrites)
		}
	})
}

func TestRelayTCPBothDirectionsHalfCloseArmsDeadline(t *testing.T) {
	for _, tc := range []struct {
		name       string
		eofOnRight bool
	}{
		{"r2l EOF bounds silent client", true},
		{"l2r EOF bounds silent remote", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := newCloseWriteSpyConn()
			remote := newCloseWriteSpyConn()

			done := make(chan error, 1)
			go func() { done <- RelayTCP(client, remote) }()

			<-client.inRead
			<-remote.inRead
			// Drain initial idle-timeout deadlines armed before Read.
			waitDeadline := func(c *closeWriteSpyConn) time.Time {
				t.Helper()
				deadline := time.After(2 * time.Second)
				for {
					select {
					case dt := <-c.deadlineSet:
						if time.Until(dt) <= DefaultHalfCloseIdleTimeout+3*time.Second {
							return dt
						}
					case <-deadline:
						t.Fatal("timed out waiting for half-close read deadline")
					}
				}
			}

			var peer *closeWriteSpyConn
			if tc.eofOnRight {
				peer = client
				remote.readCh <- readEvent{err: io.EOF}
			} else {
				peer = remote
				client.readCh <- readEvent{err: io.EOF}
			}

			dt := waitDeadline(peer)
			if rem := time.Until(dt); rem > DefaultHalfCloseIdleTimeout+3*time.Second {
				t.Fatalf("peer half-close deadline remaining = %v, want <= ~%v", rem, DefaultHalfCloseIdleTimeout)
			}
			closed, closeWrites, _ := peer.snapshot()
			if closed {
				t.Fatal("clean EOF half-close must not Close peer")
			}
			if closeWrites != 1 {
				t.Fatalf("peer CloseWrite calls = %d, want 1", closeWrites)
			}

			// Finish the peer side cleanly so RelayTCP exits.
			peer.readCh <- readEvent{err: io.EOF}
			select {
			case err := <-done:
				if err != nil {
					t.Fatalf("RelayTCP = %v, want nil", err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("RelayTCP did not exit after both sides sent EOF")
			}
		})
	}
}
