package dialer

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	D "github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
)

// closeTestDialer is a minimal netproxy.Dialer that can be closed without any
// real transport, so the close-listener lifecycle can be tested directly.
type closeTestDialer struct{}

func (d *closeTestDialer) Alive() bool                                    { return true }
func (d *closeTestDialer) Connect() error                                 { return nil }
func (d *closeTestDialer) Disconnect() error                              { return nil }
func (d *closeTestDialer) Dial(network, address string) (net.Conn, error) { return nil, nil }
func (d *closeTestDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	return nil, nil
}
func (d *closeTestDialer) ListenPacket(context.Context, string) (net.PacketConn, error) {
	return nil, nil
}

func newCloseTestDialer(t *testing.T) *Dialer {
	t.Helper()
	option := &GlobalOption{CheckOptionsProvider: NewStaticCheckOptionsProvider(CheckOptions{
		UdpCheckDns:   []string{"1.1.1.1:53"},
		CheckInterval: 15 * time.Second,
	})}
	return NewDialer(&closeTestDialer{}, option, &Property{Property: D.Property{Name: "close-test"}}, false)
}

func TestCloseListenerFiresOnce(t *testing.T) {
	d := newCloseTestDialer(t)
	var calls atomic.Int32
	fired := make(chan struct{}, 1)
	unregister, closed := d.AddCloseListener(func() {
		calls.Add(1)
		// Running Closed() here proves the callback does not run under d.mu.
		if !d.Closed() {
			t.Error("callback ran before the dialer was marked closed")
		}
		fired <- struct{}{}
	})
	if closed {
		t.Fatal("fresh dialer reported closed")
	}
	if err := d.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	select {
	case <-fired:
	case <-time.After(time.Second):
		t.Fatal("close listener was not invoked")
	}
	// Idempotent Close must not fire twice.
	_ = d.Close()
	unregister()
	if got := calls.Load(); got != 1 {
		t.Fatalf("listener calls = %d, want 1", got)
	}
}

func TestAddCloseListenerAfterClose(t *testing.T) {
	d := newCloseTestDialer(t)
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	called := false
	unregister, closed := d.AddCloseListener(func() { called = true })
	defer unregister()
	if !closed {
		t.Fatal("closed dialer must report closed=true at registration")
	}
	if called {
		t.Fatal("already-closed dialer must not invoke the listener")
	}
}

func TestUnregisterCloseListener(t *testing.T) {
	d := newCloseTestDialer(t)
	var calls atomic.Int32
	unregister, closed := d.AddCloseListener(func() { calls.Add(1) })
	if closed {
		t.Fatal("unexpected closed")
	}
	unregister()
	unregister() // idempotent
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	if got := calls.Load(); got != 0 {
		t.Fatalf("unregistered listener was invoked %d times", got)
	}
}

var _ netproxy.Dialer = (*closeTestDialer)(nil)

func TestRetireClosesAfterLastConnection(t *testing.T) {
	d := newCloseTestDialer(t)
	l1, r1 := net.Pipe()
	l2, r2 := net.Pipe()
	defer l1.Close()
	defer r1.Close()
	defer l2.Close()
	defer r2.Close()

	d.RegisterConn(l1, r1)
	d.RegisterConn(l2, r2)
	d.Retire()
	if d.Closed() {
		t.Fatal("retired dialer closed while connections were active")
	}
	d.UnregisterConn(r1)
	if d.Closed() {
		t.Fatal("retired dialer closed with one connection still active")
	}
	d.UnregisterConn(r2)
	deadline := time.Now().Add(2 * time.Second)
	for !d.Closed() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !d.Closed() {
		t.Fatal("retired dialer did not close after its last connection left")
	}
}

type testUdpEndpoint struct{}

func (*testUdpEndpoint) Close() error { return nil }

func TestRetireWaitsForUdpEndpoints(t *testing.T) {
	d := newCloseTestDialer(t)
	unregister := d.RegisterUdpEndpoint(&testUdpEndpoint{})
	d.Retire()
	if d.Closed() {
		t.Fatal("retired dialer closed while a UDP endpoint was active")
	}
	unregister()
	deadline := time.Now().Add(2 * time.Second)
	for !d.Closed() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !d.Closed() {
		t.Fatal("retired dialer did not close after its UDP endpoint left")
	}
}
