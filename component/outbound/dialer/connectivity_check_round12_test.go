package dialer

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

type round12StubDialer struct {
	connectCalls atomic.Int32
	alive        atomic.Bool
}

func (d *round12StubDialer) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	return nil, errors.New("probe fail")
}
func (d *round12StubDialer) ListenPacket(ctx context.Context, _ string) (net.PacketConn, error) {
	return nil, errors.New("probe fail")
}
func (d *round12StubDialer) Connect() error {
	d.connectCalls.Add(1)
	d.alive.Store(true)
	return nil
}
func (d *round12StubDialer) Disconnect() error {
	d.alive.Store(false)
	return nil
}
func (d *round12StubDialer) Alive() bool { return d.alive.Load() }

func TestRunInitialCheckSkipsClosedOrRetiredDialer(t *testing.T) {
	stub := &round12StubDialer{}
	prop1 := &Property{}
	prop1.Name = "closed-node"
	d := &Dialer{
		Dialer:   stub,
		Property: prop1,
	}
	d.closed.Store(true)
	opt, err := d.runInitialCheck(context.Background(), nil)
	if opt != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("runInitialCheck(closed) = (%v, %v), want (nil, context.Canceled)", opt, err)
	}
	if stub.connectCalls.Load() != 0 {
		t.Fatalf("connectCalls = %d, want 0 for closed dialer", stub.connectCalls.Load())
	}

	prop2 := &Property{}
	prop2.Name = "retired-node"
	d2 := &Dialer{
		Dialer:   stub,
		Property: prop2,
	}
	d2.retired.Store(true)
	opt, err = d2.runInitialCheck(context.Background(), nil)
	if opt != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("runInitialCheck(retired) = (%v, %v), want (nil, context.Canceled)", opt, err)
	}
	if stub.connectCalls.Load() != 0 {
		t.Fatalf("connectCalls = %d, want 0 for retired dialer", stub.connectCalls.Load())
	}
}

func TestRunCheckLoopStopsImmediatelyOnCancelWithZeroInterval(t *testing.T) {
	stub := &round12StubDialer{}
	prop := &Property{}
	prop.Name = "cancel-node"
	d := &Dialer{
		Dialer:       stub,
		GlobalOption: &GlobalOption{},
		Property:     prop,
		checkCh:      make(chan time.Time, 1),
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	done := make(chan struct{})
	go func() {
		d.runCheckLoopWith(ctx, nil, 3, time.Hour)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("runCheckLoopWith did not exit promptly on cancelled context")
	}
}
