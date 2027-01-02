package control

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/daeuniverse/dae/internal/controlapi"
)

func TestConnectionEntryMatchesUnmappedIPv4Filter(t *testing.T) {
	entry := &connectionEntry{
		network: "tcp",
		srcAddr: netip.MustParseAddrPort("[::ffff:192.168.1.10]:54321"),
		dstAddr: netip.MustParseAddrPort("[::ffff:1.1.1.1]:443"),
	}
	if !filterMatches(controlapi.ConnectionCloseFilter{Src: "192.168.1.10"}, entry) {
		t.Fatalf("expected IPv4 filter to match IPv4-in-IPv6 connection entry")
	}
	if !srcMatches("[::ffff:192.168.1.10]:54321", "192.168.1.10") {
		t.Fatalf("expected srcMatches to match IPv4-in-IPv6 string against IPv4")
	}
}

func TestUpdateSubscriptionsAbortsWhenControlPlaneClosed(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cp := &ControlPlane{
		ctx:                         ctx,
		cancel:                      cancel,
		runtimeStore:                &runtimeConfigStore{},
		subscriptionIntervalChanged: make(chan struct{}, 1),
	}
	cp.StartAutoUpdateSubscriptions()
	cp.StopAutoUpdateSubscriptions()

	cp.closed.Store(true)
	if err := cp.UpdateSubscriptions(); !errors.Is(err, context.Canceled) {
		t.Fatalf("UpdateSubscriptions on closed plane = %v, want context.Canceled", err)
	}
}

func TestInitSysctlManagerIsSingleton(t *testing.T) {
	if err := InitSysctlManager(); err != nil {
		t.Fatalf("first InitSysctlManager: %v", err)
	}
	first := GetSysctlManager()
	defer first.Close()

	if err := InitSysctlManager(); err != nil {
		t.Fatalf("second InitSysctlManager: %v", err)
	}
	if second := GetSysctlManager(); second != first {
		t.Fatalf("InitSysctlManager created a duplicate SysctlManager instead of reusing singleton")
	}
}

func TestControlPlaneCloseCancelsContextBeforeStoppingAutoSub(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cp := &ControlPlane{
		ctx:                         ctx,
		cancel:                      cancel,
		runtimeStore:                &runtimeConfigStore{},
		subscriptionIntervalChanged: make(chan struct{}, 1),
	}

	// Hold muUpdateSub like a manual UpdateSubscriptions waiting on c.ctx.
	cp.muUpdateSub.Lock()
	manualExited := make(chan struct{})
	go func() {
		defer close(manualExited)
		<-ctx.Done()
		cp.muUpdateSub.Unlock()
	}()

	// Queue an auto-sub goroutine behind muUpdateSub; it cannot observe its own
	// subCtx cancellation until the manual holder releases muUpdateSub.
	subCtx, subCancel := context.WithCancel(ctx)
	defer subCancel()
	autoQueued := make(chan struct{})
	autoDone := make(chan struct{})
	cp.autoSubMu.Lock()
	cp.autoSubCancel = subCancel
	cp.autoSubDone = autoDone
	cp.autoSubMu.Unlock()
	go func() {
		defer close(autoDone)
		close(autoQueued)
		_, _ = cp.updateSubscriptionsContext(subCtx)
	}()
	<-autoQueued
	time.Sleep(15 * time.Millisecond)

	closeDone := make(chan struct{})
	go func() {
		defer close(closeDone)
		_ = cp.CloseUserspaceOnly()
	}()

	select {
	case <-closeDone:
	case <-time.After(time.Second):
		cancel()
		t.Fatal("ControlPlane.close stalled waiting for StopAutoUpdateSubscriptions before cancelling c.ctx")
	}
	<-manualExited
}
