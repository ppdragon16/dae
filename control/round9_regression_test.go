package control

import (
	"context"
	"errors"
	"net/netip"
	"testing"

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
