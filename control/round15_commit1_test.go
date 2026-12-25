package control

import (
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"testing"
	"time"
	"unsafe"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/config"
	"github.com/daeuniverse/dae/internal/controlapi"
)

func TestMatchSetNativeEndianAndUint32Index(t *testing.T) {
	// Port range round-trips via NativeEndian.
	pr := _bpfPortRange{PortStart: 80, PortEnd: 8080}
	enc := pr.Encode()
	if gotStart, gotEnd := ParsePortRange(enc[:]); gotStart != 80 || gotEnd != 8080 {
		t.Fatalf("ParsePortRange = (%d, %d), want (80, 8080)", gotStart, gotEnd)
	}
	if got := binary.NativeEndian.Uint16(enc[:2]); got != 80 {
		t.Fatalf("NativeEndian portStart = %d, want 80", got)
	}
	if got := binary.NativeEndian.Uint16(enc[2:4]); got != 8080 {
		t.Fatalf("NativeEndian portEnd = %d, want 8080", got)
	}

	// setIDText and ifindex must decode full uint32 without uint16 truncation.
	var step MatchStep
	const bigIdx = uint32(70001)
	binary.NativeEndian.PutUint32(step.Value[:], bigIdx)
	if got := setIDText(step); got != "#70001" {
		t.Fatalf("setIDText = %q, want #70001", got)
	}
	step.Type = uint8(consts.MatchType_IfIndex)
	if got := matchSetExpression(step); got != "ifindex(70001)" {
		t.Fatalf("matchSetExpression(IfIndex) = %q, want ifindex(70001)", got)
	}
}

func TestConnectionDifferReEmitsPostAcceptMetadata(t *testing.T) {
	entry := &connectionEntry{
		network: "tcp",
		srcAddr: netip.MustParseAddrPort("192.168.1.10:54321"),
		dstAddr: netip.MustParseAddrPort("1.2.3.4:443"),
		Start:   time.Now().UnixMilli(),
	}
	id := registerConnection(entry)
	defer unregisterConnection(id)

	differ := NewConnectionDiffer()
	snap := differ.Snapshot()
	var found *controlapi.ConnectionEntry
	for i := range snap {
		if snap[i].ID == id {
			found = &snap[i]
			break
		}
	}
	if found == nil {
		t.Fatalf("connection %d missing from Snapshot", id)
	}
	if found.Outbound != "" || found.Dialer != "" || found.Mac != "" || found.Domain != "" {
		t.Fatalf("expected empty pre-route metadata, got %+v", *found)
	}

	// Unchanged tick emits nothing.
	changes, added, removed := differ.Next(nil, nil, nil)
	if len(changes) != 0 || len(added) != 0 || len(removed) != 0 {
		t.Fatalf("unexpected delta before update: changes=%v added=%v removed=%v", changes, added, removed)
	}

	// Post-accept setRoute must re-emit full row in added.
	entry.setRoute([6]uint8{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}, "example.com:443", "proxy", "node-1", nil, "")
	changes, added, removed = differ.Next(changes[:0], added[:0], removed[:0])
	if len(added) != 1 || added[0].ID != id {
		t.Fatalf("expected 1 added row for post-accept setRoute, got added=%+v changes=%+v", added, changes)
	}
	if added[0].Outbound != "proxy" || added[0].Dialer != "node-1" || added[0].Mac != "aa:bb:cc:dd:ee:ff" || added[0].Dst != "example.com:443" {
		t.Fatalf("unexpected routed row: %+v", added[0])
	}

	// Steady tick emits nothing.
	changes, added, removed = differ.Next(changes[:0], added[:0], removed[:0])
	if len(changes) != 0 || len(added) != 0 || len(removed) != 0 {
		t.Fatalf("unexpected steady delta after setRoute: changes=%v added=%v removed=%v", changes, added, removed)
	}

	// Watch-only sniffed domain arriving later must also re-emit full row in added.
	entry.setDomain("sniffed.example.com")
	changes, added, removed = differ.Next(changes[:0], added[:0], removed[:0])
	if len(added) != 1 || added[0].ID != id || added[0].Domain != "sniffed.example.com" {
		t.Fatalf("expected 1 added row with sniffed domain, got added=%+v changes=%+v", added, changes)
	}

	// Subsequent counter update must emit only changes, not added.
	entry.Up.Store(512)
	changes, added, removed = differ.Next(changes[:0], added[:0], removed[:0])
	if len(added) != 0 || len(removed) != 0 || len(changes) != 1 || changes[0].ID != id || changes[0].Up != 512 {
		t.Fatalf("expected counter-only change, got changes=%+v added=%+v removed=%+v", changes, added, removed)
	}
}

func TestControlPlaneUpdatesRejectedAfterClose(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cp := &ControlPlane{ctx: ctx, cancel: cancel}
	if err := cp.CloseUserspaceOnly(); err != nil {
		t.Fatalf("CloseUserspaceOnly: %v", err)
	}

	if err := cp.UpdateDns(); !errors.Is(err, context.Canceled) {
		t.Fatalf("UpdateDns after close = %v, want context.Canceled", err)
	}
	if err := cp.applyPreparedDnsUpdate(nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("applyPreparedDnsUpdate after close = %v, want context.Canceled", err)
	}
	if _, err := cp.UpdateGlobal(); !errors.Is(err, context.Canceled) {
		t.Fatalf("UpdateGlobal after close = %v, want context.Canceled", err)
	}
	if _, err := cp.UpdateGlobalWithSubscriptions(&config.Global{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("UpdateGlobalWithSubscriptions after close = %v, want context.Canceled", err)
	}
	if err := cp.UpdateRouting(); !errors.Is(err, context.Canceled) {
		t.Fatalf("UpdateRouting after close = %v, want context.Canceled", err)
	}
	if err := cp.applyPreparedRoutingUpdate(nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("applyPreparedRoutingUpdate after close = %v, want context.Canceled", err)
	}
}

func TestControlCacheLinePaddingLayout(t *testing.T) {
	var u udpEndpointShard
	if got := unsafe.Offsetof(u.mu); got != 64 {
		t.Fatalf("udpEndpointShard.mu offset = %d, want 64", got)
	}
	if sz := unsafe.Sizeof(u); sz%64 != 0 {
		t.Fatalf("udpEndpointShard size = %d, want multiple of 64", sz)
	}

	var c connectionRegistryShard
	if sz := unsafe.Sizeof(c); sz%64 != 0 {
		t.Fatalf("connectionRegistryShard size = %d, want multiple of 64", sz)
	}
}
