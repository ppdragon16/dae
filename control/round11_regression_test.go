package control

import (
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/dae/config"
)

func TestDaeNetnsCloseNilAndUninitializedDoesNotCloseStdin(t *testing.T) {
	// 1. Nil receiver must be safe.
	var nilNs *DaeNetns
	if err := nilNs.Close(); err != nil {
		t.Fatalf("nil DaeNetns.Close: %v", err)
	}

	// 2. Uninitialized zero-value DaeNetns has fd 0 in hostNs/daeNs; Close must
	// NOT close fd 0 (stdin).
	uninit := &DaeNetns{}
	if err := uninit.Close(); err != nil {
		t.Fatalf("uninitialized DaeNetns.Close: %v", err)
	}
	if _, err := os.Stdin.Stat(); err != nil {
		t.Fatalf("stdin fd 0 was closed by uninitialized DaeNetns.Close: %v", err)
	}
}

func TestRetiredGroupDelayedCallbackCannotOverwriteConnectivity(t *testing.T) {
	var mu sync.Mutex
	written := make(map[uint8]uint32)
	core := &controlPlaneCore{
		connectivityWriter: func(outboundID uint8, _ *common.NetworkType, value uint32) error {
			mu.Lock()
			written[outboundID] = value
			mu.Unlock()
			return nil
		},
	}
	globalCfg := config.Global{
		LogLevel:               "info",
		RerouteMode:            consts.RerouteMode_None,
		SniffVerifyMode:        consts.SniffVerifyMode_None,
		UnexpectedExitBehavior: "bypass",
		NoConnectivityBehavior: "direct",
		NoConnectivityTrySniff: false,
		CheckInterval:          30 * time.Second,
	}
	rtSnap, err := newGlobalRuntime(&globalCfg)
	if err != nil {
		t.Fatalf("newGlobalRuntime: %v", err)
	}
	rtStore := &runtimeConfigStore{}
	rtStore.store(rtSnap)

	var groupRef atomic.Pointer[outbound.DialerGroup]
	cb := core.outboundAliveChangeCallbackWithGuard(2, "proxy", rtStore, func() bool {
		cur := groupRef.Load()
		return cur != nil && cur.IsClosed()
	})

	g := outbound.NewDialerGroup(
		&dialer.GlobalOption{},
		"proxy",
		nil,
		nil,
		dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed},
		cb,
	)
	groupRef.Store(g)

	// Mark retired/closed and write authoritative value 0 (control plane).
	_ = g.Close()
	mu.Lock()
	written[2] = 0
	mu.Unlock()

	// Delayed callback from the retired group reporting dead (would write 1 = direct).
	cb(false, &common.NetworkType{L4Proto: consts.L4ProtoStr_TCP, IpVersion: consts.IpVersionStr_4})

	mu.Lock()
	got := written[2]
	mu.Unlock()
	if got != 0 {
		t.Fatalf("retired group callback overwrote connectivity to %d, want 0", got)
	}
}

func TestComputeTransportForceRebuildDetectsChangedTransportOption(t *testing.T) {
	oldOpt := dialer.NewGlobalOption(&config.GlobalTrimmed{
		TlsImplementation: "tls",
	})
	newOpt := dialer.NewGlobalOption(&config.GlobalTrimmed{
		TlsImplementation: "utls",
		UtlsImitate:       "chrome_auto",
	})
	prop := &dialer.Property{}
	prop.Protocol = "trojan"
	prop.Link = "trojan://pass@1.2.3.4:443"
	d := &dialer.Dialer{
		GlobalOption: oldOpt,
		Property:     prop,
	}
	g := &outbound.DialerGroup{
		Name:    "proxy",
		Dialers: []*dialer.Dialer{d},
	}
	tbl := &outboundTable{
		groups: []*outbound.DialerGroup{nil, nil, g},
	}

	rebuilt := computeTransportForceRebuild(tbl, newOpt)
	if !rebuilt["proxy"] {
		t.Fatal("expected computeTransportForceRebuild to mark group 'proxy' when TLS implementation changed")
	}

	unchanged := computeTransportForceRebuild(tbl, oldOpt)
	if len(unchanged) != 0 {
		t.Fatalf("expected no rebuild when transport option unchanged, got %v", unchanged)
	}
}
