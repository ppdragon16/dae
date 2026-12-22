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

func TestBpfMapJanitorStopWithoutStartReturnsImmediately(t *testing.T) {
	j := newBpfMapJanitor(func() *bpfObjects { return nil })
	start := time.Now()
	j.Stop()
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("Stop() without Start() blocked for %v, want immediate return", elapsed)
	}
}

func TestDnsAnswersRejectsMalformedRdLen(t *testing.T) {
	// DNS response: 1 question ("a." A IN) + 1 answer (Type A, RdLen=2 instead of 4)
	// + 1 answer (Type AAAA, RdLen=8 instead of 16) + 1 valid A (1.2.3.4).
	msg := []byte{
		0x12, 0x34, 0x81, 0x80, // id, flags
		0x00, 0x01, // qdcount=1
		0x00, 0x03, // ancount=3
		0x00, 0x00, 0x00, 0x00, // nscount=0, arcount=0
		// Question: "a." Type A Class IN
		0x01, 'a', 0x00, 0x00, 0x01, 0x00, 0x01,
		// Answer 1: ptr 0x0c, Type A (1), Class IN (1), TTL 60, RdLen=2 (malformed)
		0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x02, 0xaa, 0xbb,
		// Answer 2: ptr 0x0c, Type AAAA (28), Class IN (1), TTL 60, RdLen=8 (malformed)
		0xc0, 0x0c, 0x00, 0x1c, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x08, 1, 2, 3, 4, 5, 6, 7, 8,
		// Answer 3: ptr 0x0c, Type A (1), Class IN (1), TTL 60, RdLen=4 (valid 1.2.3.4)
		0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 1, 2, 3, 4,
	}
	ips, _ := dnsAnswers(msg)
	if len(ips) != 1 || ips[0].String() != "1.2.3.4" {
		t.Fatalf("dnsAnswers() = %v, want [1.2.3.4]", ips)
	}
}
