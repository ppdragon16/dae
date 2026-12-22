package control

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/dae/config"
)

type connectivityKey struct {
	outbound uint8
	netIdx   int
}

func newTestConnectivityPlane(t *testing.T, noConnBehavior string, trySniff bool) (*ControlPlane, map[connectivityKey]uint32, *sync.Mutex) {
	t.Helper()
	var mapMu sync.Mutex
	connMap := make(map[connectivityKey]uint32)

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	core := &controlPlaneCore{
		closed: ctx,
		close:  cancel,
		connectivityWriter: func(out uint8, nt *common.NetworkType, value uint32) error {
			mapMu.Lock()
			connMap[connectivityKey{outbound: out, netIdx: common.NetworkTypeToIndex(nt)}] = value
			mapMu.Unlock()
			return nil
		},
	}

	globalCfg := config.Global{
		LogLevel:               "info",
		RerouteMode:            consts.RerouteMode_None,
		SniffVerifyMode:        consts.SniffVerifyMode_None,
		UnexpectedExitBehavior: "bypass",
		NoConnectivityBehavior: noConnBehavior,
		NoConnectivityTrySniff: trySniff,
		CheckInterval:          30 * time.Second,
	}
	rtSnap, err := newGlobalRuntime(&globalCfg)
	if err != nil {
		t.Fatalf("newGlobalRuntime: %v", err)
	}
	runtimeStore := &runtimeConfigStore{}
	runtimeStore.store(rtSnap)

	option := &dialer.GlobalOption{
		CheckOptionsProvider: &globalCheckOptionsProvider{store: runtimeStore},
	}
	directGrp := outbound.NewDialerGroup(option, "direct", nil, nil, dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed}, nil)
	blockGrp := outbound.NewDialerGroup(option, "block", nil, nil, dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed}, nil)
	// Empty user group -> immediately notifies alive=false for all 4 networks.
	proxyGrp := outbound.NewDialerGroup(
		option,
		"proxy",
		nil,
		nil,
		dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed},
		core.outboundAliveChangeCallback(2, "proxy", runtimeStore),
	)
	backupGrp := outbound.NewDialerGroup(
		option,
		"backup",
		nil,
		nil,
		dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed},
		core.outboundAliveChangeCallback(3, "backup", runtimeStore),
	)
	t.Cleanup(func() {
		_ = directGrp.Close()
		_ = blockGrp.Close()
		_ = proxyGrp.Close()
		_ = backupGrp.Close()
	})

	cp := &ControlPlane{
		core:              core,
		runtimeStore:      runtimeStore,
		globalConfig:      globalCfg,
		outboundRedirects: make(map[consts.OutboundIndex]consts.OutboundIndex),
	}
	cp.outbounds.Store(&outboundTable{
		groups: []*outbound.DialerGroup{directGrp, blockGrp, proxyGrp, backupGrp},
		order:  []consts.OutboundIndex{0, 1, 2, 3},
		name2ID: map[string]uint8{
			"direct": 0,
			"block":  1,
			"proxy":  2,
			"backup": 3,
		},
	})
	return cp, connMap, &mapMu
}

func TestOutboundAliveCallbackRespectsRedirectAndClearRestoresSelectorState(t *testing.T) {
	cp, connMap, mapMu := newTestConnectivityPlane(t, "direct", false)

	// Empty proxy group under no_connectivity_behavior=direct initializes to 1 (direct).
	mapMu.Lock()
	for i := range 4 {
		if got := connMap[connectivityKey{outbound: 2, netIdx: i}]; got != 1 {
			mapMu.Unlock()
			t.Fatalf("initial proxy net %d = %d, want 1 (direct)", i, got)
		}
	}
	mapMu.Unlock()

	// Redirect proxy -> block: kernel connectivity map must become 2 (block).
	if err := cp.SetRedirect("proxy", "block"); err != nil {
		t.Fatalf("SetRedirect(proxy, block): %v", err)
	}
	// Simulate selector health callbacks firing while redirected; they MUST NOT overwrite 2.
	cb := cp.core.outboundAliveChangeCallback(2, "proxy", cp.runtimeStore)
	for i := range 4 {
		cb(false, common.IndexToNetworkType(i))
		cb(true, common.IndexToNetworkType(i))
	}
	mapMu.Lock()
	for i := range 4 {
		if got := connMap[connectivityKey{outbound: 2, netIdx: i}]; got != 2 {
			mapMu.Unlock()
			t.Fatalf("redirected proxy->block net %d overwritten to %d, want 2", i, got)
		}
	}
	mapMu.Unlock()

	// Redirect proxy -> backup: kernel connectivity map must become 0 (userspace).
	if err := cp.SetRedirect("proxy", "backup"); err != nil {
		t.Fatalf("SetRedirect(proxy, backup): %v", err)
	}
	for i := range 4 {
		cb(false, common.IndexToNetworkType(i))
	}
	mapMu.Lock()
	for i := range 4 {
		if got := connMap[connectivityKey{outbound: 2, netIdx: i}]; got != 0 {
			mapMu.Unlock()
			t.Fatalf("redirected proxy->backup net %d overwritten to %d, want 0", i, got)
		}
	}
	mapMu.Unlock()

	// Clear redirect: proxy is still empty (alive=false under no_connectivity_behavior=direct),
	// so clearing must restore 1 (direct) from selector state rather than blindly writing 0.
	if err := cp.SetRedirect("proxy", ""); err != nil {
		t.Fatalf("SetRedirect(proxy, \"\"): %v", err)
	}
	mapMu.Lock()
	for i := range 4 {
		if got := connMap[connectivityKey{outbound: 2, netIdx: i}]; got != 1 {
			mapMu.Unlock()
			t.Fatalf("cleared redirect proxy net %d = %d, want 1 (direct from down selector)", i, got)
		}
	}
	mapMu.Unlock()
}

func TestCommitGlobalUpdateRefreshesOutboundConnectivityMap(t *testing.T) {
	cp, connMap, mapMu := newTestConnectivityPlane(t, "direct", false)

	// Redirect backup -> block so we verify global refresh leaves redirected entries intact.
	if err := cp.SetRedirect("backup", "block"); err != nil {
		t.Fatalf("SetRedirect(backup, block): %v", err)
	}

	// Switch no_connectivity_behavior from direct -> block.
	nextGlobal := cp.globalConfig
	nextGlobal.NoConnectivityBehavior = "block"
	plan, err := cp.prepareGlobalUpdate(&nextGlobal)
	if err != nil {
		t.Fatalf("prepareGlobalUpdate(block): %v", err)
	}
	if err := cp.commitGlobalUpdate(plan, nil); err != nil {
		t.Fatalf("commitGlobalUpdate(block): %v", err)
	}

	mapMu.Lock()
	for i := range 4 {
		if got := connMap[connectivityKey{outbound: 2, netIdx: i}]; got != 2 {
			mapMu.Unlock()
			t.Fatalf("after global update to block, proxy net %d = %d, want 2", i, got)
		}
		if got := connMap[connectivityKey{outbound: 3, netIdx: i}]; got != 2 {
			mapMu.Unlock()
			t.Fatalf("redirected backup net %d = %d, want 2", i, got)
		}
	}
	mapMu.Unlock()

	// Enable no_connectivity_try_sniff: down non-redirected group must switch to 0,
	// while redirected backup->block must remain 2.
	nextGlobal2 := cp.globalConfig
	nextGlobal2.NoConnectivityTrySniff = true
	plan2, err := cp.prepareGlobalUpdate(&nextGlobal2)
	if err != nil {
		t.Fatalf("prepareGlobalUpdate(try_sniff): %v", err)
	}
	if err := cp.commitGlobalUpdate(plan2, nil); err != nil {
		t.Fatalf("commitGlobalUpdate(try_sniff): %v", err)
	}

	mapMu.Lock()
	for i := range 4 {
		if got := connMap[connectivityKey{outbound: 2, netIdx: i}]; got != 0 {
			mapMu.Unlock()
			t.Fatalf("after try_sniff=true, proxy net %d = %d, want 0", i, got)
		}
		if got := connMap[connectivityKey{outbound: 3, netIdx: i}]; got != 2 {
			mapMu.Unlock()
			t.Fatalf("redirected backup->block net %d changed to %d, want 2", i, got)
		}
	}
	mapMu.Unlock()
}

func TestConnectivityRedirectAndCallbackConcurrent(t *testing.T) {
	cp, _, _ := newTestConnectivityPlane(t, "block", false)
	cb := cp.core.outboundAliveChangeCallback(2, "proxy", cp.runtimeStore)

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := range 200 {
			cb(i%2 == 0, common.IndexToNetworkType(i%4))
		}
	}()
	go func() {
		defer wg.Done()
		for i := range 100 {
			if i%2 == 0 {
				_ = cp.SetRedirect("proxy", "block")
			} else {
				_ = cp.SetRedirect("proxy", "")
			}
		}
	}()
	wg.Wait()
}

func TestRoutingMatcherBuilderPreValidationLeavesGenUntouched(t *testing.T) {
	st := &bpfState{}
	st.routingGen.Store(7)

	// Empty rules must fail before touching BPF maps or routingGen.
	empty := &RoutingMatcherBuilder{bpf: st}
	if err := empty.BuildKernspace(); err == nil {
		t.Fatal("BuildKernspace(empty) succeeded, want error")
	}
	if _, err := empty.BuildUserspace(); err == nil {
		t.Fatal("BuildUserspace(empty) succeeded, want error")
	}
	if got := st.routingGen.Load(); got != 7 {
		t.Fatalf("routingGen changed on empty rules: got %d, want 7", got)
	}

	// Over MaxMatchSetLen must fail before touching BPF maps or routingGen.
	over := &RoutingMatcherBuilder{
		bpf:   st,
		rules: make([]bpfMatchSet, consts.MaxMatchSetLen+1),
	}
	over.rules[len(over.rules)-1].Type = uint8(consts.MatchType_Fallback)
	if err := over.BuildKernspace(); err == nil {
		t.Fatal("BuildKernspace(>MaxMatchSetLen) succeeded, want error")
	}
	if _, err := over.BuildUserspace(); err == nil {
		t.Fatal("BuildUserspace(>MaxMatchSetLen) succeeded, want error")
	}
	if got := st.routingGen.Load(); got != 7 {
		t.Fatalf("routingGen changed on oversized rules: got %d, want 7", got)
	}

	// Non-fallback tail must fail before touching BPF maps or routingGen.
	noFallback := &RoutingMatcherBuilder{
		bpf:   st,
		rules: []bpfMatchSet{{Type: uint8(consts.MatchType_DomainSet)}},
	}
	if err := noFallback.BuildKernspace(); err == nil {
		t.Fatal("BuildKernspace(no fallback) succeeded, want error")
	}
	if _, err := noFallback.BuildUserspace(); err == nil {
		t.Fatal("BuildUserspace(no fallback) succeeded, want error")
	}
	if got := st.routingGen.Load(); got != 7 {
		t.Fatalf("routingGen changed on non-fallback rules: got %d, want 7", got)
	}
}
