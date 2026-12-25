package outbound

import (
	"reflect"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	D "github.com/daeuniverse/outbound/dialer"
)

func TestRandomSelectorHonorsConditionalPriorityAndNilAnnotation(t *testing.T) {
	common.InitMetrics()
	option := &dialer.GlobalOption{
		CheckOptionsProvider: dialer.NewStaticCheckOptionsProvider(dialer.CheckOptions{
			UdpCheckDns:   []string{"1.1.1.1:53"},
			CheckInterval: time.Hour,
		}),
	}
	mkDialer := func(name string) *dialer.Dialer {
		d := dialer.NewDialer(r14StubNetproxyDialer{}, option, &dialer.Property{Property: D.Property{Name: name}}, false)
		sf := reflect.ValueOf(d).Elem().FieldByName("supported")
		(*atomic.Uint32)(unsafe.Pointer(sf.UnsafeAddr())).Store(0xf)
		return d
	}

	// Nil annotation dialer must still be selectable (priority 0), not dropped.
	dNil := mkDialer("nil-anno")
	gNil := NewDialerGroup(option, "rnd-nil", []*dialer.Dialer{dNil}, []*dialer.Annotation{nil},
		dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Random},
		func(bool, *common.NetworkType) {})
	defer gNil.Close()
	if got, err := gNil.Select(common.NETWORK_TCP4); err != nil || got != dNil {
		t.Fatalf("RandomSelector with nil annotation Select = (%v, %v), want (%v, nil)", got, err, dNil)
	}

	// ConditionalPriority must be evaluated by RandomSelector (fast dialer gets higher conditional priority).
	dFast := mkDialer("fast")
	dSlow := mkDialer("slow")
	annoFast := &dialer.Annotation{
		Priority: 0,
		ConditionalPriority: []*dialer.Priority{
			{Pri: 10, Low: 0, High: 50 * time.Millisecond},
		},
	}
	annoSlow := &dialer.Annotation{
		Priority: 5,
	}
	gCond := NewDialerGroup(option, "rnd-cond", []*dialer.Dialer{dFast, dSlow}, []*dialer.Annotation{annoFast, annoSlow},
		dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Random},
		func(bool, *common.NetworkType) {})
	defer gCond.Close()
	dFast.Update(true, 20*time.Millisecond, common.NETWORK_TCP4, nil)
	dSlow.Update(true, 100*time.Millisecond, common.NETWORK_TCP4, nil)

	for range 10 {
		got, err := gCond.Select(common.NETWORK_TCP4)
		if err != nil || got != dFast {
			t.Fatalf("RandomSelector with ConditionalPriority picked (%v, %v), want fast dialer", got, err)
		}
	}

	// ConditionalPriority must incorporate add_latency, matching LatencyBasedSelector and CurrentPriority.
	dAdjusted := mkDialer("adjusted")
	dBaseline := mkDialer("baseline")
	annoAdjusted := &dialer.Annotation{
		Priority:   0,
		AddLatency: -50 * time.Millisecond,
		ConditionalPriority: []*dialer.Priority{
			{Pri: 10, Low: 0, High: 100 * time.Millisecond},
		},
	}
	annoBaseline := &dialer.Annotation{Priority: 5}
	gAdj := NewDialerGroup(option, "rnd-add-lat", []*dialer.Dialer{dAdjusted, dBaseline}, []*dialer.Annotation{annoAdjusted, annoBaseline},
		dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Random},
		func(bool, *common.NetworkType) {})
	defer gAdj.Close()
	// Raw 120ms + (-50ms) = 70ms <= 100ms -> conditional priority 10 > baseline 5.
	dAdjusted.Update(true, 120*time.Millisecond, common.NETWORK_TCP4, nil)
	dBaseline.Update(true, 20*time.Millisecond, common.NETWORK_TCP4, nil)
	for range 10 {
		got, err := gAdj.Select(common.NETWORK_TCP4)
		if err != nil || got != dAdjusted {
			t.Fatalf("RandomSelector with add_latency picked (%v, %v), want adjusted dialer", got, err)
		}
	}
}
