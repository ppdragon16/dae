package outbound

import (
	"context"
	"errors"
	"net"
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

type r14StubNetproxyDialer struct{}

func (r14StubNetproxyDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	return nil, errors.New("stub")
}
func (r14StubNetproxyDialer) ListenPacket(context.Context, string) (net.PacketConn, error) {
	return nil, errors.New("stub")
}
func (r14StubNetproxyDialer) Connect() error    { return nil }
func (r14StubNetproxyDialer) Disconnect() error { return nil }
func (r14StubNetproxyDialer) Alive() bool       { return true }

func TestFixedSelectorRespectsNetworkTypeSupport(t *testing.T) {
	common.InitMetrics()
	option := &dialer.GlobalOption{
		CheckOptionsProvider: dialer.NewStaticCheckOptionsProvider(dialer.CheckOptions{
			UdpCheckDns:   []string{"1.1.1.1:53"},
			CheckInterval: time.Hour,
		}),
	}
	d := dialer.NewDialer(r14StubNetproxyDialer{}, option, &dialer.Property{Property: D.Property{Name: "p1"}}, true)
	// Mark only TCP4 supported; UDP4 remains unsupported while dialer.Alive() is true.
	sf := reflect.ValueOf(d).Elem().FieldByName("supported")
	(*atomic.Uint32)(unsafe.Pointer(sf.UnsafeAddr())).Store(1 << common.NetworkTypeToIndex(common.NETWORK_TCP4))

	g := NewDialerGroup(option, "grp", []*dialer.Dialer{d}, []*dialer.Annotation{{}},
		dialer.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed, FixedIndex: 0},
		func(bool, *common.NetworkType) {})
	defer g.Close()

	d.Update(true, 10*time.Millisecond, common.NETWORK_TCP4, nil)

	if got, err := g.Select(common.NETWORK_TCP4); err != nil || got != d {
		t.Fatalf("Select(TCP4) = (%v, %v), want (%v, nil)", got, err, d)
	}
	if got, _ := g.Select(common.NETWORK_UDP4); got != nil {
		t.Fatalf("Select(UDP4) = %v, want nil for unsupported UDP4", got)
	}
}
