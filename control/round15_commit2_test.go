package control

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"unsafe"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/component/dns"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	D "github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
	utls "github.com/refraction-networking/utls"
	"golang.org/x/sys/unix"
)

func TestOutboundConnectivityKeyEncoding(t *testing.T) {
	seen := make(map[uint32]struct{})
	for _, ob := range []uint8{0, 1, 2, 127, 255} {
		for i := range 4 {
			nt := common.IndexToNetworkType(i)
			k := outboundConnectivityKey(ob, nt)
			if k >= 256*4 {
				t.Fatalf("key %d out of bounds for outbound=%d nt=%v", k, ob, nt)
			}
			if _, dup := seen[k]; dup {
				t.Fatalf("duplicate key %d for outbound=%d nt=%v", k, ob, nt)
			}
			seen[k] = struct{}{}
		}
	}
}

func TestUdpTaskPoolShardCacheLineLayout(t *testing.T) {
	var s udpTaskPoolShard[uint64, int]
	if sz := unsafe.Sizeof(s); sz != 64 {
		t.Fatalf("udpTaskPoolShard size = %d, want 64", sz)
	}
}

func TestSetTcpUserTimeoutListenerInherits(t *testing.T) {
	var lc net.ListenConfig
	lc.SetMultipathTCP(false)
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer ln.Close()

	if err := setTcpUserTimeoutListener(ln); err != nil {
		t.Fatalf("setTcpUserTimeoutListener: %v", err)
	}

	cliErr := make(chan error, 1)
	go func() {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err == nil {
			defer c.Close()
		}
		cliErr <- err
	}()

	acc, err := ln.Accept()
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}
	defer acc.Close()
	if err := <-cliErr; err != nil {
		t.Fatalf("Dial: %v", err)
	}

	tc := acc.(*net.TCPConn)
	raw, err := tc.SyscallConn()
	if err != nil {
		t.Fatalf("SyscallConn: %v", err)
	}
	var got int
	var optErr error
	if err := raw.Control(func(fd uintptr) {
		got, optErr = unix.GetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_USER_TIMEOUT)
	}); err != nil {
		t.Fatalf("Control: %v", err)
	}
	if optErr != nil {
		t.Fatalf("GetsockoptInt(TCP_USER_TIMEOUT): %v", optErr)
	}
	if got != tcpUserTimeoutMs {
		t.Fatalf("accepted TCP_USER_TIMEOUT = %d, want %d", got, tcpUserTimeoutMs)
	}
}

type countingFailDialer struct {
	dials atomic.Int32
}

func (c *countingFailDialer) Alive() bool       { return true }
func (c *countingFailDialer) Connect() error    { return nil }
func (c *countingFailDialer) Disconnect() error { return nil }
func (c *countingFailDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	c.dials.Add(1)
	return nil, errors.New("fresh dial attempted")
}
func (c *countingFailDialer) ListenPacket(ctx context.Context, address string) (net.PacketConn, error) {
	return nil, errors.New("unsupported")
}

var _ netproxy.Dialer = (*countingFailDialer)(nil)

func TestDoTLSStalePooledConnRetriesFreshDial(t *testing.T) {
	cd := &countingFailDialer{}
	d := dialer.NewDialer(cd, &dialer.GlobalOption{}, &dialer.Property{Property: D.Property{Name: "test-dot"}}, false)
	defer d.Close()

	dot := NewDoTLS(&dns.Upstream{Hostname: "dns.example"}, dialArgument{
		Dialer: d,
		Target: netip.MustParseAddrPort("1.1.1.1:853"),
	})
	defer dot.Close()

	if dot.sessionCache == nil {
		t.Fatal("NewDoTLS did not initialize ClientSessionCache")
	}

	// Seed the pool with a closed connection to simulate an idle server drop.
	c1, c2 := net.Pipe()
	_ = c1.Close()
	_ = c2.Close()
	stale := utls.Client(c1, &utls.Config{ServerName: "dns.example"})
	dot.putConn(stale)

	if _, err := dot.ForwardDNS([]byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}); err == nil {
		t.Fatal("expected error from countingFailDialer, got nil")
	}
	if got := cd.dials.Load(); got != 1 {
		t.Fatalf("fresh dial count after stale pooled DoTLS conn = %d, want 1", got)
	}
}
