// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"testing"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
	"github.com/daeuniverse/dae/common/consts"
	"golang.org/x/sys/unix"
)

func TestTcpSocketBindingSpec(t *testing.T) {
	spec, err := loadBpf()
	if err != nil {
		t.Fatalf("loadBpf: %v", err)
	}
	if got := unsafe.Sizeof(bpfTcpSocketBinding{}); got != 104 {
		t.Fatalf("sizeof(bpfTcpSocketBinding) = %d, want 104", got)
	}
	m, ok := spec.Maps["tcp_socket_binding_map"]
	if !ok {
		t.Fatal("tcp_socket_binding_map missing from compiled BPF spec")
	}
	if m.Type != ebpf.SkStorage {
		t.Fatalf("tcp_socket_binding_map Type = %v, want %v", m.Type, ebpf.SkStorage)
	}
	if m.KeySize != 4 || m.ValueSize != 104 || m.MaxEntries != 0 {
		t.Fatalf("tcp_socket_binding_map spec = %d/%d/%d, want 4/104/0", m.KeySize, m.ValueSize, m.MaxEntries)
	}
	if m.Flags != unix.BPF_F_NO_PREALLOC {
		t.Fatalf("tcp_socket_binding_map Flags = %#x, want BPF_F_NO_PREALLOC (%#x)", m.Flags, unix.BPF_F_NO_PREALLOC)
	}
	p, ok := spec.Programs["tproxy_tcp_passive"]
	if !ok {
		t.Fatal("tproxy_tcp_passive missing from compiled BPF spec")
	}
	if p.Type != ebpf.SockOps {
		t.Fatalf("tproxy_tcp_passive Type = %v, want %v", p.Type, ebpf.SockOps)
	}
}

func TestRetrieveTCPRoutingResultForConnRetryAndHit(t *testing.T) {
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenTCP: %v", err)
	}
	defer ln.Close()

	dialDone := make(chan net.Conn, 1)
	go func() {
		c, _ := net.DialTCP("tcp4", nil, ln.Addr().(*net.TCPAddr))
		dialDone <- c
	}()
	srv, err := ln.AcceptTCP()
	if err != nil {
		t.Fatalf("AcceptTCP: %v", err)
	}
	defer srv.Close()
	if cli := <-dialDone; cli != nil {
		defer cli.Close()
	}

	src := netip.MustParseAddrPort("192.0.2.1:45678")
	dst := netip.MustParseAddrPort("198.51.100.1:443")
	expected := obtainBpfTuplesKey(src, dst, unix.IPPROTO_TCP)
	defer recycleBpfTuplesKey(expected)

	calls := 0
	core := &controlPlaneCore{
		tcpBindingLookupFn: func(_ int32, out *bpfTcpSocketBinding) error {
			calls++
			if calls < 2 {
				return ebpf.ErrKeyNotExist
			}
			*out = bpfTcpSocketBinding{
				Tuples: *expected,
				Result: bpfRoutingResult{
					Outbound: uint8(consts.OutboundUserDefinedMin),
					SynSeq:   0x11223344,
				},
				Kind: tcpBindingChild,
			}
			return nil
		},
	}
	core.tcpBindingAttached.Store(true)

	var got bpfRoutingResult
	if err := core.RetrieveTCPRoutingResultForConn(context.Background(), srv, src, dst, &got); err != nil {
		t.Fatalf("RetrieveTCPRoutingResultForConn: %v", err)
	}
	if calls != 2 {
		t.Fatalf("lookup calls = %d, want 2 (1 retry after ErrKeyNotExist)", calls)
	}
	if got.Outbound != uint8(consts.OutboundUserDefinedMin) || got.SynSeq != 0x11223344 {
		t.Fatalf("got routing result = %+v, want outbound=%d syn_seq=0x11223344", got, consts.OutboundUserDefinedMin)
	}

	// Tuple mismatch falls back immediately without retrying.
	calls = 0
	other := obtainBpfTuplesKey(netip.MustParseAddrPort("192.0.2.9:45678"), dst, unix.IPPROTO_TCP)
	defer recycleBpfTuplesKey(other)
	core.tcpBindingLookupFn = func(_ int32, out *bpfTcpSocketBinding) error {
		calls++
		*out = bpfTcpSocketBinding{Tuples: *other, Kind: tcpBindingChild}
		return nil
	}
	if err := core.RetrieveTCPRoutingResultForConn(context.Background(), srv, src, dst, &got); err == nil {
		t.Fatal("expected fallback error on tuple mismatch with nil RoutingTuplesMap")
	}
	if calls != 1 {
		t.Fatalf("tuple mismatch lookup calls = %d, want 1", calls)
	}

	// Exhausting ErrKeyNotExist retries falls back after tcpBindingLookupRetries.
	calls = 0
	core.tcpBindingLookupFn = func(_ int32, _ *bpfTcpSocketBinding) error {
		calls++
		return ebpf.ErrKeyNotExist
	}
	if err := core.RetrieveTCPRoutingResultForConn(context.Background(), srv, src, dst, &got); err == nil {
		t.Fatal("expected fallback error after exhausting retries")
	}
	if calls != tcpBindingLookupRetries {
		t.Fatalf("exhausted retry calls = %d, want %d", calls, tcpBindingLookupRetries)
	}

	// Canceled context stops retry sleep and falls back immediately.
	calls = 0
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := core.RetrieveTCPRoutingResultForConn(ctx, srv, src, dst, &got); err == nil {
		t.Fatal("expected fallback error on canceled context")
	}
	if calls != 1 {
		t.Fatalf("canceled ctx lookup calls = %d, want 1", calls)
	}
}

func TestLiveTcpSocketBindingMap(t *testing.T) {
	if os.Geteuid() != 0 {
		skipOrRequireLiveBpf(t, "requires root privileges to load eBPF objects")
	}
	if _, err := os.Stat("/sys/kernel/btf/vmlinux"); err != nil {
		skipOrRequireLiveBpf(t, "requires kernel BTF: %v", err)
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		if isEpermErr(err) {
			skipOrRequireLiveBpf(t, "cannot raise memlock rlimit: %v", err)
		}
		t.Fatalf("RemoveMemlock: %v", err)
	}
	var objs bpfObjects
	constants := bpfConstants(bpfDaeParamEnv{
		ControlPlanePid:      uint32(os.Getpid()),
		Dae0Ifindex:          1,
		Dae0PeerMac:          [6]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x01},
		UseRedirectPeer:      1,
		HasBpfGetCurrentTask: 1,
		TproxyReuseport:      1,
		DaensNetnsCookie:     1,
	}, 1234)
	if err := loadBpfObjectsWithConstants(&objs, nil, constants); err != nil {
		if isEpermErr(err) {
			skipOrRequireLiveBpf(t, "cannot load BPF objects: %v", err)
		}
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			t.Fatalf("verifier rejected BPF objects:\n%+v", ve)
		}
		t.Fatalf("loadBpfObjectsWithConstants: %v", err)
	}
	defer objs.Close()

	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatalf("unix.Socket: %v", err)
	}
	defer unix.Close(fd)

	key := int32(fd)
	want := bpfTcpSocketBinding{
		Kind: tcpBindingChild,
		Result: bpfRoutingResult{
			Outbound: uint8(consts.OutboundUserDefinedMin),
			SynSeq:   0xdeadbeef,
		},
	}
	if err := objs.TcpSocketBindingMap.Update(key, want, ebpf.UpdateAny); err != nil {
		t.Fatalf("TcpSocketBindingMap.Update: %v", err)
	}
	var got bpfTcpSocketBinding
	if err := objs.TcpSocketBindingMap.Lookup(key, &got); err != nil {
		t.Fatalf("TcpSocketBindingMap.Lookup: %v", err)
	}
	if got != want {
		t.Fatalf("TcpSocketBindingMap.Lookup = %+v, want %+v", got, want)
	}
}
