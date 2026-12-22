package control

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestLoopTcpExitsPromptlyOnDeadlineAndCancel(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()
	tcpLn := ln.(*net.TCPListener)

	ctx, cancel := context.WithCancel(context.Background())
	cp := &ControlPlane{ctx: ctx, cancel: cancel}
	cp.loopWg.Add(1)
	go func() {
		defer cp.loopWg.Done()
		cp.loopTcp(tcpLn)
	}()

	time.Sleep(15 * time.Millisecond)
	cancel()
	if err := tcpLn.SetDeadline(time.Unix(0, 1)); err != nil {
		t.Fatalf("SetDeadline: %v", err)
	}

	done := make(chan struct{})
	go func() {
		cp.loopWg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("loopTcp did not exit after cancel + SetDeadline")
	}
}

func TestRedirectTrackTimeoutAndReverify(t *testing.T) {
	if redirectTrackTimeout != routingTuplesTimeoutActive {
		t.Fatalf("redirectTrackTimeout = %v, want %v", redirectTrackTimeout, routingTuplesTimeoutActive)
	}
	now := int64((3 * time.Hour).Nanoseconds())
	var staleKey, refreshedKey bpfRedirectTuple
	staleKey.Sip.U6Addr8[15] = 1
	refreshedKey.Sip.U6Addr8[15] = 2

	kept := redirectTrackFilterStale(
		[]bpfRedirectTuple{staleKey, refreshedKey},
		func(k *bpfRedirectTuple, v *bpfRedirectEntry) error {
			if *k == staleKey {
				v.LastSeenNs = uint64((30 * time.Minute).Nanoseconds())
			} else {
				v.LastSeenNs = uint64(now - int64(time.Second))
			}
			return nil
		},
		now,
	)
	if len(kept) != 1 || kept[0] != staleKey {
		t.Fatalf("redirectTrackFilterStale kept = %+v, want only staleKey", kept)
	}
}

func TestRetrieveUdpEndpointRoutingResultZeroesOnNonDNSMiss(t *testing.T) {
	dirty := bpfRoutingResult{
		Pid:      1234,
		Mark:     0xdead,
		Ifindex:  7,
		Outbound: 3,
	}
	dirty.Pname[0] = 'x'
	dirty.Mac[0] = 0xaa

	src := netip.MustParseAddrPort("192.168.1.2:55555")
	dst := netip.MustParseAddrPort("1.1.1.1:443")
	err := retrieveUdpEndpointRoutingResult(func(_, _ netip.AddrPort, _ *bpfRoutingResult) error {
		return errors.New("not found")
	}, src, dst, &dirty)
	if err == nil {
		t.Fatal("expected lookup error")
	}
	if dirty != (bpfRoutingResult{}) {
		t.Fatalf("dirty routingResult was not zeroed on miss: %+v", dirty)
	}
}

func TestProtocolTransportMaskAnyTLSIncludesAllowInsecure(t *testing.T) {
	if got := protocolTransportMask("anytls"); got&transportAllowInsecure == 0 {
		t.Fatalf("protocolTransportMask(anytls) = %v, want transportAllowInsecure set", got)
	}
}

func TestStartAcceptLoopsConcurrentWithCloseNoWaitGroupRace(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()
	tcpLn := ln.(*net.TCPListener)

	for range 20 {
		_ = tcpLn.SetDeadline(time.Time{})
		ctx, cancel := context.WithCancel(context.Background())
		cp := &ControlPlane{ctx: ctx, cancel: cancel}
		cp.deferFuncs = append(cp.deferFuncs, func() error {
			return tcpLn.SetDeadline(time.Unix(0, 1))
		})
		started := make(chan struct{})
		go func() {
			close(started)
			cp.startAcceptLoops([]net.Listener{tcpLn}, nil, nil, nil)
		}()
		<-started
		cancel()
		_ = tcpLn.SetDeadline(time.Unix(0, 1))
		cp.loopMu.Lock()
		cp.loopsClosed = true
		cp.loopMu.Unlock()
		cp.loopWg.Wait()
	}
}
