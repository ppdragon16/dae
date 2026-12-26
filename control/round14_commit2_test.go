package control

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"testing"
	"time"
	"unsafe"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/component/dns"
	dnsmessage "github.com/miekg/dns"
)

type rttFailFirstConn struct {
	net.Conn
	failFirst bool
	writeWait time.Duration
}

func (c *rttFailFirstConn) Write(p []byte) (int, error) {
	if c.failFirst {
		c.failFirst = false
		return 0, errors.New("temporary write failure")
	}
	if c.writeWait > 0 {
		time.Sleep(c.writeWait)
	}
	return c.Conn.Write(p)
}

func TestRTTConnMonotonicPreWriteStampAndRollback(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	var got time.Duration
	rc := &TrafficLogConn{
		Conn:       &rttFailFirstConn{Conn: c1, failFirst: true, writeWait: 15 * time.Millisecond},
		rttEnabled: true,
		onRTT: func(d time.Duration) {
			got = d
		},
	}

	// Failed zero-byte write must roll back rttFirstWrite so a later write stamps cleanly.
	if _, err := rc.Write([]byte("x")); err == nil {
		t.Fatal("expected first write to fail")
	}
	if rc.rttFirstWrite.Load() != 0 {
		t.Fatalf("rttFirstWrite = %d after 0-byte failed write, want 0", rc.rttFirstWrite.Load())
	}

	go func() {
		buf := make([]byte, 8)
		_, _ = c2.Read(buf)
		_, _ = c2.Write([]byte("pong"))
	}()

	if _, err := rc.Write([]byte("ping")); err != nil {
		t.Fatalf("second Write: %v", err)
	}
	buf := make([]byte, 8)
	if _, err := rc.Read(buf); err != nil {
		t.Fatalf("Read: %v", err)
	}
	if got < 15*time.Millisecond {
		t.Fatalf("reported RTT = %v, want >= 15ms (must stamp before Conn.Write)", got)
	}
}

func TestUdpEndpointShardCacheLineIsolation(t *testing.T) {
	var sh udpEndpointShard
	if off := unsafe.Offsetof(sh.mu); off < 64 {
		t.Fatalf("udpEndpointShard.mu offset = %d, want >= 64 (separate cache line from snap)", off)
	}
	if sz := unsafe.Sizeof(sh); sz%64 != 0 {
		t.Fatalf("udpEndpointShard size = %d, want multiple of 64", sz)
	}
}

func TestCommonDnsCacheSaveReturnsSavedStatus(t *testing.T) {
	common.InitMetrics()
	cache := NewCommonDnsCache()
	defer cache.Close()

	// Empty answer section -> Save must return false.
	emptyResp := new(dnsmessage.Msg)
	emptyResp.SetQuestion("empty.example.", dnsmessage.TypeA)
	emptyResp.Response = true
	rawEmpty, err := emptyResp.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if cache.Save(HashKey(1), rawEmpty, dnsCacheSaveOptions{MinSaveTtl: time.Second}) {
		t.Fatal("Save with 0 answers must return false")
	}

	// Valid answer with TTL 60 -> Save must return true.
	okResp := new(dnsmessage.Msg)
	okResp.SetQuestion("ok.example.", dnsmessage.TypeA)
	okResp.Response = true
	okResp.Answer = []dnsmessage.RR{
		&dnsmessage.A{
			Hdr: dnsmessage.RR_Header{Name: "ok.example.", Rrtype: dnsmessage.TypeA, Class: dnsmessage.ClassINET, Ttl: 60},
			A:   net.ParseIP("1.2.3.4"),
		},
	}
	rawOK, err := okResp.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if !cache.Save(HashKey(2), rawOK, dnsCacheSaveOptions{MinSaveTtl: time.Second}) {
		t.Fatal("Save with valid A record must return true")
	}
}

func TestWriteRealtimeIncludesTrafficTotals(t *testing.T) {
	common.InitMetrics()
	recordTraffic(true, 123)
	recordTraffic(false, 456)
	wantUp, wantDown := TrafficTotals()

	var cp ControlPlane
	var buf bytes.Buffer
	if err := cp.WriteRealtime(&buf); err != nil {
		t.Fatalf("WriteRealtime: %v", err)
	}
	var doc struct {
		Traffic struct {
			DownTotal int64 `json:"down_total"`
			UpTotal   int64 `json:"up_total"`
		} `json:"traffic"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if doc.Traffic.UpTotal < wantUp || doc.Traffic.DownTotal < wantDown {
		t.Fatalf("traffic totals = %+v, want >= (%d, %d)", doc.Traffic, wantUp, wantDown)
	}
}

func TestAnyfromPoolStartCanceledContextExitsWithoutTouchingNetns(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	afPool := NewAnyfromPool()
	afPool.Start(ctx)

	select {
	case <-afPool.done:
	case <-time.After(time.Second):
		t.Fatal("AnyfromPool.Start did not close done on pre-canceled context")
	}
}

var _ = (*dns.Upstream)(nil)
