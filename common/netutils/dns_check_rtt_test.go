package netutils

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/daeuniverse/dae/common/dnswire"
	"github.com/daeuniverse/dae/common/dnswire/dnstest"
)

// slowDialer wraps testNetDialer and delays every dial, so the check's
// exchange round trip can be shown to exclude the dial delay.
type slowDialer struct {
	*testNetDialer
	delay time.Duration
}

func (d *slowDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	select {
	case <-time.After(d.delay):
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return d.testNetDialer.DialContext(ctx, network, address)
}

// TestDnsCheckExcludesDial pins that DnsCheck reports the query exchange
// alone: the dial (session checkout, stream open) is not part of the value.
func TestDnsCheckExcludesDial(t *testing.T) {
	srv := startUDPDNSRcode(t, dnswire.RcodeSuccess)
	q := new(dnstest.Msg)
	q.SetQuestion("example.com.", dnswire.TypeA)
	q.RecursionDesired = true
	data, err := q.Pack()
	if err != nil {
		t.Fatalf("pack query: %v", err)
	}

	const dialDelay = 150 * time.Millisecond
	d := &slowDialer{testNetDialer: &testNetDialer{}, delay: dialDelay}
	ok, rtt, err := DnsCheck(d, srv.String(), "udp", data)
	if !ok || err != nil {
		t.Fatalf("DnsCheck ok=%v err=%v, want a passing check", ok, err)
	}
	if rtt <= 0 {
		t.Fatalf("rtt = %v, want a positive exchange round trip", rtt)
	}
	if rtt >= dialDelay/2 {
		t.Fatalf("rtt = %v, includes the %v dial delay", rtt, dialDelay)
	}
}
