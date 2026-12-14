package control

import (
	"testing"

	"github.com/daeuniverse/dae/component/dns"
)

func TestUpstreamReadyCollectorBuffersUntilFlush(t *testing.T) {
	c := &upstreamReadyCollector{}
	u1 := &dns.Upstream{}
	c.collect(u1)

	var got []*dns.Upstream
	c.flush(func(u *dns.Upstream) { got = append(got, u) })
	if len(got) != 1 || got[0] != u1 {
		t.Fatalf("buffered upstreams = %v, want [u1]", got)
	}

	u2 := &dns.Upstream{}
	c.collect(u2)
	if len(got) != 2 || got[1] != u2 {
		t.Fatalf("callbacks after flush = %v, want [u1 u2]", got)
	}
}
