package dialer

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	D "github.com/daeuniverse/outbound/dialer"
)

type mutableCheckOptionsProvider struct {
	opts atomic.Pointer[CheckOptions]
	key  string
}

func (p *mutableCheckOptionsProvider) CheckOptions() CheckOptions { return *p.opts.Load() }
func (p *mutableCheckOptionsProvider) CheckOptionsKey() string    { return p.key }

func TestDialerCheckOptionsAreReadLive(t *testing.T) {
	p := &mutableCheckOptionsProvider{key: "mutable"}
	initial := CheckOptions{
		UdpCheckDns:    []string{"1.1.1.1:53"},
		CheckInterval:  30 * time.Second,
		CheckTolerance: 2 * time.Second,
	}
	p.opts.Store(&initial)
	d := NewDialer(&mockNetDialer{}, &GlobalOption{CheckOptionsProvider: p},
		&Property{Property: D.Property{Name: "live"}}, false)

	got := d.CheckOptions()
	if len(got.UdpCheckDns) != 1 || got.UdpCheckDns[0] != "1.1.1.1:53" ||
		got.CheckInterval != 30*time.Second || got.CheckTolerance != 2*time.Second {
		t.Fatalf("initial check options = %+v", got)
	}
	if s4, s6 := d.checkServers(); s4 != "1.1.1.1:53" || s6 != "" {
		t.Fatalf("initial check servers = %q, %q", s4, s6)
	}

	updated := CheckOptions{
		UdpCheckDns:    []string{"8.8.8.8:53"},
		CheckInterval:  time.Hour,
		CheckTolerance: 5 * time.Second,
	}
	p.opts.Store(&updated)
	got = d.CheckOptions()
	if len(got.UdpCheckDns) != 1 || got.UdpCheckDns[0] != "8.8.8.8:53" ||
		got.CheckInterval != time.Hour || got.CheckTolerance != 5*time.Second {
		t.Fatalf("live check options = %+v", got)
	}
	if s4, s6 := d.checkServers(); s4 != "8.8.8.8:53" || s6 != "" {
		t.Fatalf("updated check servers = %q, %q", s4, s6)
	}
}

type sequenceCheckOptionsProvider struct {
	mu      sync.Mutex
	options []CheckOptions
	next    int
}

func (p *sequenceCheckOptionsProvider) CheckOptions() CheckOptions {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.next >= len(p.options) {
		return p.options[len(p.options)-1]
	}
	got := p.options[p.next]
	p.next++
	return got
}

func (p *sequenceCheckOptionsProvider) CheckOptionsKey() string { return "sequence" }

// TestStartCheckTimerReschedulesFromLatestInterval uses a provider that
// returns a short interval for the first timer and a longer one for the timer
// after it fires. A fixed ticker would keep firing at the old short interval.
func TestStartCheckTimerReschedulesFromLatestInterval(t *testing.T) {
	short := CheckOptions{CheckInterval: time.Millisecond}
	long := CheckOptions{CheckInterval: 250 * time.Millisecond}
	p := &sequenceCheckOptionsProvider{options: []CheckOptions{short, short, long}}
	d := NewDialer(&mockNetDialer{}, &GlobalOption{CheckOptionsProvider: p},
		&Property{Property: D.Property{Name: "reschedule"}}, false)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go d.startCheckTimer(ctx)

	select {
	case <-d.checkCh:
	case <-time.After(time.Second):
		t.Fatal("first check timer tick did not arrive")
	}
	start := time.Now()
	select {
	case <-d.checkCh:
		elapsed := time.Since(start)
		if elapsed < 150*time.Millisecond {
			t.Fatalf("next check timer used the old interval: %v", elapsed)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("second check timer tick did not arrive")
	}
}
