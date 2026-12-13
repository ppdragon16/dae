package control

import (
	"sync/atomic"
	"testing"
)

type countingForwarder struct {
	closed atomic.Bool
}

func (f *countingForwarder) ForwardDNS([]byte) ([]byte, error) { return nil, nil }
func (f *countingForwarder) Close() error                      { f.closed.Store(true); return nil }

func TestEvictForwarderClosesAndUnregisters(t *testing.T) {
	c := &DnsController{}
	key := dnsForwarderKey{}
	f := &countingForwarder{}
	var unregistered atomic.Int32
	c.dnsForwarderCache.Store(key, &dnsForwarderEntry{
		forwarder: f,
		unregister: func() {
			unregistered.Add(1)
		},
	})

	c.evictForwarder(key)
	if !f.closed.Load() {
		t.Fatal("forwarder not closed")
	}
	if got := unregistered.Load(); got != 1 {
		t.Fatalf("unregister calls = %d, want 1", got)
	}
	if _, ok := c.dnsForwarderCache.Load(key); ok {
		t.Fatal("entry still cached after eviction")
	}

	// A second eviction (e.g. dialer close racing with controller close) must
	// be a no-op, not a double close/unregister.
	c.evictForwarder(key)
	if got := unregistered.Load(); got != 1 {
		t.Fatalf("unregister calls after second eviction = %d, want 1", got)
	}
}
