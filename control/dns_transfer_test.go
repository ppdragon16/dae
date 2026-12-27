// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"hash/maphash"
	"net/netip"
	"testing"
	"time"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
)

// newTestDnsController builds the minimal controller the domain-cache paths
// touch: the cache itself, the bitmap interner, and the hash seed.
func newTestDnsController(t *testing.T) *DnsController {
	t.Helper()
	c := &DnsController{
		requestSelectCache: common.NewShardedTimeWheelCache[HashKey, consts.DnsRequestOutboundIndex](time.Hour, 5*time.Second, hashKeyU64, nil),
		sniffDomainCache:   common.NewShardedTimeWheelCache[HashKey, struct{}](time.Hour, 5*time.Second, hashKeyU64, nil),
		bitmapIntern:       make(map[[32]uint32]*[32]uint32),
		dnsCacheHashSeed:   maphash.MakeSeed(),
	}
	c.coreIpDomainCache = common.NewShardedTimeWheelCache[HashKey, coreIpDomainCacheValue](time.Hour, 5*time.Second, hashKeyU64, nil)
	return c
}

// TestTransferDomainStateKeepsSourceUsable pins the fix for a crash observed on
// the router: update-dns transferred the domain cache and then nil-ed the source
// field, while DNS requests already in flight still used that controller. The
// next one dereferenced nil inside TimeWheelCache.Get (SIGSEGV at addr 0x10).
// A closed-but-non-nil cache keeps serving, so the transfer must not nil it.
func TestTransferDomainStateKeepsSourceUsable(t *testing.T) {
	src := newTestDnsController(t)
	dst := newTestDnsController(t)
	// Close() would need the full controller (dns cache, forwarders); the caches
	// under test are closed directly. Their time wheels end with the test.
	defer src.coreIpDomainCache.Close()
	defer dst.coreIpDomainCache.Close()

	key := QnameIpHash(1, netip.MustParseAddr("1.2.3.4"))
	src.coreIpDomainCache.SaveWithTTL(key, coreIpDomainCacheValue{ip: netip.MustParseAddr("1.2.3.4")}, time.Minute)

	src.TransferDomainState(dst)

	if src.coreIpDomainCache == nil {
		t.Fatal("source cache must stay usable: in-flight requests still hold this controller")
	}
	if _, ok := dst.coreIpDomainCache.Get(key); !ok {
		t.Fatal("entry was not transferred to the destination")
	}
	// The old controller's in-flight path must not panic. Seed the entry so the
	// call takes the "already cached, refresh TTL" branch -- the kmsg-free path;
	// a miss would spawn the eBPF writer, which needs a live datapath.
	ip := netip.MustParseAddr("5.6.7.8")
	src.coreIpDomainCache.SaveWithTTL(
		QnameIpHash(src.QnameHash("example.com"), ip),
		coreIpDomainCacheValue{ip: ip}, time.Minute)
	if err := src.updateLookupCache("example.com", []uint32{0}, []netip.Addr{ip}, time.Minute); err != nil {
		t.Fatalf("updateLookupCache after transfer: %v", err)
	}
}

// TestUpdateLookupCacheToleratesNilCache covers the defensive guard: a torn-down
// controller must answer the request instead of panicking.
func TestUpdateLookupCacheToleratesNilCache(t *testing.T) {
	c := newTestDnsController(t)
	c.coreIpDomainCache = nil
	if err := c.updateLookupCache("example.com", []uint32{0}, []netip.Addr{netip.MustParseAddr("5.6.7.8")}, time.Minute); err != nil {
		t.Fatalf("nil cache must be a no-op, got %v", err)
	}
}
