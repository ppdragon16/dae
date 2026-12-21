/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
)

// TestClearRoutingCachesResetsDNSCaches pins that a routing update drops both
// caches: the DNS upstream route cache and the per-client datapath
// bpfRoutingResult cache (whose Must flag gates the DNS-module hijack).
func TestClearRoutingCachesResetsDNSCaches(t *testing.T) {
	c := &ControlPlane{}
	c.dnsRouteCache.Store(common.NewTimeWheelCache[dnsRouteCacheKey, consts.OutboundIndex](time.Hour, 5*time.Second, nil))
	c.dnsRoutingResultCache.Store(common.NewTimeWheelCache[dnsRoutingResultCacheKey, *bpfRoutingResult](time.Hour, 5*time.Second, nil))
	t.Cleanup(func() {
		if rc := c.dnsRouteCache.Swap(nil); rc != nil {
			_ = rc.Close()
		}
		if rc := c.dnsRoutingResultCache.Swap(nil); rc != nil {
			_ = rc.Close()
		}
	})

	routeKey := dnsRouteCacheKey{src: netip.MustParseAddr("192.168.1.5")}
	client := dnsRoutingResultCacheKey{src: netip.MustParseAddr("192.168.1.5"), dst: netip.MustParseAddr("8.8.8.8")}
	c.dnsRouteCache.Load().Save(routeKey, 7)
	c.dnsRoutingResultCache.Load().Save(client, &bpfRoutingResult{Outbound: 3, Must: 1})
	if _, ok := c.dnsRouteCache.Load().Get(routeKey); !ok {
		t.Fatal("route cache entry missing before clear")
	}
	if _, ok := c.dnsRoutingResultCache.Load().Get(client); !ok {
		t.Fatal("routing-result cache entry missing before clear")
	}

	c.clearRoutingCaches()

	if _, ok := c.dnsRouteCache.Load().Get(routeKey); ok {
		t.Fatal("route cache entry survived the routing update")
	}
	if _, ok := c.dnsRoutingResultCache.Load().Get(client); ok {
		t.Fatal("routing-result cache entry survived the routing update")
	}
	if c.dnsRouteCache.Load() == nil || c.dnsRoutingResultCache.Load() == nil {
		t.Fatal("clearRoutingCaches must leave fresh caches installed")
	}

	// The fresh caches must be usable immediately.
	c.dnsRouteCache.Load().Save(routeKey, 2)
	c.dnsRoutingResultCache.Load().Save(client, &bpfRoutingResult{Outbound: 2})
	if got, ok := c.dnsRouteCache.Load().Get(routeKey); !ok || got != 2 {
		t.Fatalf("fresh route cache unusable: ok=%v got=%v", ok, got)
	}
	if got, ok := c.dnsRoutingResultCache.Load().Get(client); !ok || got.Outbound != 2 {
		t.Fatalf("fresh routing-result cache unusable: ok=%v got=%+v", ok, got)
	}
}

func TestClearRoutingCachesHandlesNilCaches(t *testing.T) {
	c := &ControlPlane{}
	c.clearRoutingCaches()
	if c.dnsRouteCache.Load() == nil || c.dnsRoutingResultCache.Load() == nil {
		t.Fatal("clearRoutingCaches must install caches even from nil")
	}
	_ = c.dnsRouteCache.Swap(nil).Close()
	_ = c.dnsRoutingResultCache.Swap(nil).Close()
}

// TestControlPlaneHotSwapRace verifies concurrent reads/writes against atomic
// hot-swapped fields (routing caches, domainBitLength, DNS pool config,
// defaultAnyfromPool) produce no data races under -race.
func TestControlPlaneHotSwapRace(t *testing.T) {
	c := &ControlPlane{core: &controlPlaneCore{}}
	c.clearRoutingCaches()
	t.Cleanup(func() {
		if rc := c.dnsRouteCache.Swap(nil); rc != nil {
			_ = rc.Close()
		}
		if rc := c.dnsRoutingResultCache.Swap(nil); rc != nil {
			_ = rc.Close()
		}
	})

	routeKey := dnsRouteCacheKey{src: netip.MustParseAddr("192.168.1.9")}
	client := dnsRoutingResultCacheKey{src: netip.MustParseAddr("192.168.1.9"), dst: netip.MustParseAddr("1.1.1.1")}

	var wg sync.WaitGroup
	// Concurrent readers/writers on caches, domainBitLength, and pool globals.
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 50 {
				if rc := c.dnsRouteCache.Load(); rc != nil {
					rc.Save(routeKey, 3)
					_, _ = rc.Get(routeKey)
				}
				if rc := c.dnsRoutingResultCache.Load(); rc != nil {
					rc.Save(client, &bpfRoutingResult{Outbound: 3})
					_, _ = rc.Get(client)
				}
				c.core.domainStateMu.Lock()
				_ = c.core.newDomainState()
				c.core.domainStateMu.Unlock()
				_ = getUdpPoolSize()
				_ = getTcpPoolSize()
			}
		}()
	}

	// Concurrent hot-swapper.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := range 20 {
			c.clearRoutingCaches()
			c.core.setDomainBitLength(i + 1)
			setDnsPoolConfig(i%5, time.Minute, i%3, time.Second)
		}
	}()
	wg.Wait()

	// Restore default DNS pool config and verify zero clamps to 1.
	setDnsPoolConfig(0, time.Minute, 0, time.Second)
	if getUdpPoolSize() != 1 || getTcpPoolSize() != 1 {
		t.Fatalf("expected pool sizes clamped to 1, got udp=%d tcp=%d", getUdpPoolSize(), getTcpPoolSize())
	}
	setDnsPoolConfig(10, 10*time.Minute, 3, 60*time.Second)
}
