/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"net/netip"
	"testing"
	"time"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
)

// TestClearRoutingCachesResetsDNSCaches pins that a routing update drops both
// caches: the DNS upstream route cache and the per-client datapath
// bpfRoutingResult cache (whose Must flag gates the DNS-module hijack).
func TestClearRoutingCachesResetsDNSCaches(t *testing.T) {
	c := &ControlPlane{
		dnsRouteCache:         common.NewTimeWheelCache[dnsRouteCacheKey, consts.OutboundIndex](time.Hour, 5*time.Second, nil),
		dnsRoutingResultCache: common.NewTimeWheelCache[netip.Addr, *bpfRoutingResult](time.Hour, 5*time.Second, nil),
	}
	t.Cleanup(func() {
		_ = c.dnsRouteCache.Close()
		_ = c.dnsRoutingResultCache.Close()
	})

	routeKey := dnsRouteCacheKey{src: netip.MustParseAddr("192.168.1.5")}
	client := netip.MustParseAddr("192.168.1.5")
	c.dnsRouteCache.Save(routeKey, 7)
	c.dnsRoutingResultCache.Save(client, &bpfRoutingResult{Outbound: 3, Must: 1})
	if _, ok := c.dnsRouteCache.Get(routeKey); !ok {
		t.Fatal("route cache entry missing before clear")
	}
	if _, ok := c.dnsRoutingResultCache.Get(client); !ok {
		t.Fatal("routing-result cache entry missing before clear")
	}

	c.clearRoutingCaches()

	if _, ok := c.dnsRouteCache.Get(routeKey); ok {
		t.Fatal("route cache entry survived the routing update")
	}
	if _, ok := c.dnsRoutingResultCache.Get(client); ok {
		t.Fatal("routing-result cache entry survived the routing update")
	}
	if c.dnsRouteCache == nil || c.dnsRoutingResultCache == nil {
		t.Fatal("clearRoutingCaches must leave fresh caches installed")
	}

	// The fresh caches must be usable immediately.
	c.dnsRouteCache.Save(routeKey, 2)
	c.dnsRoutingResultCache.Save(client, &bpfRoutingResult{Outbound: 2})
	if got, ok := c.dnsRouteCache.Get(routeKey); !ok || got != 2 {
		t.Fatalf("fresh route cache unusable: ok=%v got=%v", ok, got)
	}
	if got, ok := c.dnsRoutingResultCache.Get(client); !ok || got.Outbound != 2 {
		t.Fatalf("fresh routing-result cache unusable: ok=%v got=%+v", ok, got)
	}
}

func TestClearRoutingCachesHandlesNilCaches(t *testing.T) {
	c := &ControlPlane{}
	c.clearRoutingCaches()
	if c.dnsRouteCache == nil || c.dnsRoutingResultCache == nil {
		t.Fatal("clearRoutingCaches must install caches even from nil")
	}
	_ = c.dnsRouteCache.Close()
	_ = c.dnsRoutingResultCache.Close()
}
