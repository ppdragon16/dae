/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package config

import (
	"reflect"
	"testing"
	"time"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/pkg/config_parser"
)

func assertNoSharedRefs(t *testing.T, a, b reflect.Value, path string) {
	t.Helper()
	if !a.IsValid() || !b.IsValid() {
		return
	}
	if a.Type() != b.Type() {
		t.Fatalf("%s: type mismatch %v vs %v", path, a.Type(), b.Type())
	}
	switch a.Kind() {
	case reflect.Pointer:
		if a.IsNil() || b.IsNil() {
			return
		}
		if a.Pointer() == b.Pointer() {
			t.Fatalf("%s: pointer aliased at %#x (%v)", path, a.Pointer(), a.Type())
		}
		assertNoSharedRefs(t, a.Elem(), b.Elem(), path+".*")
	case reflect.Slice:
		if a.IsNil() || b.IsNil() {
			return
		}
		if a.Len() > 0 && b.Len() > 0 && a.Pointer() == b.Pointer() {
			t.Fatalf("%s: slice backing array aliased at %#x (%v)", path, a.Pointer(), a.Type())
		}
		for i := range a.Len() {
			assertNoSharedRefs(t, a.Index(i), b.Index(i), path+"[]")
		}
	case reflect.Map:
		if a.IsNil() || b.IsNil() {
			return
		}
		if a.Pointer() == b.Pointer() {
			t.Fatalf("%s: map aliased at %#x (%v)", path, a.Pointer(), a.Type())
		}
		iter := a.MapRange()
		for iter.Next() {
			bv := b.MapIndex(iter.Key())
			if bv.IsValid() {
				assertNoSharedRefs(t, iter.Value(), bv, path+"["+iter.Key().String()+"]")
			}
		}
	case reflect.Interface:
		if a.IsNil() || b.IsNil() {
			return
		}
		assertNoSharedRefs(t, a.Elem(), b.Elem(), path+".(iface)")
	case reflect.Struct:
		typ := a.Type()
		for i := range a.NumField() {
			assertNoSharedRefs(t, a.Field(i), b.Field(i), path+"."+typ.Field(i).Name)
		}
	}
}

func sampleParam(key, val string) *config_parser.Param {
	return &config_parser.Param{
		Key: key,
		Val: val,
		AndFunctions: []*config_parser.Function{
			{Name: "nested", Not: true, Params: []*config_parser.Param{{Key: "k", Val: "v"}}},
		},
		Annotation: []*config_parser.Param{{Key: "ecs", Val: "strip"}},
	}
}

func sampleFunc(name string) *config_parser.Function {
	return &config_parser.Function{
		Name:   name,
		Not:    false,
		Params: []*config_parser.Param{sampleParam("p", "val")},
	}
}

func sampleRule(name string) *config_parser.RoutingRule {
	return &config_parser.RoutingRule{
		AndFunctions: []*config_parser.Function{sampleFunc(name)},
		Outbound:     *sampleFunc("out_" + name),
	}
}

func TestConfigCloneDeepAndIndependent(t *testing.T) {
	if (*Config)(nil).Clone() != nil {
		t.Fatal("nil Config.Clone must return nil")
	}

	orig := &Config{
		Global: Global{
			TproxyPort:                     12345,
			TproxyPortProtect:              true,
			TproxyReuseport:                4,
			SoMarkFromDae:                  1234,
			LogLevel:                       "debug",
			UdpCheckDns:                    []string{"1.1.1.1:53"},
			CheckInterval:                  30 * time.Second,
			SubscriptionAutoUpdateInterval: time.Hour,
			CheckTolerance:                 10 * time.Millisecond,
			LanInterface:                   []string{"br-lan"},
			WanInterface:                   []string{"pppoe-wan"},
			AllowInsecure:                  true,
			DialTargetOverride:             true,
			RerouteMode:                    consts.RerouteMode_WhileNeed,
			SniffVerifyMode:                consts.SniffVerifyMode_Loose,
			SniffingTimeout:                100 * time.Millisecond,
			DisableWaitingNetwork:          true,
			AutoConfigKernelParameter:      true,
			TlsImplementation:              "utls",
			UtlsImitate:                    "chrome_auto",
			TlsFragment:                    true,
			TlsFragmentLength:              "50-100",
			TlsFragmentInterval:            "10-20",
			EchDns:                         "https://1.1.1.1/dns-query",
			CaPath:                         "/etc/ssl/custom-ca.pem",
			PprofPort:                      8888,
			Mptcp:                          true,
			FallbackResolver:               "8.8.8.8:53",
			BandwidthMaxTx:                 "100 mbps",
			BandwidthMaxRx:                 "200 mbps",
			BandwidthRTT:                   200 * time.Millisecond,
			NoConnectivityTrySniff:         true,
			UdpSniffPorts:                  []string{"443"},
			NoConnectivityBehavior:         "direct",
			UnexpectedExitBehavior:         "respect_routing",
			UDPHopInterval:                 30 * time.Second,
			EnableTrafficLog:               true,
		},
		Api: Api{
			Listen:                  "127.0.0.1:1112",
			Token:                   "secret",
			UIDir:                   "/ui",
			ClientsFile:             "/etc/clients",
			ClientsLeases:           "/tmp/dhcp.leases",
			ClientsHosts:            "/etc/config/dhcp",
			DnsTopDir:               "/tmp/dnstop",
			MetricsHistoryDir:       "/tmp/metrics",
			MetricsHistoryStep:      30 * time.Second,
			MetricsHistoryMaxSizeMB: 10,
		},
		Subscription: []KeyableString{"sub1"},
		Node:         []KeyableString{"node1"},
		Group: []Group{
			{
				Name:             "g_str",
				Redirect:         "other",
				Filter:           [][]*config_parser.Function{{sampleFunc("name")}},
				FilterAnnotation: [][]*config_parser.Param{{sampleParam("tag", "us")}},
				Policy:           "min_moving_avg",
				NextHop:          "h",
				Via:              "dp",
				UdpCheckDns:      []string{"8.8.8.8:53"},
				CheckInterval:    time.Minute,
				CheckTolerance:   5 * time.Millisecond,
			},
			{
				Name:   "g_fn",
				Policy: sampleFunc("fixed"),
			},
			{
				Name:   "g_list",
				Policy: []*config_parser.Function{sampleFunc("a"), sampleFunc("b")},
			},
		},
		Routing: Routing{
			Rules:    []*config_parser.RoutingRule{sampleRule("r1")},
			Fallback: sampleFunc("fb"),
		},
		Dns: Dns{
			IpVersionPrefer: 4,
			FixedDomainTtl:  []KeyableString{"example.com:60"},
			Upstream:        []KeyableString{"up:udp://1.1.1.1:53"},
			Static: map[string]DnsStaticEntry{
				"local": {
					A:    []string{"192.0.2.1"},
					AAAA: []string{"2001:db8::1"},
					TXT:  []string{"hello"},
					TTL:  120,
				},
			},
			Routing: DnsRouting{
				Request: DnsRequestRouting{
					Rules:    []*config_parser.RoutingRule{sampleRule("req")},
					Fallback: "asis",
				},
				Response: DnsResponseRouting{
					Rules:    []*config_parser.RoutingRule{sampleRule("resp")},
					Fallback: []*config_parser.Function{sampleFunc("accept")},
				},
			},
			MinSniffingTtl:    24 * time.Hour,
			EnableCache:       true,
			OptimisticCache:   true,
			NoOptimisticCache: []string{"full:strict.example.com"},
			CacheStaleWindow:  time.Hour,
			MinSaveTtl:        15 * time.Second,
			Ecs:               "strip",
			UdpPoolSize:       10,
			UdpPoolTtl:        10 * time.Minute,
			TcpPoolSize:       3,
			TcpPoolTtl:        time.Minute,
		},
	}

	cloned := orig.Clone()
	if !reflect.DeepEqual(orig, cloned) {
		t.Fatalf("Clone mismatch:\norig=%+v\ncloned=%+v", orig, cloned)
	}
	assertNoSharedRefs(t, reflect.ValueOf(orig), reflect.ValueOf(cloned), "Config")

	// Verify mutating cloned leaves orig intact.
	cloned.Global.LanInterface[0] = "mutated"
	cloned.Dns.Static["local"].A[0] = "10.0.0.1"
	cloned.Dns.Static["extra"] = DnsStaticEntry{TTL: 1}
	cloned.Routing.Rules[0].Outbound.Params[0].Val = "mutated"
	if orig.Global.LanInterface[0] != "br-lan" {
		t.Fatal("mutating cloned Global.LanInterface affected orig")
	}
	if orig.Dns.Static["local"].A[0] != "192.0.2.1" || len(orig.Dns.Static) != 1 {
		t.Fatal("mutating cloned Dns.Static affected orig")
	}
	if orig.Routing.Rules[0].Outbound.Params[0].Val != "val" {
		t.Fatal("mutating cloned Routing.Rules affected orig")
	}
}
