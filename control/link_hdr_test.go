/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"testing"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func TestLinkHdrLenFromLink(t *testing.T) {
	cases := []struct {
		name     string
		encap    string
		rawFlags uint32
		want     uint32
	}{
		{name: "ether", encap: "ether", want: consts.LinkHdrLen_Ethernet},
		{name: "none", encap: "none", want: consts.LinkHdrLen_None},
		{name: "ipip", encap: "ipip", want: consts.LinkHdrLen_None},
		{name: "tunnel6", encap: "tunnel6", want: consts.LinkHdrLen_None},
		{name: "sit", encap: "sit", want: consts.LinkHdrLen_None},
		{name: "ppp", encap: "ppp", want: consts.LinkHdrLen_None},
		{name: "tun", encap: "tun", want: consts.LinkHdrLen_None},
		{name: "rawip unknown519", encap: "unknown519", want: consts.LinkHdrLen_None},
		{name: "rawip named", encap: "rawip", want: consts.LinkHdrLen_None},
		{name: "p2p gre", encap: "gre", rawFlags: unix.IFF_POINTOPOINT, want: consts.LinkHdrLen_None},
		{name: "multipoint gre noarp", encap: "gre", rawFlags: unix.IFF_NOARP, want: consts.LinkHdrLen_None},
		{name: "multicast l3 gre broadcast", encap: "gre", rawFlags: unix.IFF_BROADCAST, want: consts.LinkHdrLen_None},
		{name: "p2p+broadcast gre", encap: "gre", rawFlags: unix.IFF_POINTOPOINT | unix.IFF_BROADCAST, want: consts.LinkHdrLen_None},
		{name: "p2p ip6gre unknown823", encap: "unknown823", rawFlags: unix.IFF_POINTOPOINT, want: consts.LinkHdrLen_None},
		{name: "multipoint ip6gre unknown823", encap: "unknown823", rawFlags: 0, want: consts.LinkHdrLen_None},
		{name: "named ip6gre noarp", encap: "ip6gre", rawFlags: unix.IFF_NOARP, want: consts.LinkHdrLen_None},
		{name: "multicast l3 ip6gre unknown823", encap: "unknown823", rawFlags: unix.IFF_BROADCAST, want: consts.LinkHdrLen_None},
		{name: "gretap ether", encap: "ether", rawFlags: unix.IFF_BROADCAST | unix.IFF_MULTICAST, want: consts.LinkHdrLen_Ethernet},
		{name: "unknown fallback", encap: "mystery0", want: consts.LinkHdrLen_Ethernet},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			link := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{
				EncapType: tc.encap,
				RawFlags:  tc.rawFlags,
			}}
			if got := linkHdrLenFromLink(link); got != tc.want {
				t.Fatalf("linkHdrLenFromLink(%q, %#x) = %d, want %d", tc.encap, tc.rawFlags, got, tc.want)
			}
		})
	}
}

func TestL3DynamicDetectAndReuseportPrograms(t *testing.T) {
	spec, err := loadBpf()
	if err != nil {
		t.Fatalf("loadBpf: %v", err)
	}
	for _, name := range []string{
		"lan_ingress_l2",
		"lan_ingress_l3",
		"lan_egress_l2",
		"lan_egress_l3",
		"tproxy_wan_egress_l2",
		"tproxy_wan_egress_l3",
		"tproxy_dae0peer_ingress",
	} {
		if _, ok := spec.Programs[name]; !ok {
			t.Fatalf("expected program %q in compiled BPF spec", name)
		}
	}
}
