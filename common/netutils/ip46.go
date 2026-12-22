/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package netutils

import (
	"context"
	"net"
	"net/netip"
)

type Ip46 struct {
	Ip4 netip.Addr
	Ip6 netip.Addr
}

func (i *Ip46) IsValid() bool {
	return i.Ip4.IsValid() || i.Ip6.IsValid()
}

func FromAddr(addr netip.Addr) (ip46 Ip46) {
	ip46 = Ip46{}
	if addr.Is4() || addr.Is4In6() {
		ip46.Ip4 = addr
	} else {
		ip46.Ip6 = addr
	}
	return
}

func ParseOrResolveIp46(host string) (Ip46, error) {
	return ParseOrResolveIp46Context(context.Background(), host)
}

func ParseOrResolveIp46Context(ctx context.Context, host string) (Ip46, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		ipv46 := Ip46{}
		if addr.Is4() || addr.Is4In6() {
			ipv46.Ip4 = addr
		} else if addr.Is6() {
			ipv46.Ip6 = addr
		}
		return ipv46, nil
	}
	return ResolveIp46Context(ctx, host)
}

// Ip46FromStrings builds an Ip46 from resolved address strings, keeping the
// first IPv4 and the first IPv6 address. Unparsable entries are skipped.
func Ip46FromStrings(addrs []string) (ipv46 Ip46) {
	for _, addr := range addrs {
		parsed, err := netip.ParseAddr(addr)
		if err != nil {
			continue
		}
		if ipv46.Ip4.IsValid() && ipv46.Ip6.IsValid() {
			break
		}
		if !ipv46.Ip4.IsValid() && (parsed.Is4() || parsed.Is4In6()) {
			ipv46.Ip4 = parsed
		} else if !ipv46.Ip6.IsValid() && parsed.Is6() {
			ipv46.Ip6 = parsed
		}
	}
	return
}

func ResolveIp46(host string) (ipv46 Ip46, err error) {
	return ResolveIp46Context(context.Background(), host)
}

func ResolveIp46Context(ctx context.Context, host string) (ipv46 Ip46, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return
	}
	ipv46 = Ip46{}
	for _, addr := range addrs {
		if ipv46.Ip4.IsValid() {
			break
		}
		if addr.Is4() || addr.Is4In6() {
			ipv46.Ip4 = addr
		}
	}
	for _, addr := range addrs {
		if ipv46.Ip6.IsValid() {
			break
		}
		if addr.Is6() {
			ipv46.Ip6 = addr
		}
	}
	return
}
