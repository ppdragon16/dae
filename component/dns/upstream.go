/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package dns

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/common/netutils"
)

var (
	ErrFormat = fmt.Errorf("format error")
)

type UpstreamScheme string

const (
	UpstreamScheme_TCP           UpstreamScheme = "tcp"
	UpstreamScheme_UDP           UpstreamScheme = "udp"
	UpstreamScheme_TCP_UDP       UpstreamScheme = "tcp+udp"
	upstreamScheme_TCP_UDP_Alias UpstreamScheme = "udp+tcp"
	UpstreamScheme_TLS           UpstreamScheme = "tls"
	UpstreamScheme_QUIC          UpstreamScheme = "quic"
	UpstreamScheme_HTTPS         UpstreamScheme = "https"
	upstreamScheme_H3_Alias      UpstreamScheme = "http3"
	UpstreamScheme_H3            UpstreamScheme = "h3"
	UpstreamScheme_Static        UpstreamScheme = "static"
	// UpstreamScheme_Race marks the synthetic upstream standing for a race
	// group. It never dials: callers expand its Members instead.
	UpstreamScheme_Race UpstreamScheme = "race"
)

func ParseRawUpstream(raw *url.URL) (scheme UpstreamScheme, hostname string, port uint16, path string, err error) {
	var __port string
	var __path string
	switch scheme = UpstreamScheme(raw.Scheme); scheme {
	case upstreamScheme_TCP_UDP_Alias:
		scheme = UpstreamScheme_TCP_UDP
		fallthrough
	case UpstreamScheme_TCP, UpstreamScheme_UDP, UpstreamScheme_TCP_UDP:
		__port = raw.Port()
		if __port == "" {
			__port = "53"
		}
	case upstreamScheme_H3_Alias:
		scheme = UpstreamScheme_H3
		fallthrough
	case UpstreamScheme_HTTPS, UpstreamScheme_H3:
		__port = raw.Port()
		if __port == "" {
			__port = "443"
		}
		__path = raw.Path
		if __path == "" {
			__path = "/dns-query"
		}
	case UpstreamScheme_QUIC, UpstreamScheme_TLS:
		__port = raw.Port()
		if __port == "" {
			__port = "853"
		}
	case UpstreamScheme_Static:
		// static://entry_name - hostname is the entry name
		return scheme, raw.Hostname(), 0, "", nil
	default:
		return "", "", 0, "", fmt.Errorf("unexpected scheme: %v", raw.Scheme)
	}
	_port, err := strconv.ParseUint(__port, 10, 16)
	if err != nil {
		return "", "", 0, "", fmt.Errorf("failed to parse dns_upstream port: %v", err)
	}
	port = uint16(_port)
	hostname = raw.Hostname()
	return scheme, hostname, port, __path, nil
}

type Upstream struct {
	Scheme   UpstreamScheme
	Hostname string
	Port     uint16
	Path     string
	netutils.Ip46
	IsAsIs   bool
	Outbound consts.OutboundIndex // 0xFF = unspecified (use traffic routing)
	// Label names the upstream for metrics ("udp://1.1.1.1:53", "race:cn",
	// "asis"). Built once at construction so a per-query gauge update does not
	// allocate a string; Upstream doubles as a map key, and a string field keeps
	// it comparable.
	Label string
	// RaceGroup is non-nil only on the synthetic upstream standing for a race
	// group, and carries that group's members. It sits behind a pointer on
	// purpose: Upstream doubles as a forwarder-cache map key, so it must stay
	// comparable, and only dialable upstreams ever reach that cache.
	RaceGroup *RaceGroup
}

// RaceGroup carries the members of a race group.
type RaceGroup struct {
	Tag     string
	Members []*Upstream
}

func NewUpstream(ctx context.Context, upstream *url.URL, resolverNetwork string) (up *Upstream, err error) {
	scheme, hostname, port, path, err := ParseRawUpstream(upstream)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrFormat, err)
	}

	// Static scheme does not require DNS resolution
	if scheme == UpstreamScheme_Static {
		up = &Upstream{
			Scheme:   scheme,
			Hostname: hostname,
			Port:     port,
			Path:     path,
			Outbound: consts.OutboundLogicalAnd,
		}
		up.Label = up.String()
		return up, nil
	}

	ip46, err := netutils.ParseOrResolveIp46Context(ctx, hostname)
	if err != nil {
		return nil, common.Wrap(err, "failed to resolve dns_upstream %v", upstream.String())
	}
	if !ip46.IsValid() {
		return nil, common.Errf("dns_upstream %v has no record", upstream.String())
	}

	up = &Upstream{
		Scheme:   scheme,
		Hostname: hostname,
		Port:     port,
		Path:     path,
		Ip46:     ip46,
		Outbound: consts.OutboundLogicalAnd,
	}
	up.Label = up.String()
	return up, nil
}

func (u *Upstream) isUdpSupported() bool {
	return u.Scheme == UpstreamScheme_UDP || u.Scheme == UpstreamScheme_TCP_UDP || u.Scheme == UpstreamScheme_QUIC || u.Scheme == UpstreamScheme_H3
}

func (u *Upstream) isTcpSupported() bool {
	return u.Scheme == UpstreamScheme_TCP || u.Scheme == UpstreamScheme_TCP_UDP || u.Scheme == UpstreamScheme_HTTPS || u.Scheme == UpstreamScheme_TLS
}

func (u *Upstream) IsNetworkSupported(network *common.NetworkType) bool {
	if network.IpVersion == consts.IpVersionStr_6 && !u.Ip6.IsValid() {
		return false
	}
	if network.IpVersion == consts.IpVersionStr_4 && !u.Ip4.IsValid() {
		return false
	}
	if network.L4Proto == consts.L4ProtoStr_UDP && !u.isUdpSupported() {
		return false
	}
	if network.L4Proto == consts.L4ProtoStr_TCP && !u.isTcpSupported() {
		return false
	}
	return true
}

// IsRaceGroup reports whether u is the synthetic upstream standing for a race
// group. It is never dialed: callers expand Members instead.
func (u *Upstream) IsRaceGroup() bool {
	return u != nil && u.Scheme == UpstreamScheme_Race
}

func (u *Upstream) String() string {
	return string(u.Scheme) + "://" + net.JoinHostPort(u.Hostname, strconv.Itoa(int(u.Port))) + u.Path
}

type UpstreamResolver struct {
	Raw     *url.URL
	Network string
	// FinishInitCallback may be invoked again if err is not nil
	FinishInitCallback func(raw *url.URL, upstream *Upstream)
	mu                 sync.Mutex
	upstream           *Upstream
	init               uint32
}

// peekUpstream returns the resolved upstream if the daemon already dialed it
// once, without triggering a resolution. The explain endpoint uses it so that
// asking a question never sends a DNS query (GetUpstream would resolve a
// hostname upstream, blocking up to its timeout).
func (u *UpstreamResolver) peekUpstream() *Upstream {
	if atomic.LoadUint32(&u.init) != 1 {
		return nil
	}
	return u.upstream
}

func (u *UpstreamResolver) GetUpstream() (_ *Upstream, err error) {
	if atomic.LoadUint32(&u.init) == 1 {
		return u.upstream, nil
	}

	u.mu.Lock()
	defer u.mu.Unlock()

	if u.init == 1 {
		return u.upstream, nil
	}

	ctx, cancel := context.WithTimeout(context.TODO(), 10*time.Second)
	defer cancel()
	upstream, err := NewUpstream(ctx, u.Raw, u.Network)
	if err != nil {
		return nil, fmt.Errorf("failed to init dns upstream: %w", err)
	}
	u.upstream = upstream
	u.FinishInitCallback(u.Raw, u.upstream)

	atomic.StoreUint32(&u.init, 1)
	return u.upstream, nil
}
