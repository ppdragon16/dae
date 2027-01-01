/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package outbound

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
)

const maxGroupDialerDepth = 16

// ErrViaDepthExceeded is returned when a dynamic via chain
// exceeds maxGroupDialerDepth hops at dial time (defense in depth against
// unexpected runtime cycles).
var ErrViaDepthExceeded = errors.New("via chain depth exceeded (possible cycle)")

type groupDialDepthKey struct{}

// GroupResolver resolves an outbound group name to its current live
// *DialerGroup. It must be safe for concurrent use.
type GroupResolver func(name string) *DialerGroup

// GroupDialer implements netproxy.Dialer by dynamically selecting a member
// dialer from a referenced outbound DialerGroup on every DialContext /
// ListenPacket call. Upstream groups own their member dialers' lifecycles, so
// Connect and Disconnect are intentional no-ops.
type GroupDialer struct {
	groupName string
	resolveFn GroupResolver
}

var _ netproxy.Dialer = (*GroupDialer)(nil)

// NewGroupDialer constructs a GroupDialer bound to groupName via resolver.
func NewGroupDialer(groupName string, resolver GroupResolver) *GroupDialer {
	return &GroupDialer{
		groupName: groupName,
		resolveFn: resolver,
	}
}

// GroupName returns the referenced upstream group name.
func (g *GroupDialer) GroupName() string {
	return g.groupName
}

func (g *GroupDialer) resolve() *DialerGroup {
	if g == nil || g.resolveFn == nil {
		return nil
	}
	return g.resolveFn(g.groupName)
}

// Alive reports whether the referenced group exists, is open, and has at least
// one locally alive dialer. It intentionally uses IsLocallyAlive to guarantee
// strict recursion depth 1 even if a cyclic resolver graph is constructed.
func (g *GroupDialer) Alive() bool {
	dg := g.resolve()
	if dg == nil || dg.IsClosed() {
		return false
	}
	for _, d := range dg.dialersSnapshot() {
		if d.IsLocallyAlive() {
			return true
		}
	}
	return false
}

// Connect is a no-op: the upstream group manages its members' connectivity.
func (g *GroupDialer) Connect() error { return nil }

// Disconnect is a no-op: closing a downstream landing dialer must never tear
// down shared upstream group dialers.
func (g *GroupDialer) Disconnect() error { return nil }

func enterGroupDialDepth(ctx context.Context) (context.Context, error) {
	depth, _ := ctx.Value(groupDialDepthKey{}).(int)
	if depth >= maxGroupDialerDepth {
		return nil, ErrViaDepthExceeded
	}
	return context.WithValue(ctx, groupDialDepthKey{}, depth+1), nil
}

func networkTypeForDial(network, address string) *common.NetworkType {
	switch network {
	case "tcp4":
		return common.NETWORK_TCP4
	case "tcp6":
		return common.NETWORK_TCP6
	case "udp4":
		return common.NETWORK_UDP4
	case "udp6":
		return common.NETWORK_UDP6
	}
	isUDP := strings.HasPrefix(network, "udp")
	if ap, err := netip.ParseAddrPort(address); err == nil {
		if a := ap.Addr(); a.Is6() && !a.Is4In6() {
			if isUDP {
				return common.NETWORK_UDP6
			}
			return common.NETWORK_TCP6
		}
	}
	if isUDP {
		return common.NETWORK_UDP4
	}
	return common.NETWORK_TCP4
}

func (g *GroupDialer) selectDialer(network, address string) (*dialer.Dialer, error) {
	dg := g.resolve()
	if dg == nil || dg.IsClosed() {
		return nil, fmt.Errorf("via group %q unavailable", g.groupName)
	}
	d, _, err := dg.SelectFallbackIpVersion(networkTypeForDial(network, address), false)
	if err != nil {
		return nil, fmt.Errorf("via group %q: %w", g.groupName, err)
	}
	return d, nil
}

func (g *GroupDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	nextCtx, err := enterGroupDialDepth(ctx)
	if err != nil {
		return nil, err
	}
	d, err := g.selectDialer(network, address)
	if err != nil {
		return nil, err
	}
	conn, err := d.DialContext(nextCtx, network, address)
	if err != nil && nextCtx.Err() == nil && !errors.Is(err, ErrViaDepthExceeded) && d.NeedAliveState() {
		d.NotifyCheck()
	}
	return conn, err
}

func (g *GroupDialer) ListenPacket(ctx context.Context, address string) (net.PacketConn, error) {
	nextCtx, err := enterGroupDialDepth(ctx)
	if err != nil {
		return nil, err
	}
	d, err := g.selectDialer("udp", address)
	if err != nil {
		return nil, err
	}
	pc, err := d.ListenPacket(nextCtx, address)
	if err != nil && nextCtx.Err() == nil && !errors.Is(err, ErrViaDepthExceeded) && d.NeedAliveState() {
		d.NotifyCheck()
	}
	return pc, err
}
