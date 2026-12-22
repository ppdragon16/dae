/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/dae/config"
	"github.com/daeuniverse/outbound/common/bandwidth"
	outboundtls "github.com/daeuniverse/outbound/transport/tls"
)

// transportOptionMask identifies which TLS/transport global fields a node's
// protocol implementation actually consumes. Unknown protocols conservatively
// receive every bit so they are rebuilt rather than left stale.
type transportOptionMask uint16

const (
	transportAllowInsecure transportOptionMask = 1 << iota
	transportTLSImplementation
	transportUtlsImitate
	transportTLSFragment
	transportBandwidthMaxTx
	transportBandwidthMaxRx
	transportBandwidthRTT
	transportUDPHopInterval

	transportAll = transportAllowInsecure | transportTLSImplementation |
		transportUtlsImitate | transportTLSFragment | transportBandwidthMaxTx |
		transportBandwidthMaxRx | transportBandwidthRTT | transportUDPHopInterval
)

func protocolTransportMask(protocol string) transportOptionMask {
	if protocol == "" {
		return transportAll
	}
	var mask transportOptionMask
	for _, part := range strings.Split(protocol, "->") {
		part = strings.ToLower(strings.TrimSpace(part))
		var partMask transportOptionMask
		switch part {
		case "hysteria2", "hy2":
			partMask = transportAllowInsecure | transportBandwidthMaxTx |
				transportBandwidthMaxRx | transportBandwidthRTT | transportUDPHopInterval
		case "tuic", "juicity":
			partMask = transportAllowInsecure | transportBandwidthMaxRx | transportBandwidthRTT
		case "masque", "anytls":
			partMask = transportAllowInsecure
		case "vmess", "vless", "trojan", "trojan-go", "shadowsocks", "ss", "ws", "wss", "https":
			partMask = transportAllowInsecure | transportTLSImplementation |
				transportUtlsImitate | transportTLSFragment
		case "http", "socks", "socks5", "shadowsocksr", "ssr":
			partMask = 0
		default:
			partMask = transportAll
		}
		mask |= partMask
	}
	return mask
}

// transportOptionKey captures only the ExtraOption fields relevant to this
// node's protocol. Two wrappers with the same key do not need a new underlying
// dialer when a global update changes fields irrelevant to that protocol.
func transportOptionKey(property *dialer.Property, option *dialer.GlobalOption) string {
	if property == nil || option == nil {
		return ""
	}
	mask := protocolTransportMask(property.Protocol)
	if mask == 0 {
		return ""
	}
	var b strings.Builder
	if mask&transportAllowInsecure != 0 {
		fmt.Fprintf(&b, "allow_insecure=%t;", option.AllowInsecure)
	}
	if mask&transportTLSImplementation != 0 {
		fmt.Fprintf(&b, "tls_implementation=%q;", option.TlsImplementation)
	}
	if mask&transportUtlsImitate != 0 {
		fmt.Fprintf(&b, "utls_imitate=%q;", option.UtlsImitate)
	}
	if mask&transportTLSFragment != 0 {
		fmt.Fprintf(&b, "tls_fragment=%t;", option.TlsFragment)
		if option.TlsFragment {
			fmt.Fprintf(&b, "tls_fragment_length=%q;tls_fragment_interval=%q;",
				option.TlsFragmentLength, option.TlsFragmentInterval)
		}
	}
	if mask&transportBandwidthMaxTx != 0 {
		fmt.Fprintf(&b, "bandwidth_max_tx=%q;", option.BandwidthMaxTx)
	}
	if mask&transportBandwidthMaxRx != 0 {
		fmt.Fprintf(&b, "bandwidth_max_rx=%q;", option.BandwidthMaxRx)
	}
	if mask&transportBandwidthRTT != 0 {
		fmt.Fprintf(&b, "bandwidth_rtt=%s;", option.BandwidthRTT)
	}
	if mask&transportUDPHopInterval != 0 {
		fmt.Fprintf(&b, "udphop_interval=%s;", option.UDPHopInterval)
	}
	return b.String()
}

// changedTransportOptions reports which global fields changed in a form that
// can be intersected with a protocol's capability mask.
func changedTransportOptions(old, new *config.Global) transportOptionMask {
	if old == nil || new == nil {
		return 0
	}
	var mask transportOptionMask
	if old.AllowInsecure != new.AllowInsecure {
		mask |= transportAllowInsecure
	}
	if old.TlsImplementation != new.TlsImplementation {
		mask |= transportTLSImplementation
	}
	if old.UtlsImitate != new.UtlsImitate {
		mask |= transportUtlsImitate
	}
	if old.TlsFragment != new.TlsFragment ||
		old.TlsFragmentLength != new.TlsFragmentLength ||
		old.TlsFragmentInterval != new.TlsFragmentInterval {
		mask |= transportTLSFragment
	}
	if old.BandwidthMaxTx != new.BandwidthMaxTx {
		mask |= transportBandwidthMaxTx
	}
	if old.BandwidthMaxRx != new.BandwidthMaxRx {
		mask |= transportBandwidthMaxRx
	}
	if old.BandwidthRTT != new.BandwidthRTT {
		mask |= transportBandwidthRTT
	}
	if old.UDPHopInterval != new.UDPHopInterval {
		mask |= transportUDPHopInterval
	}
	return mask
}

// validateTransportGlobals rejects transport defaults that cannot construct a
// client. It is called on the hot-update path before any old dialer or group is
// replaced; startup keeps its historical tolerant behavior.
func validateTransportGlobals(g *config.Global) error {
	if g.TlsFragment {
		for name, value := range map[string]string{
			"tls_fragment_length":   g.TlsFragmentLength,
			"tls_fragment_interval": g.TlsFragmentInterval,
		} {
			if err := validateFragmentRange(value); err != nil {
				return fmt.Errorf("invalid %s %q: %w", name, value, err)
			}
		}
	}
	for name, value := range map[string]string{
		"bandwidth_max_tx": g.BandwidthMaxTx,
		"bandwidth_max_rx": g.BandwidthMaxRx,
	} {
		if value == "" {
			continue
		}
		if _, err := bandwidth.Parse(value); err != nil {
			return fmt.Errorf("invalid %s %q: %w", name, value, err)
		}
	}
	if g.TlsImplementation == "utls" {
		if _, err := outboundtls.NameToUtlsClientHelloID(g.UtlsImitate); err != nil {
			return fmt.Errorf("invalid utls_imitate %q: %w", g.UtlsImitate, err)
		}
	}
	return nil
}

func validateFragmentRange(value string) error {
	parts := strings.Split(value, "-")
	if len(parts) != 2 {
		return fmt.Errorf("want min-max range")
	}
	for _, part := range parts {
		if _, err := strconv.ParseInt(part, 10, 64); err != nil {
			return err
		}
	}
	return nil
}
