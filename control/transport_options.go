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
	outboundcommon "github.com/daeuniverse/outbound/common"
	"github.com/daeuniverse/outbound/common/bandwidth"
	"github.com/daeuniverse/outbound/common/ech"
	"github.com/daeuniverse/outbound/common/tlscert"
	D "github.com/daeuniverse/outbound/dialer"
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
	transportECHDNS
	transportCAPath

	transportAll = transportAllowInsecure | transportTLSImplementation |
		transportUtlsImitate | transportTLSFragment | transportBandwidthMaxTx |
		transportBandwidthMaxRx | transportBandwidthRTT | transportUDPHopInterval |
		transportECHDNS | transportCAPath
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
				transportBandwidthMaxRx | transportBandwidthRTT | transportUDPHopInterval |
				transportECHDNS | transportCAPath
		case "tuic", "juicity":
			partMask = transportAllowInsecure | transportBandwidthMaxRx |
				transportBandwidthRTT | transportECHDNS | transportCAPath
		case "masque":
			partMask = transportAllowInsecure | transportECHDNS | transportCAPath
		case "shadowtls", "shadow-tls", "snell":
			partMask = transportAllowInsecure | transportUtlsImitate | transportTLSFragment | transportCAPath
		case "anytls", "vmess", "vless", "trojan", "trojan-go", "shadowsocks", "ss", "ws", "wss", "https":
			partMask = transportAllowInsecure | transportTLSImplementation |
				transportUtlsImitate | transportTLSFragment | transportECHDNS | transportCAPath
		case "http", "socks", "socks5", "shadowsocksr", "ssr", "smux", "h2mux", "yamux", "wireguard", "wg", "awg", "amneziawg":
			partMask = 0
		default:
			partMask = transportAll
		}
		mask |= partMask
	}
	return mask
}

func linkEnablesTLSFragment(link string) bool {
	if link == "" {
		return false
	}
	_, linklike := outboundcommon.GetTagFromLinkLikePlaintext(link)
	for _, hop := range strings.Split(linklike, "->") {
		hop = strings.TrimSpace(hop)
		if raw, canon, hasCanon := strings.Cut(hop, "|"); hasCanon {
			hop = raw
			if strings.Contains(";"+canon+";", ";tls_fragment=true;") {
				return true
			}
		}
		if o, err := D.ParseNodeOverridesFromLink(hop); err == nil && o.TlsFragment != nil && *o.TlsFragment {
			return true
		}
	}
	return false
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
		if option.TlsFragment || linkEnablesTLSFragment(property.Link) {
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
	if mask&transportECHDNS != 0 {
		fmt.Fprintf(&b, "ech_dns=%q;", option.ECHDNS)
	}
	if mask&transportCAPath != 0 {
		fmt.Fprintf(&b, "ca_path=%q;", option.TLS.CAPath)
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
	if old.EchDns != new.EchDns {
		mask |= transportECHDNS
	}
	if old.CaPath != new.CaPath {
		mask |= transportCAPath
	}
	return mask
}

// ValidateTransportGlobals rejects transport defaults that cannot construct a
// client. It is shared between `dae validate` and the hot-update path.
func ValidateTransportGlobals(g *config.Global) error {
	if g.TlsFragment || g.TlsFragmentLength != "" {
		if err := validateFragmentRange(g.TlsFragmentLength); err != nil {
			return fmt.Errorf("invalid tls_fragment_length %q: %w", g.TlsFragmentLength, err)
		}
	}
	if g.TlsFragment || g.TlsFragmentInterval != "" {
		if err := validateFragmentRange(g.TlsFragmentInterval); err != nil {
			return fmt.Errorf("invalid tls_fragment_interval %q: %w", g.TlsFragmentInterval, err)
		}
	}
	if g.BandwidthMaxTx != "" {
		if _, err := bandwidth.Parse(g.BandwidthMaxTx); err != nil {
			return fmt.Errorf("invalid bandwidth_max_tx %q: %w", g.BandwidthMaxTx, err)
		}
	}
	if g.BandwidthMaxRx != "" {
		if _, err := bandwidth.Parse(g.BandwidthMaxRx); err != nil {
			return fmt.Errorf("invalid bandwidth_max_rx %q: %w", g.BandwidthMaxRx, err)
		}
	}
	if g.EchDns != "" {
		if err := ech.ValidateDNS(g.EchDns); err != nil {
			return fmt.Errorf("invalid ech_dns %q: %w", g.EchDns, err)
		}
	}
	if g.CaPath != "" {
		if err := tlscert.ValidateCAFile(g.CaPath); err != nil {
			return fmt.Errorf("invalid ca_path %q: %w", g.CaPath, err)
		}
	}
	switch g.TlsImplementation {
	case "", "tls":
		// ShadowTLS and REALITY consume utls_imitate even under default tls_implementation.
		if g.UtlsImitate != "" {
			if _, err := outboundtls.NameToUtlsClientHelloID(g.UtlsImitate); err != nil {
				return fmt.Errorf("invalid utls_imitate %q: %w", g.UtlsImitate, err)
			}
		}
	case "utls":
		if _, err := outboundtls.NameToUtlsClientHelloID(g.UtlsImitate); err != nil {
			return fmt.Errorf("invalid utls_imitate %q: %w", g.UtlsImitate, err)
		}
	default:
		return fmt.Errorf("invalid tls_implementation %q: want \"tls\" or \"utls\"", g.TlsImplementation)
	}
	return nil
}

func validateFragmentRange(value string) error {
	parts := strings.Split(value, "-")
	if len(parts) != 2 {
		return fmt.Errorf("want min-max range")
	}
	minVal, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return err
	}
	maxVal, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil {
		return err
	}
	if minVal < 0 || maxVal < minVal {
		return fmt.Errorf("want 0 <= min <= max")
	}
	return nil
}
