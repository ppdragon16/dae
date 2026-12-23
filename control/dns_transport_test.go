// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"net/netip"
	"testing"
)

func TestDoHTransportEnablesHTTP2AndSessionCache(t *testing.T) {
	tr := getHttpRoundTripper("dns.quad9.net", nil, netip.MustParseAddrPort("9.9.9.9:443"))
	if !tr.ForceAttemptHTTP2 {
		t.Fatal("DoH transport must enable HTTP/2")
	}
	if tr.TLSClientConfig == nil || tr.TLSClientConfig.ClientSessionCache == nil {
		t.Fatal("DoH transport must configure a TLS client session cache")
	}
}

func TestDoQTLSSessionCacheConfigured(t *testing.T) {
	if doqTLSClientSessionCache == nil {
		t.Fatal("DoQ TLS client session cache was not initialized")
	}
}
