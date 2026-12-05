/*
 * SPDX-License-Identifier: AGPL-3.0-only
 */

package sniffing

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// TestSniffHTTPAuthority pins the authority grammar a sniffed Host must obey
// before it becomes a routing key. (Port of dae_next 272dbf83.)
//
// The sniffed value comes from the peer and decides which routing rule matches,
// so a malformed authority must be rejected instead of trimmed into something
// that looks valid: "evil.example\r\nX-Forwarded-Host: internal" used to be
// TrimSpace'd down to a domain the peer never named.
func TestSniffHTTPAuthority(t *testing.T) {
	for _, tc := range []struct{ authority, domain string }{
		{"api.EXAMPLE.:443", "api.example"},
		{"[2001:db8::1]", "2001:db8::1"},
		{"[2001:db8::1]:8080", "2001:db8::1"},
		{"api.example :443", ""},
		{"api.example:port", ""},
		{"[api.example]", ""},
		{"api.example/path", ""},
	} {
		s := NewStreamSniffer(strings.NewReader("GET / HTTP/1.1\r\nHost: "+tc.authority+"\r\n\r\n"), time.Second)
		host, err := s.SniffTcp()
		s.Close()
		if host != tc.domain || tc.domain != "" && err != nil || tc.domain == "" && !errors.Is(err, ErrNotFound) {
			t.Errorf("Host %q: got (%q, %v), want %q", tc.authority, host, err, tc.domain)
		}
	}
}

// TestNormalizeDomain shapes covers the helper directly, including the cases
// that only differ in normalization.
func TestNormalizeDomainShapes(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"API.Example.", "api.example"},
		{"api.example:443", "api.example"},
		{"[2001:db8::1]", "2001:db8::1"},
		{"[2001:db8::1]:443", "2001:db8::1"},
		// A bare IPv6 literal is not a legal Host header but clients do send
		// it; it parses as an address and is kept, matching the upstream fix.
		{"2001:db8::1", "2001:db8::1"},
		{"[2001:db8::1", ""},
		{"evil.example\rX: y", ""},
		{"api.example:99999", ""},
		{"", ""},
		{"  api.example\t", "api.example"},
	} {
		if got := NormalizeDomain(tc.in); got != tc.want {
			t.Errorf("NormalizeDomain(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
