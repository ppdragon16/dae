/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package sniffing

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"golang.org/x/net/http/httpguts"
)

var (
	Error            = fmt.Errorf("sniffing error")
	ErrNotApplicable = fmt.Errorf("%w: not applicable", Error)
	ErrNeedMore      = fmt.Errorf("%w: need more", Error)
	ErrNotFound      = fmt.Errorf("%w: not found", Error)
	// ErrEncryptedClientHello reports a real ECH ClientHello: the outer SNI is
	// a public name and the real destination only exists inside the encrypted
	// inner ClientHello, so no domain can be sniffed.
	ErrEncryptedClientHello = fmt.Errorf("%w: encrypted client hello", Error)
)

func IsSniffingError(err error) bool {
	return errors.Is(err, Error)
}

// NormalizeDomain turns a sniffed TLS SNI or HTTP Host into the domain a
// routing rule matches, or "" when the authority is malformed. The value comes
// from the peer and decides routing, so anything the host-header grammar
// cannot express is rejected rather than trimmed into something that looks
// valid: a Host of "evil.example\r\nX-Forwarded-Host: internal" must not
// become a rule lookup for a domain the peer never named.
func NormalizeDomain(host string) string {
	// Trim only real whitespace: \r, \n and the other control bytes have to
	// survive to be rejected by the host-header check below.
	host = strings.Trim(host, " \t")
	if !httpguts.ValidHostHeader(host) {
		return ""
	}
	host = strings.ToLower(host)
	if strings.ContainsAny(host, "[]:") {
		domain, port, err := net.SplitHostPort(host)
		if err == nil {
			if port != "" {
				if _, err := strconv.ParseUint(port, 10, 16); err != nil {
					return ""
				}
			}
			if !strings.HasPrefix(host, "[") {
				return strings.TrimSuffix(domain, ".")
			}
		} else if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
			// Sniffed domain may be like `[2606:4700:20::681a:d1f]`.
			domain = host[1 : len(host)-1]
		} else {
			domain = host
		}
		// Anything with a colon that is not a bracketed IPv6 literal is not a
		// name a rule can match.
		if ip, err := netip.ParseAddr(domain); err == nil && ip.Is6() {
			return domain
		}
		return ""
	}
	return strings.TrimSuffix(host, ".")
}
