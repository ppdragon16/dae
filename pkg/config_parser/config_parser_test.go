/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package config_parser

import (
	"errors"
	"testing"
)

func TestParse(t *testing.T) {
	sections, err := Parse(`
# gugu
include {
    another.conf
}

global {
    # tproxy port to listen.
    tproxy_port: 12345

    # Node connectivity check url.
    check_url: 'https://connectivitycheck.gstatic.com/generate_204'

    # Now only support UDP and IP:Port.
    # Please make sure DNS traffic will go through and be forwarded by dae.
    dns_upstream: '1.1.1.1:53'

    # Now only support one interface.
    ingress_interface: docker0
}

# subscription will be resolved as nodes and merged into node pool below.
subscription {
    https://LINK
}

node {
    'ss://LINK'
    'ssr://LINK'
    'vmess://LINK'
    'vless://LINK'
    'trojan://LINK'
    'trojan-go://LINK'
    'socks5://LINK#name'
    'http://LINK#name'
    'https://LINK#name'
}

group {
    my_group {
        # Pass node links as input of lua script filter.
        # gugu
        filter: link(lua:filename.lua)

        # Randomly select a node from the group for every connection.
        policy: random
    }

    disney {
        # Pass node names as input of keyword/regex filter.
        filter: name(regex:'^.*hk.*$', keyword:'sg') && name(keyword:'disney')

        # Select the node with min average of the last 10 latencies from the group for every connection.
        policy: min_avg10
    }

    netflix {
        # Pass node names as input of keyword filter.
        filter: name(keyword:netflix)

        # Select the first node from the group for every connection.
        policy: fixed(0)
    }
}

routing {
    sip(192.168.0.0/24) && !sip(192.168.0.252/30) -> direct

    domain(geosite:category-ads) -> block
    domain(geosite:disney) -> disney
    domain(geosite:netflix) -> netflix
    ip(geoip:cn) -> direct
    domain(geosite:cn) -> direct
    fallback: my_group
}
`)
	if err != nil {
		t.Fatalf("\n%v", err)
	}
	for _, section := range sections {
		t.Logf("\n%v", section.String(false, false))
	}
}

// TestParseRejectsJSONListSyntax pins the guard around a grammar dead end: a value
// written as `['x']` used to recurse in the adaptive predictor until the goroutine
// stack overflowed (fatal, so the daemon died on a config it could not report). It
// must be a plain parse error instead, and annotations must keep parsing.
func TestParseRejectsJSONListSyntax(t *testing.T) {
	cases := []string{
		"dns {\n    static {\n        t.com {\n            a: ['1.1.1.1']\n        }\n    }\n}\n",
		`group {
    g {
        policy: fixed(0)
        udp_check_dns: ["1.1.1.1:53"]
        filter: subtag(x)
    }
}
`,
	}
	for _, in := range cases {
		if _, err := Parse(in); !errors.Is(err, ErrUnsupportedListSyntax) {
			t.Fatalf("want ErrUnsupportedListSyntax, got %v", err)
		}
	}

	// The supported comma-separated form, and an annotation bracket, still parse.
	ok := `group {
    g {
        policy: fixed(0)
        udp_check_dns: '1.1.1.1:53,8.8.8.8:53'
        filter: subtag(x) && name(n) [priority: '1', dns_cache_tag: 'hk']
    }
}
`
	if _, err := Parse(ok); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
}

// TestParseRejectsUnsupportedBooleanSyntax guards the pre-parse check: the
// grammar has no '|' token, and ANTLR used to recurse until a fatal goroutine
// stack overflow instead of reporting a syntax error.
func TestParseRejectsUnsupportedBooleanSyntax(t *testing.T) {
	for _, in := range []string{
		`group {
    filter: subtag(a) || subtag(b)
}`,
		`group {
    filter: (subtag(a) || subtag(b)) && !name(keyword: 'x')
}`,
	} {
		if _, err := Parse(in); err == nil {
			t.Fatalf("expected an error for %q", in)
		}
	}
}

// TestParseRejectsExpressionGrouping covers parentheses used for grouping
// rather than a function argument list; those are syntactically valid tokens
// but drive the parser into the same pathological recursion.
func TestParseRejectsExpressionGrouping(t *testing.T) {
	for _, in := range []string{
		`group {
    filter: (subtag(a) && !name(keyword: 'x'))
}`,
		`group {
    filter: (subtag(a)) 
}`,
	} {
		if _, err := Parse(in); err == nil {
			t.Fatalf("expected an error for %q", in)
		}
	}
}

func TestParseAcceptsMultiArgSubtag(t *testing.T) {
	in := `group {
    filter: subtag(ddo, btf) && !name(keyword: 'x(y)|z')
    filter: name(a) && !name(keyword: 'q')
    # comments may contain ( and || without tripping the pre-check
}`
	if _, err := Parse(in); err != nil {
		t.Fatalf("valid filter rejected: %v", err)
	}
}
