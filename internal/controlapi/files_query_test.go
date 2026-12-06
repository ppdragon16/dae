/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package controlapi

import (
	"testing"
)

// TestLineMatcherArrowQuery pins why the log panel queries "->" rather than
// "<->": a fallback dial line reads `src <-(fallback)-> dst`, which does not
// contain the contiguous "<->", so the narrower query would drop every fallback
// connection on the server side -- exactly the report that only DNS rows showed
// up in the panel.
func TestLineMatcherArrowQuery(t *testing.T) {
	const (
		dialLine = `time="Dec 06 22:04:59" level=info msg="[TCP4] 10.0.0.3:32028 <-> example.com:443" network=tcp4 ip="1.2.3.4:443" dialer="hk"`
		fbLine   = `time="Dec 06 22:04:59" level=info msg="[TCP4] 10.0.0.3:32028 <-(fallback)-> example.com:443" network=tcp4 ip="1.2.3.4:443" originalOutbound=us fallbackDialer="hk"`
		dnsLine  = `time="Dec 06 22:04:59" level=info msg="[DNS] 10.0.0.3:53 <-> 1.1.1.1:53 (192.168.1.1:53)" network=udp4 qname=example.com. dialer="direct"`
	)
	for _, tt := range []struct {
		query string
		line  string
		want  bool
	}{
		{"->", dialLine, true},
		{"->", fbLine, true},
		{"->", dnsLine, true},
		{"->", `time="Dec 06 22:04:59" level=info msg="Outbound <us> is alive"`, false},
		{"<->", dialLine, true},
		{"<->", dnsLine, true},
		{"<->", fbLine, false}, // the old query filter dropped it
	} {
		matcher, err := NewLineMatcher(LogFilter{Query: tt.query})
		if err != nil {
			t.Fatalf("NewLineMatcher(%q): %v", tt.query, err)
		}
		if got := matcher.Match([]byte(tt.line)); got != tt.want {
			t.Fatalf("query %q on %q = %v, want %v", tt.query, tt.line, got, tt.want)
		}
	}
}
