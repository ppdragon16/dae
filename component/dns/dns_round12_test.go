// SPDX-License-Identifier: AGPL-3.0-only

package dns

import (
	"errors"
	"testing"

	"github.com/daeuniverse/dae/config"
)

func TestRaceGroupDuplicateTagWithPlainUpstreamRejected(t *testing.T) {
	cfg := &config.Dns{
		Upstream: []config.KeyableString{
			"dup_tag:udp://1.1.1.1:53",
			"dup_tag:race(udp://1.1.1.1:53,udp://8.8.8.8:53)",
		},
		Routing: config.DnsRouting{
			Request:  config.DnsRequestRouting{Fallback: "asis"},
			Response: config.DnsResponseRouting{Fallback: "accept"},
		},
	}

	_, err := New(cfg, &NewOption{
		UpstreamReadyCallback: func(*Upstream) {},
	}, nil)
	if err == nil {
		t.Fatalf("expected duplicate tag error when multi-member race group collides with plain upstream")
	}
	if !errors.Is(err, ErrBadUpstreamFormat) {
		t.Fatalf("got error %v, want errors.Is(_, ErrBadUpstreamFormat)", err)
	}
}
