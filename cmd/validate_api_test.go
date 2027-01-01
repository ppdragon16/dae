// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"strings"
	"testing"

	"github.com/daeuniverse/dae/config"
)

// TestValidateApiConfig pins the two api-section mistakes that used to pass
// `dae validate` while silently doing nothing: a listen with no token (the server
// refuses to start) and a history directory with a non-positive step (the recorder
// never samples).
func TestValidateApiConfig(t *testing.T) {
	cases := []struct {
		name string
		api  config.Api
		want string
	}{
		{"no api section at all", config.Api{}, ""},
		{"listen without token", config.Api{Listen: "127.0.0.1:1112"}, "requires api.token"},
		{"listen with token", config.Api{Listen: "127.0.0.1:1112", Token: "x"}, ""},
		{"history without dir", config.Api{MetricsHistoryStep: 0}, ""},
		{"history dir with zero step", config.Api{MetricsHistoryDir: "/tmp/mh", MetricsHistoryStep: 0}, "positive api.metrics_history_step"},
		{"history dir with negative step", config.Api{MetricsHistoryDir: "/tmp/mh", MetricsHistoryStep: -1}, "positive api.metrics_history_step"},
		{"history dir with step", config.Api{MetricsHistoryDir: "/tmp/mh", MetricsHistoryStep: 30e9}, ""},
	}
	for _, c := range cases {
		err := validateApiConfig(&config.Config{Api: c.api})
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%s: unexpected error %v", c.name, err)
		case c.want != "" && err == nil:
			t.Errorf("%s: expected an error containing %q", c.name, c.want)
		case c.want != "" && !strings.Contains(err.Error(), c.want):
			t.Errorf("%s: error %q does not mention %q", c.name, err, c.want)
		}
	}
}

func TestValidateConfigRejectsInvalidDnsAndApi(t *testing.T) {
	badTtl := &config.Config{
		Dns: config.Dns{FixedDomainTtl: []config.KeyableString{`"example.com: bad"`}},
	}
	if err := validateConfig(badTtl); err == nil {
		t.Fatal("validateConfig accepted invalid fixed_domain_ttl")
	}
	badNoOpt := &config.Config{
		Dns: config.Dns{NoOptimisticCache: []string{"unknown_matcher:example.com"}},
	}
	if err := validateConfig(badNoOpt); err == nil {
		t.Fatal("validateConfig accepted invalid no_optimistic_cache")
	}
	badApi := &config.Config{
		Api: config.Api{Listen: "127.0.0.1:1112"},
	}
	if err := validateConfig(badApi); err == nil {
		t.Fatal("validateConfig accepted api.listen without api.token")
	}
}

func TestValidateConfigRejectsBadGroupDAGAndTransportGlobals(t *testing.T) {
	badDAG := &config.Config{
		Group: []config.Group{
			{Name: "a", Via: "b"},
			{Name: "b", Via: "a"},
		},
	}
	if err := validateConfig(badDAG); err == nil {
		t.Fatal("expected validateConfig to reject cyclic via group DAG")
	}
	badFrag := &config.Config{
		Global: config.Global{TlsFragment: false, TlsFragmentLength: "invalid"},
	}
	if err := validateConfig(badFrag); err == nil {
		t.Fatal("expected validateConfig to reject invalid tls_fragment_length even when tls_fragment=false")
	}
}
