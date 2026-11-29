// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"path/filepath"
	"testing"

	"github.com/daeuniverse/dae/config"
)

// TestExampleNextConfigParses keeps example_next.dae honest: it is the file
// people copy, so a removed key left behind there (command_port, metrics_port)
// or a documented key that no longer exists would send them into a startup
// error. Parsing it here makes that a test failure instead.
func TestExampleNextConfigParses(t *testing.T) {
	path := filepath.Join("..", "example_next.dae")
	sections, _, err := config.NewMerger(path).Merge()
	if err != nil {
		t.Fatalf("example_next.dae does not merge: %v", err)
	}
	conf, err := config.New(sections)
	if err != nil {
		t.Fatalf("example_next.dae does not parse: %v", err)
	}
	if conf.Api.Listen == "" || conf.Api.Token == "" || conf.Api.UIDir == "" {
		t.Fatalf("example should document the control API keys, got %+v", conf.Api)
	}
	// The dashboard needs a token to exist at all.
	if conf.Api.Token == "" {
		t.Fatal("api.token must be non-empty in the example")
	}
	// The history keys must be documented too, otherwise nobody discovers them.
	if conf.Api.MetricsHistoryDir == "" || conf.Api.MetricsHistoryStep == 0 ||
		conf.Api.MetricsHistoryMaxSizeMB == 0 {
		t.Fatalf("example should document the metrics history keys, got %+v", conf.Api)
	}
}
