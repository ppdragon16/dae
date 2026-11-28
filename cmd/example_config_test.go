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
	if conf.Global.ApiListen == "" || conf.Global.ApiToken == "" || conf.Global.ApiUIDir == "" {
		t.Fatalf("example should document the control API keys, got %+v", conf.Global)
	}
	// The dashboard needs a token to exist at all.
	if conf.Global.ApiToken == "" {
		t.Fatal("api_token must be non-empty in the example")
	}
}
