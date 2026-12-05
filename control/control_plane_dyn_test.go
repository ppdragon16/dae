// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/daeuniverse/dae/config"
)

const dynTestConfig = `group {
  mix {
    filter: subtag(evo)
    policy: min_moving_avg(5s, 0.5)
  }
}
`

// TestApplyDynamicSectionsReusesParsedConfig pins the fingerprint cache: an
// unchanged config keeps the previously parsed sections instead of re-running
// the grammar parse, and any content edit makes the next call parse again.
func TestApplyDynamicSectionsReusesParsedConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.dae")
	if err := os.WriteFile(path, []byte(dynTestConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	c := &ControlPlane{cfgFile: path, config: &config.ConfigTrimmed{}}

	// Prime the live config so validateGroupStructure accepts the parse.
	groups, nodes, subs, _, err := c.reparseDynamicSections()
	if err != nil {
		t.Fatal(err)
	}
	c.config.Group, c.config.Node, c.config.Sub = groups, nodes, subs

	if err := c.applyDynamicSections(); err != nil {
		t.Fatal(err)
	}
	if !c.dynFPValid {
		t.Fatalf("fingerprint was not committed after a successful parse")
	}
	parsed := &c.config.Group[0]

	// Unchanged files: the parsed sections must be reused (same backing array).
	if err := c.applyDynamicSections(); err != nil {
		t.Fatal(err)
	}
	if &c.config.Group[0] != parsed {
		t.Fatalf("unchanged config was parsed again")
	}

	// A content edit invalidates the fingerprint and parses fresh sections.
	edited := dynTestConfig + "\n# operator edit\n"
	if err := os.WriteFile(path, []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := c.applyDynamicSections(); err != nil {
		t.Fatal(err)
	}
	if &c.config.Group[0] == parsed {
		t.Fatalf("edited config reused the stale parse")
	}
}
