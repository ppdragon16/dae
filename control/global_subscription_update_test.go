package control

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/daeuniverse/dae/config"
)

func TestUpdateGlobalWithSubscriptionsCombined(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "nodes.sub"), []byte("socks5://127.0.0.1:1081#node1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgFile := filepath.Join(dir, "config.dae")
	if err := os.WriteFile(cfgFile, []byte(`global {
  log_level: info
}
routing {}
subscription {
  test: 'file://nodes.sub'
}
group {
  mix {
    filter: subtag(test)
    policy: min_moving_avg(5s, 0.5)
  }
}
`), 0o600); err != nil {
		t.Fatal(err)
	}
	conf := mustReadControlConfig(t, cfgFile)
	links := map[string][]string{"test": {"socks5://127.0.0.1:1081#node1"}}
	groupText := `group {
  mix {
    filter: subtag(test)
    policy: min_moving_avg(5s, 0.5)
  }
}`
	f := newTopoFixture(t, groupText, links)
	c := f.c
	c.cfgFile = cfgFile
	c.subscriptionDir = dir
	c.config = conf.Trim()
	c.globalConfig = conf.Global
	runtimeSnapshot, err := newGlobalRuntime(&conf.Global)
	if err != nil {
		t.Fatal(err)
	}
	c.runtimeStore.store(runtimeSnapshot)

	newGlobal := conf.Global
	newGlobal.LogLevel = "debug"
	newGlobal.AllowInsecure = true
	if _, err := c.UpdateGlobalWithSubscriptions(&newGlobal); err != nil {
		t.Fatal(err)
	}
	if c.globalConfig.LogLevel != "debug" || c.globalConfig.AllowInsecure != true {
		t.Fatalf("global not committed: log_level=%q allow_insecure=%v",
			c.globalConfig.LogLevel, c.globalConfig.AllowInsecure)
	}
	if c.config.Global == nil || !c.config.Global.AllowInsecure || c.config.Global.TlsImplementation != newGlobal.TlsImplementation {
		t.Fatalf("static global snapshot not committed: %+v", c.config.Global)
	}
}

func mustReadControlConfig(t *testing.T, path string) *config.Config {
	t.Helper()
	m := config.NewMerger(path)
	sections, _, err := m.Merge()
	if err != nil {
		t.Fatal(err)
	}
	conf, err := config.New(sections)
	if err != nil {
		t.Fatal(err)
	}
	return conf
}
