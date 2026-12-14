package control

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/daeuniverse/dae/common/consts"
)

func writeGlobalTestConfig(t *testing.T, text string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.dae")
	if err := os.WriteFile(path, []byte(text), 0o640); err != nil {
		t.Fatal(err)
	}
	return path
}

func newGlobalTestPlane(t *testing.T, text string) (*ControlPlane, string) {
	t.Helper()
	path := writeGlobalTestConfig(t, text)
	c := &ControlPlane{cfgFile: path}
	g, err := c.reparseGlobalSection()
	if err != nil {
		t.Fatal(err)
	}
	c.globalConfig = *g
	runtimeSnapshot, err := newGlobalRuntime(g)
	if err != nil {
		t.Fatal(err)
	}
	c.runtimeStore = &runtimeConfigStore{}
	c.runtimeStore.store(runtimeSnapshot)
	return c, path
}

func TestUpdateGlobalHotFields(t *testing.T) {
	c, path := newGlobalTestPlane(t, `global {
  log_level: info
}`)
	c.subscriptionIntervalChanged = make(chan struct{}, 1)
	// Keep pprof/API effects out of this test; just verify the hot fields.
	if err := os.WriteFile(path, []byte(`global {
  log_level: debug
  dial_target_override: false
  reroute_mode: force
  sniffing_timeout: 50ms
  sniff_verify_mode: none
  udp_sniff_ports: '8443'
  pprof_port: 9999
  no_connectivity_behavior: direct
  no_connectivity_try_sniff: false
  subscription_auto_update_interval: 5m
}`), 0o640); err != nil {
		t.Fatal(err)
	}
	g, err := c.UpdateGlobal()
	if err != nil {
		t.Fatal(err)
	}
	if g.LogLevel != "debug" || g.PprofPort != 9999 {
		t.Fatalf("returned global: log_level=%q pprof_port=%d", g.LogLevel, g.PprofPort)
	}
	got := c.runtimeConfig()
	if got.dialTargetOverride || got.rerouteMode != consts.RerouteMode_Force ||
		got.sniffingTimeout != 50*time.Millisecond {
		t.Fatalf("runtime snapshot not updated: %+v", got)
	}
	if got.sniffVerifyMode != consts.SniffVerifyMode_None || len(got.udpSniffPorts) != 1 || got.udpSniffPorts[0] != 8443 {
		t.Fatalf("runtime snapshot ports/sniff: %+v", got)
	}
	if got.noConnectivityOutbound != consts.OutboundDirect || got.noConnectivityTrySniff {
		t.Fatalf("runtime snapshot no-connectivity: %+v", got)
	}
	if got.subscriptionAutoUpdateInterval != 5*time.Minute {
		t.Fatalf("runtime snapshot auto-update interval: %v", got.subscriptionAutoUpdateInterval)
	}
	select {
	case <-c.subscriptionIntervalChanged:
	default:
		t.Fatal("interval change did not signal the auto-update timer")
	}
}

func TestUpdateGlobalRejectsUnsupportedField(t *testing.T) {
	c, path := newGlobalTestPlane(t, `global {
  log_level: info
}`)
	before := c.runtimeConfig()
	if err := os.WriteFile(path, []byte(`global {
  log_level: debug
  tproxy_port: 23456
}`), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := c.UpdateGlobal(); err == nil || !strings.Contains(err.Error(), "tproxy_port") {
		t.Fatalf("err = %v, want unsupported tproxy_port error", err)
	}
	if c.runtimeConfig() != before {
		t.Fatal("rejected update changed runtime snapshot")
	}
	if c.globalConfig.LogLevel != "info" {
		t.Fatalf("rejected update changed stored global: %+v", c.globalConfig.LogLevel)
	}
}

func TestUpdateGlobalTrafficLoggerToggle(t *testing.T) {
	oldDir := LogFileDir
	LogFileDir = t.TempDir()
	defer func() { LogFileDir = oldDir }()

	c, path := newGlobalTestPlane(t, `global {
  log_level: info
}`)
	if err := os.WriteFile(path, []byte(`global {
  log_level: info
  enable_traffic_log: true
}`), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := c.UpdateGlobal(); err != nil {
		t.Fatal(err)
	}
	if c.trafficLogger.Load() == nil {
		t.Fatal("traffic logger was not enabled")
	}
	if err := os.WriteFile(path, []byte(`global {
  log_level: info
  enable_traffic_log: false
}`), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := c.UpdateGlobal(); err != nil {
		t.Fatal(err)
	}
	if c.trafficLogger.Load() != nil {
		t.Fatal("traffic logger was not disabled")
	}
}

func TestParseGlobalDefaults(t *testing.T) {
	// Guard the helper used by reparseGlobalSection: defaults and patches must
	// match a full config load.
	c, _ := newGlobalTestPlane(t, `global {}`)
	if c.globalConfig.CheckInterval <= 0 {
		t.Fatalf("default check_interval not applied: %v", c.globalConfig.CheckInterval)
	}
}

func TestUpdateGlobalRejectsInvalidHotValues(t *testing.T) {
	cases := []struct {
		name string
		body string
		want string
	}{
		{"reroute", "reroute_mode: bogus", "reroute_mode"},
		{"sniff", "sniff_verify_mode: bogus", "sniff_verify_mode"},
		{"log", "log_level: not-a-level", "log_level"},
		{"exit", "unexpected_exit_behavior: bogus", "unexpected_exit_behavior"},
		{"no_connectivity", "no_connectivity_behavior: bogus", "no_connectivity_behavior"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, path := newGlobalTestPlane(t, "global {\n  log_level: info\n}")
			before := c.runtimeConfig()
			if err := os.WriteFile(path, []byte("global {\n  "+tc.body+"\n}"), 0o640); err != nil {
				t.Fatal(err)
			}
			if _, err := c.UpdateGlobal(); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want error mentioning %q", err, tc.want)
			}
			if c.runtimeConfig() != before {
				t.Fatal("invalid update changed runtime snapshot")
			}
		})
	}
}
