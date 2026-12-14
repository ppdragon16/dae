package control

import (
	"os"
	"testing"
	"time"

	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/dae/config"
)

func TestGlobalCheckOptionsProviderReadsRuntime(t *testing.T) {
	store := &runtimeConfigStore{}
	store.store(&globalRuntime{checkOptions: dialer.CheckOptions{
		UdpCheckDns:    []string{"1.1.1.1:53"},
		CheckInterval:  30 * time.Second,
		CheckTolerance: 2 * time.Second,
	}})
	p := &globalCheckOptionsProvider{store: store}
	got := p.CheckOptions()
	if len(got.UdpCheckDns) != 1 || got.UdpCheckDns[0] != "1.1.1.1:53" ||
		got.CheckInterval != 30*time.Second || got.CheckTolerance != 2*time.Second {
		t.Fatalf("provider options = %+v", got)
	}
	store.store(&globalRuntime{checkOptions: dialer.CheckOptions{
		UdpCheckDns:    []string{"8.8.8.8:53"},
		CheckInterval:  time.Hour,
		CheckTolerance: 5 * time.Second,
	}})
	got = p.CheckOptions()
	if len(got.UdpCheckDns) != 1 || got.UdpCheckDns[0] != "8.8.8.8:53" ||
		got.CheckInterval != time.Hour || got.CheckTolerance != 5*time.Second {
		t.Fatalf("provider did not see runtime update: %+v", got)
	}
	if p.CheckOptionsKey() != "global" {
		t.Fatalf("base provider key = %q", p.CheckOptionsKey())
	}
}

func TestGroupCheckOptionsProviderOverridesBase(t *testing.T) {
	store := &runtimeConfigStore{}
	store.store(&globalRuntime{checkOptions: dialer.CheckOptions{
		UdpCheckDns:    []string{"1.1.1.1:53"},
		CheckInterval:  30 * time.Second,
		CheckTolerance: 2 * time.Second,
	}})
	base := &globalCheckOptionsProvider{store: store}
	group := config.Group{Name: "g", CheckInterval: 45 * time.Second}
	p, changed := newGroupCheckOptionsProvider(group, base)
	if !changed {
		t.Fatal("group override not detected")
	}
	if p.CheckOptionsKey() == base.CheckOptionsKey() {
		t.Fatal("override provider key equals base key")
	}
	got := p.CheckOptions()
	if len(got.UdpCheckDns) != 1 || got.UdpCheckDns[0] != "1.1.1.1:53" ||
		got.CheckInterval != 45*time.Second || got.CheckTolerance != 2*time.Second {
		t.Fatalf("merged options = %+v", got)
	}
	// Non-overridden fields follow the runtime provider.
	store.store(&globalRuntime{checkOptions: dialer.CheckOptions{
		UdpCheckDns:    []string{"8.8.8.8:53"},
		CheckInterval:  time.Hour,
		CheckTolerance: 5 * time.Second,
	}})
	got = p.CheckOptions()
	if len(got.UdpCheckDns) != 1 || got.UdpCheckDns[0] != "8.8.8.8:53" ||
		got.CheckInterval != 45*time.Second || got.CheckTolerance != 5*time.Second {
		t.Fatalf("merged options after global change = %+v", got)
	}
	if same, changed := newGroupCheckOptionsProvider(config.Group{Name: "same"}, base); changed || same != base {
		t.Fatal("group without override should keep the base provider")
	}
}

func TestUpdateGlobalCheckOptionsUpdatesRuntime(t *testing.T) {
	c, path := newGlobalTestPlane(t, `global {
  check_interval: 30s
}`)
	provider := &globalCheckOptionsProvider{store: c.runtimeStore}
	if err := os.WriteFile(path, []byte(`global {
  check_interval: 45s
  check_tolerance: 3s
  udp_check_dns: '1.1.1.1:53'
}`), 0o640); err != nil {
		t.Fatal(err)
	}
	newGlobal, err := c.UpdateGlobal()
	if err != nil {
		t.Fatal(err)
	}
	if newGlobal.CheckInterval != 45*time.Second || newGlobal.CheckTolerance != 3*time.Second {
		t.Fatalf("returned global = %+v", newGlobal)
	}
	got := provider.CheckOptions()
	if got.CheckInterval != 45*time.Second || got.CheckTolerance != 3*time.Second ||
		len(got.UdpCheckDns) != 1 || got.UdpCheckDns[0] != "1.1.1.1:53" {
		t.Fatalf("runtime provider did not see check update: %+v", got)
	}
}

var _ dialer.CheckOptionsProvider = (*globalCheckOptionsProvider)(nil)
