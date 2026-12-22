package config

import "testing"

func TestPatchTproxyReuseportBounds(t *testing.T) {
	cfg := &Config{Global: Global{TproxyReuseport: TproxyReuseportMax}}
	if err := patchTproxyReuseport(cfg); err != nil {
		t.Fatalf("TproxyReuseport=%d rejected: %v", TproxyReuseportMax, err)
	}
	cfg.Global.TproxyReuseport = TproxyReuseportMax + 1
	if err := patchTproxyReuseport(cfg); err == nil {
		t.Fatalf("TproxyReuseport=%d accepted, want error", TproxyReuseportMax+1)
	}
}
