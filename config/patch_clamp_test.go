package config

import (
	"testing"
	"time"

	"github.com/daeuniverse/dae/pkg/config_parser"
)

func TestPatchCheckIntervalClampsToFloor(t *testing.T) {
	p := &Config{}
	p.Global.CheckInterval = 500 * time.Millisecond
	p.Group = []Group{{Name: "g1", CheckInterval: 0}, {Name: "g2", CheckInterval: time.Second}}
	if err := patchCheckInterval(p); err != nil {
		t.Fatalf("patch: %v", err)
	}
	if p.Global.CheckInterval != 2*time.Second {
		t.Fatalf("global = %v, want clamped to 2s", p.Global.CheckInterval)
	}
	for _, g := range p.Group {
		if g.CheckInterval != 0 && g.CheckInterval != 2*time.Second {
			t.Fatalf("group %q = %v, want clamped to 2s or inherited 0", g.Name, g.CheckInterval)
		}
	}
}

func TestPatchCheckIntervalRejectsNonPositive(t *testing.T) {
	p := &Config{}
	p.Global.CheckInterval = 0
	if err := patchCheckInterval(p); err == nil {
		t.Fatal("zero global check_interval must be rejected")
	}
}

func TestMultiFunctionFallbackReturnsErrorWithoutPanic(t *testing.T) {
	// Multi-function routing.fallback must return a validation error from
	// ApplyMustOutboundRewrite / config.New rather than panicking the daemon.
	raw := `
global {}
routing {
    fallback: proxy(a) && direct(b)
}
`
	sections, err := config_parser.Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if _, err := New(sections); err == nil {
		t.Fatal("config.New succeeded on multi-function routing.fallback, want error")
	}

	r := &Routing{
		Fallback: []*config_parser.Function{{Name: "a"}, {Name: "b"}},
	}
	if err := ApplyMustOutboundRewrite(r); err == nil {
		t.Fatal("ApplyMustOutboundRewrite succeeded on multi-function fallback, want error")
	}
}
