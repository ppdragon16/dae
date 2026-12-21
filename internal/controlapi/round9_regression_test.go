package controlapi

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/daeuniverse/dae/pkg/config_parser"
)

func TestPatchPriorityQuotesConditionalSpecOverBareNumber(t *testing.T) {
	cfg := `group {
    proxy {
        filter: subtag(my_sub) [priority: 5]
        policy: min_moving_avg
    }
}
`
	patched, err := PatchPriority(cfg, "proxy", 0, "0; 2(,300ms)", nil)
	if err != nil {
		t.Fatalf("PatchPriority: %v", err)
	}
	if !strings.Contains(patched, "[priority: '0; 2(,300ms)']") {
		t.Fatalf("expected quoted conditional priority, got:\n%s", patched)
	}
	if _, err := config_parser.Parse(patched); err != nil {
		t.Fatalf("patched config failed to parse: %v\n%s", err, patched)
	}
}

func TestPatchConfigFileSerializesConcurrentEdits(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.dae")
	initial := "alpha=0\nbeta=0\n"
	if err := os.WriteFile(cfgPath, []byte(initial), 0600); err != nil {
		t.Fatal(err)
	}
	files := &FilesImpl{cfgPath: cfgPath}

	start := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)
	errs := make(chan error, 2)
	go func() {
		defer wg.Done()
		<-start
		errs <- files.PatchConfigFile("config.dae", func(content string) (string, error) {
			return strings.Replace(content, "alpha=0", "alpha=1", 1), nil
		})
	}()
	go func() {
		defer wg.Done()
		<-start
		errs <- files.PatchConfigFile("config.dae", func(content string) (string, error) {
			return strings.Replace(content, "beta=0", "beta=1", 1), nil
		})
	}()
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("PatchConfigFile: %v", err)
		}
	}

	got, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "alpha=1\nbeta=1\n" {
		t.Fatalf("concurrent PatchConfigFile lost an edit: got %q", string(got))
	}
}
