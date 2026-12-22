// SPDX-License-Identifier: AGPL-3.0-only

package controlapi

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

type validatingStubPlane struct {
	*stubPlane
	validateRedirectErr error
	validatePriorityErr error
}

func (p *validatingStubPlane) ValidateRedirect(from, to string) error {
	return p.validateRedirectErr
}

func (p *validatingStubPlane) ValidatePriority(outbound, dialer, subtag, priority string) error {
	return p.validatePriorityErr
}

func TestPersistRedirectValidatesBeforeTouchingDisk(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.dae")
	logPath := filepath.Join(dir, "dae.log")
	initial := "group {\n  fb {\n    redirect: mix\n  }\n}\nglobal {\n  log_level: info\n}\n"
	if err := os.WriteFile(cfg, []byte(initial), 0640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(logPath, nil, 0640); err != nil {
		t.Fatal(err)
	}

	s, p, _ := newTestServerWithFiles(t, "k", NewFilesImpl(cfg, logPath, func([]byte) error { return nil }))
	s.plane = &validatingStubPlane{
		stubPlane:           p,
		validateRedirectErr: fmt.Errorf("outbound 'bad_target' not found"),
	}

	rec := do(t, s, "PUT", "/api/redirects/fb", "k", `{"from":"mix","to":"bad_target","persist":true}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid redirect target, got %d: %s", rec.Code, rec.Body.String())
	}
	got, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != initial {
		t.Fatalf("invalid redirect modified config file on disk:\n%s", got)
	}
}

func TestPersistPriorityValidatesBeforeTouchingDisk(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.dae")
	logPath := filepath.Join(dir, "dae.log")
	initial := "group {\n  proxy {\n    filter: subtag(my_sub) [priority: 1]\n    policy: min\n  }\n}\nglobal {\n  log_level: info\n}\n"
	if err := os.WriteFile(cfg, []byte(initial), 0640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(logPath, nil, 0640); err != nil {
		t.Fatal(err)
	}

	s, p, _ := newTestServerWithFiles(t, "k", NewFilesImpl(cfg, logPath, func([]byte) error { return nil }))
	p.prioOwnerLine = 0
	p.prioOwnerDialers = 1
	p.prioOwnerSpec = "1"
	s.plane = &validatingStubPlane{
		stubPlane:           p,
		validatePriorityErr: fmt.Errorf("failed to parse priority"),
	}

	rec := do(t, s, "PUT", "/api/dialers", "k", `{"outbound":"proxy","subtag":"my_sub","priority":"invalid(","persist":true}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid priority syntax, got %d: %s", rec.Code, rec.Body.String())
	}
	got, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != initial {
		t.Fatalf("invalid priority modified config file on disk:\n%s", got)
	}
}
