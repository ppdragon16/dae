package subscription

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestResolveSubscriptionRejectsPathTraversalTagAndWritesAtomically(t *testing.T) {
	subDir := t.TempDir()
	node := "ss://YWVzLTEyOC1nY206cGFzcw@1.2.3.4:8388#n1\n"
	encoded := base64.StdEncoding.EncodeToString([]byte(node))

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(encoded))
	}))
	defer srv.Close()

	// Path traversal tag must be rejected before writing anything outside persist.d.
	for _, badTag := range []string{"../escape", "a/b", `a\b`, "..", "."} {
		link := badTag + ":http-file" + srv.URL[len("http"):]
		if _, _, err := ResolveSubscriptionContext(context.Background(), srv.Client(), subDir, link); err == nil {
			t.Fatalf("expected error for traversal tag %q", badTag)
		}
	}
	if _, err := os.Stat(filepath.Join(subDir, "escape.sub")); !os.IsNotExist(err) {
		t.Fatalf("traversal tag created file outside persist.d: %v", err)
	}

	// Valid tag writes atomically with 0600 permissions inside persist.d.
	goodLink := "my_sub:http-file" + srv.URL[len("http"):]
	tag, nodes, err := ResolveSubscriptionContext(context.Background(), srv.Client(), subDir, goodLink)
	if err != nil {
		t.Fatalf("ResolveSubscriptionContext(valid): %v", err)
	}
	if tag != "my_sub" || len(nodes) != 1 {
		t.Fatalf("got tag=%q nodes=%v, want tag=my_sub len=1", tag, nodes)
	}
	persisted := filepath.Join(subDir, "persist.d", "my_sub.sub")
	fi, err := os.Stat(persisted)
	if err != nil {
		t.Fatalf("persisted file missing: %v", err)
	}
	if fi.Mode().Perm() != 0600 {
		t.Fatalf("persisted file perm = %o, want 0600", fi.Mode().Perm())
	}
	entries, err := os.ReadDir(filepath.Join(subDir, "persist.d"))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("leftover temp files in persist.d: %d entries", len(entries))
	}
}
