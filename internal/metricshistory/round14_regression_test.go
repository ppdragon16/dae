package metricshistory

import (
	"bufio"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSameSecondSequenceSortingAndMissingFileTolerance(t *testing.T) {
	dir := t.TempDir()
	// Create same-second files 1000.mh, 1000-2.mh, 1000-10.mh out of lexical order.
	writeFile := func(name, val string) {
		t.Helper()
		content := formatHeader + "\n#schema 1\ndae_rss_kb\n#samples\n1000 " + val + "\n"
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), filePerm); err != nil {
			t.Fatal(err)
		}
	}
	writeFile("1000.mh", "1")
	writeFile("1000-10.mh", "10")
	writeFile("1000-2.mh", "2")

	r := New(dir, time.Second, 10)
	files, err := r.listHistoryFiles()
	if err != nil {
		t.Fatalf("listHistoryFiles: %v", err)
	}
	if len(files) != 3 {
		t.Fatalf("len(files) = %d, want 3", len(files))
	}
	got := []string{filepath.Base(files[0].path), filepath.Base(files[1].path), filepath.Base(files[2].path)}
	want := []string{"1000.mh", "1000-2.mh", "1000-10.mh"}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("sorted files = %v, want %v", got, want)
		}
	}

	// Deleting a file after listing must not fail addFileSchema or streamFileUnion.
	us := unionScratchPool.Get().(*unionScratch)
	us.buf, us.spans = us.buf[:0], us.spans[:0]
	defer unionScratchPool.Put(us)
	missingPath := filepath.Join(dir, "nonexistent.mh")
	if err := addFileSchema(us, missingPath, nil); err != nil {
		t.Fatalf("addFileSchema missing file err = %v, want nil", err)
	}
	var out bytes.Buffer
	bw := bufio.NewWriter(&out)
	if err := streamFileUnion(bw, missingPath, 0, nil, us); err != nil {
		t.Fatalf("streamFileUnion missing file err = %v, want nil", err)
	}

	// Stream end-to-end produces values in (ts, seq) order: 1, 2, 10.
	var buf bytes.Buffer
	if err := r.Stream(&buf, time.Unix(0, 0), nil, ""); err != nil {
		t.Fatalf("Stream: %v", err)
	}
	s := buf.String()
	i1 := strings.Index(s, "1000 1\n")
	i2 := strings.Index(s, "1000 2\n")
	i10 := strings.Index(s, "1000 10\n")
	if !(i1 >= 0 && i1 < i2 && i2 < i10) {
		t.Fatalf("unexpected row order in stream output:\n%s", s)
	}

	// Querying from exact timestamp 1000 must still include all same-second rotated files
	// (1000.mh, 1000-2.mh, 1000-10.mh), not skip to the last one.
	buf.Reset()
	if err := r.Stream(&buf, time.Unix(1000, 0), nil, ""); err != nil {
		t.Fatalf("Stream(from=1000): %v", err)
	}
	sExact := buf.String()
	j1 := strings.Index(sExact, "1000 1\n")
	j2 := strings.Index(sExact, "1000 2\n")
	j10 := strings.Index(sExact, "1000 10\n")
	if !(j1 >= 0 && j1 < j2 && j2 < j10) {
		t.Fatalf("Stream(from=1000) dropped earlier same-second files:\n%s", sExact)
	}
}

func TestOpenFileInvalidatesDirCacheRegardlessOfMtime(t *testing.T) {
	dir := t.TempDir()
	r := New(dir, time.Second, 10)
	r.schema = []string{"dae_rss_kb"}

	// Populate empty dirCache first.
	files, err := r.listHistoryFiles()
	if err != nil || len(files) != 0 {
		t.Fatalf("initial list = (%d, %v), want (0, nil)", len(files), err)
	}

	// Open a file and force dir mtime back to cached mtime to simulate coarse-FS mtime.
	cachedMtime := r.dirMtime
	if err := r.openFileLocked(2000); err != nil {
		t.Fatalf("openFileLocked: %v", err)
	}
	_ = r.file.Close()
	r.file = nil
	_ = os.Chtimes(dir, cachedMtime, cachedMtime)

	files, err = r.listHistoryFiles()
	if err != nil {
		t.Fatalf("listHistoryFiles after openFileLocked: %v", err)
	}
	if len(files) != 1 {
		t.Fatalf("expected dirCache invalidation to discover 1 new file, got %d", len(files))
	}
}
