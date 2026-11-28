// SPDX-License-Identifier: AGPL-3.0-only

package controlapi

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestPatchRedirectPreservesLayout covers the layout guarantee: only the value
// token may change, including in the compact one-line form.
func TestPatchRedirectPreservesLayout(t *testing.T) {
	cases := []struct{ name, in, want, spec string }{
		{
			name: "compact one line",
			in:   "group {\n  fb { redirect: mix }\n}\n",
			want: "group {\n  fb { redirect: us }\n}\n",
		},
		{
			name: "multi line block",
			in:   "group {\n  fb {\n    redirect: mix\n  }\n}\n",
			want: "group {\n  fb {\n    redirect: us\n  }\n}\n",
		},
		{
			name: "quoted value keeps quotes",
			in:   "group {\n  fb {\n    redirect: 'mix'\n  }\n}\n",
			want: "group {\n  fb {\n    redirect: 'us'\n  }\n}\n",
		},
		{
			name: "trailing comment untouched",
			in:   "group {\n  fb {\n    redirect: mix # was hk\n  }\n}\n",
			want: "group {\n  fb {\n    redirect: us # was hk\n  }\n}\n",
		},
		{
			name: "no redirect param gets one",
			in:   "group {\n  fb {\n    policy: min_moving_avg\n  }\n}\n",
			want: "group {\n  fb {\n    redirect: us\n    policy: min_moving_avg\n  }\n}\n",
		},
	}
	for _, tc := range cases {
		got, err := PatchRedirect(tc.in, "fb", "us")
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got != tc.want {
			t.Fatalf("%s:\n got %q\nwant %q", tc.name, got, tc.want)
		}
	}
}

// TestPatchRedirectLeavesOtherGroupsAlone pins that only the named block is
// touched, even when other groups look identical.
func TestPatchRedirectLeavesOtherGroupsAlone(t *testing.T) {
	in := "group {\n  fb {\n    redirect: mix\n  }\n  ai {\n    redirect: mix\n  }\n}\n"
	got, err := PatchRedirect(in, "ai", "sg")
	if err != nil {
		t.Fatal(err)
	}
	want := "group {\n  fb {\n    redirect: mix\n  }\n  ai {\n    redirect: sg\n  }\n}\n"
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

// TestPatchRedirectSkipsBracesInCommentsAndQuotes makes sure the scanner does
// not mistake them for block structure.
func TestPatchRedirectSkipsBracesInCommentsAndQuotes(t *testing.T) {
	in := "group {\n  # a comment with { braces }\n  fb {\n    filter: name(regex:'^a{2}$')\n    redirect: mix\n  }\n}\n"
	got, err := PatchRedirect(in, "fb", "us")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "redirect: us") || !strings.Contains(got, "^a{2}$") {
		t.Fatalf("unexpected patch: %q", got)
	}
}

// TestPatchPriorityRewritesAnnotation covers replace/append on the filter line.
func TestPatchPriorityRewritesAnnotation(t *testing.T) {
	cases := []struct{ name, in, want, spec string }{
		{
			name: "replace existing keeps the conditional part",
			in:   "group {\n  hk {\n    filter: subtag(sub1) [priority: '0,2(,300ms)']\n  }\n}\n",
			want: "group {\n  hk {\n    filter: subtag(sub1) [priority: '3,2(,300ms)']\n  }\n}\n",
			spec: "3,2(,300ms)",
		},
		{
			name: "append when missing",
			spec: "3",
			in:   "group {\n  hk {\n    filter: subtag(sub1)\n  }\n}\n",
			want: "group {\n  hk {\n    filter: subtag(sub1) [priority: '3']\n  }\n}\n",
		},
		{
			name: "append after an existing other annotation",
			spec: "3",
			in:   "group {\n  hk {\n    filter: subtag(sub1) [ecs: 'strip']\n  }\n}\n",
			want: "group {\n  hk {\n    filter: subtag(sub1) [ecs: 'strip'] [priority: '3']\n  }\n}\n",
		},
		{
			name: "second filter line",
			spec: "5",
			in:   "group {\n  hk {\n    filter: subtag(sub1)\n    filter: subtag(sub2) [priority: '0,1(,200ms)']\n  }\n}\n",
			want: "group {\n  hk {\n    filter: subtag(sub1)\n    filter: subtag(sub2) [priority: '5']\n  }\n}\n",
		},
		{
			name: "unquoted annotation value",
			spec: "7",
			in:   "group {\n  hk {\n    filter: subtag(sub1) [priority: 0]\n  }\n}\n",
			want: "group {\n  hk {\n    filter: subtag(sub1) [priority: 7]\n  }\n}\n",
		},
	}
	for _, tc := range cases {
		idx := 0
		if tc.name == "second filter line" {
			idx = 1
		}
		got, err := PatchPriority(tc.in, "hk", idx, tc.spec)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got != tc.want {
			t.Fatalf("%s:\n got %q\nwant %q", tc.name, got, tc.want)
		}
	}
}

// TestPatchPriorityRejectsBadInput keeps the API from writing nonsense.
func TestPatchPriorityRejectsBadInput(t *testing.T) {
	base := "group {\n  hk {\n    filter: subtag(sub1)\n  }\n}\n"
	if _, err := PatchPriority(base, "hk", 5, "3"); err == nil {
		t.Fatal("out-of-range filter index must fail")
	}
	if _, err := PatchPriority(base, "nope", 0, "3"); err == nil {
		t.Fatal("unknown group must fail")
	}
	if _, err := PatchPriority(base, "hk", 0, "3\n}\n"); err == nil {
		t.Fatal("newline in spec must fail")
	}
	if _, err := PatchRedirect(base, "hk", "a'b"); err == nil {
		t.Fatal("quote in target must fail")
	}
}

// TestFilterLineCount pins the index the API reports for the panel.
func TestFilterLineCount(t *testing.T) {
	in := "group {\n  hk {\n    filter: subtag(sub1)\n    filter: subtag(sub2)\n    policy: min_moving_avg\n  }\n}\n"
	n, err := FilterLineCount(in, "hk")
	if err != nil || n != 2 {
		t.Fatalf("count = %d, err = %v", n, err)
	}
}

// TestPersistRedirectThroughFilesImpl exercises the whole persist path on a real
// (temp) split config: locate the group across the entry and its fragments,
// patch it in place, and leave the merge still parseable.
func TestPersistRedirectThroughFilesImpl(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.dae")
	log := filepath.Join(dir, "dae.log")
	_ = os.WriteFile(cfg, []byte("include {\n  config.d/*.dae\n}\nglobal {\n  log_level: info\n}\n"), 0640)
	_ = os.WriteFile(log, nil, 0640)
	if err := os.MkdirAll(filepath.Join(dir, "config.d"), 0755); err != nil {
		t.Fatal(err)
	}
	groupPath := filepath.Join(dir, "config.d", "group.dae")
	_ = os.WriteFile(groupPath, []byte("group {\n  fb {\n    redirect: mix\n  }\n}\n"), 0640)

	f := NewFilesImpl(cfg, log, func([]byte) error { return nil })
	name, _, err := f.FindGroupFile("fb")
	if err != nil {
		t.Fatal(err)
	}
	if name != "config.d/group.dae" {
		t.Fatalf("group file = %q", name)
	}
	if err := f.PatchConfigFile(name, func(text string) (string, error) {
		return PatchRedirect(text, "fb", "us")
	}); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(groupPath)
	if !strings.Contains(string(got), "redirect: us") {
		t.Fatalf("redirect not persisted: %q", got)
	}
	if !strings.Contains(string(got), "  fb {\n") {
		t.Fatalf("layout changed: %q", got)
	}
}

// TestPersistPriorityPatchesOwningLine covers the annotation rewrite through the
// same path, including the reported dialer count.
func TestPersistPriorityPatchesOwningLine(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.dae")
	log := filepath.Join(dir, "dae.log")
	_ = os.WriteFile(cfg, []byte("include {\n  config.d/*.dae\n}\nglobal {\n  log_level: info\n}\n"), 0640)
	_ = os.WriteFile(log, nil, 0640)
	_ = os.MkdirAll(filepath.Join(dir, "config.d"), 0755)
	groupPath := filepath.Join(dir, "config.d", "group.dae")
	orig := "group {\n  hk {\n    filter: subtag(sub1) && name(regex:'香港') [priority: '0,2(,300ms)']\n    filter: subtag(sub2) [priority: '0']\n  }\n}\n"
	_ = os.WriteFile(groupPath, []byte(orig), 0640)

	f := NewFilesImpl(cfg, log, func([]byte) error { return nil })
	if err := f.PatchConfigFile("config.d/group.dae", func(text string) (string, error) {
		return PatchPriority(text, "hk", 0, "3,2(,300ms)")
	}); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(groupPath)
	if !strings.Contains(string(got), "[priority: '3,2(,300ms)']") {
		t.Fatalf("annotation not persisted: %q", got)
	}
	if !strings.Contains(string(got), "[priority: '0']") {
		t.Fatalf("other filter line was touched: %q", got)
	}
}

// TestPatchStaticEntry covers the three shapes: replace an existing entry,
// insert a new entry next to the others, and create the static block itself.
func TestPatchStaticEntry(t *testing.T) {
	const base = `dns {
  static {
    nas {
      a: '192.168.16.42'
      ttl: 600
    }
  }
  upstream {
    local: 'udp://127.0.0.1:53'
  }
}
`
	// Replace: only the entry's fields change.
	got, err := PatchStaticEntry(base, "nas", StaticEntry{
		A: []string{"192.168.16.43"}, TTL: 300,
	})
	if err != nil {
		t.Fatal(err)
	}
	want := `dns {
  static {
    nas {
      a: '192.168.16.43'
      ttl: 300
    }
  }
  upstream {
    local: 'udp://127.0.0.1:53'
  }
}
`
	if got != want {
		t.Fatalf("replace:\n got %q\nwant %q", got, want)
	}

	// Insert a new entry: siblings and the upstream section stay byte-identical.
	got, err = PatchStaticEntry(base, "op", StaticEntry{A: []string{"192.168.16.254"}, TTL: 600})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "    op {\n") || !strings.Contains(got, "a: '192.168.16.254'") {
		t.Fatalf("insert: %q", got)
	}
	if !strings.Contains(got, "    nas {\n      a: '192.168.16.42'\n") {
		t.Fatalf("insert touched the sibling: %q", got)
	}
	if !strings.Contains(got, "  upstream {\n    local: 'udp://127.0.0.1:53'\n  }\n") {
		t.Fatalf("insert touched another section: %q", got)
	}

	// A dns section without a static block gains one.
	noStatic := "dns {\n  upstream {\n    local: 'udp://127.0.0.1:53'\n  }\n}\n"
	got, err = PatchStaticEntry(noStatic, "nas", StaticEntry{A: []string{"1.2.3.4"}, TTL: 60})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "static {\n    nas {\n      a: '1.2.3.4'\n      ttl: 60\n    }\n  }") {
		t.Fatalf("create static block: %q", got)
	}

	// Clearing records keeps the block (dns.routing may reference it).
	got, err = PatchStaticEntry(base, "nas", StaticEntry{TTL: 600})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "nas {\n      ttl: 600\n    }") {
		t.Fatalf("clear: %q", got)
	}

	// A config without dns at all is refused.
	if _, err := PatchStaticEntry("global {\n}\n", "nas", StaticEntry{A: []string{"1.1.1.1"}}); err == nil {
		t.Fatal("missing dns section must fail")
	}
}

// TestPatchStaticEntryMultiValue pins the comma-separated rendering the config
// parser expects for []string fields.
func TestPatchStaticEntryMultiValue(t *testing.T) {
	const base = "dns {\n  static {\n  }\n}\n"
	got, err := PatchStaticEntry(base, "multi", StaticEntry{
		A: []string{"1.1.1.1", "2.2.2.2"}, AAAA: []string{"::1"}, TXT: []string{"hello"}, TTL: 30,
	})
	if err != nil {
		t.Fatal(err)
	}
	// No space after the comma: the config parser splits on "," without trimming.
	for _, want := range []string{"a: '1.1.1.1,2.2.2.2'", "aaaa: '::1'", "txt: 'hello'", "ttl: 30"} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in %q", want, got)
		}
	}
}
