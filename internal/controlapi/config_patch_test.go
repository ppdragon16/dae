// SPDX-License-Identifier: AGPL-3.0-only

package controlapi

import (
	"errors"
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
		got, err := PatchRedirect(tc.in, "fb", "us", nil)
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
	got, err := PatchRedirect(in, "ai", "sg", nil)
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
	got, err := PatchRedirect(in, "fb", "us", nil)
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
			name: "append inside an existing other annotation",
			spec: "3",
			in:   "group {\n  hk {\n    filter: subtag(sub1) [ecs: 'strip']\n  }\n}\n",
			want: "group {\n  hk {\n    filter: subtag(sub1) [ecs: 'strip', priority: '3']\n  }\n}\n",
		},
		{
			name: "append inside race_tag annotation",
			spec: "2",
			in:   "group {\n  hk {\n    filter: subtag(sub1) [race_tag: 'hk', race_delay: '150ms']\n  }\n}\n",
			want: "group {\n  hk {\n    filter: subtag(sub1) [race_tag: 'hk', race_delay: '150ms', priority: '2']\n  }\n}\n",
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
		got, err := PatchPriority(tc.in, "hk", idx, tc.spec, nil)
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
	if _, err := PatchPriority(base, "hk", 5, "3", nil); err == nil {
		t.Fatal("out-of-range filter index must fail")
	}
	if _, err := PatchPriority(base, "nope", 0, "3", nil); err == nil {
		t.Fatal("unknown group must fail")
	}
	if _, err := PatchPriority(base, "hk", 0, "3\n}\n", nil); err == nil {
		t.Fatal("newline in spec must fail")
	}
	if _, err := PatchRedirect(base, "hk", "a'b", nil); err == nil {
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
	name, err := f.FindGroupFile("fb")
	if err != nil {
		t.Fatal(err)
	}
	if name != "config.d/group.dae" {
		t.Fatalf("group file = %q", name)
	}
	if err := f.PatchConfigFile(name, func(text string) (string, error) {
		return PatchRedirect(text, "fb", "us", nil)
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
		return PatchPriority(text, "hk", 0, "3,2(,300ms)", nil)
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
	}, nil)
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
	got, err = PatchStaticEntry(base, "op", StaticEntry{A: []string{"192.168.16.254"}, TTL: 600}, nil)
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
	got, err = PatchStaticEntry(noStatic, "nas", StaticEntry{A: []string{"1.2.3.4"}, TTL: 60}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "static {\n    nas {\n      a: '1.2.3.4'\n      ttl: 60\n    }\n  }") {
		t.Fatalf("create static block: %q", got)
	}

	// Clearing records keeps the block (dns.routing may reference it).
	got, err = PatchStaticEntry(base, "nas", StaticEntry{TTL: 600}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "nas {\n      ttl: 600\n    }") {
		t.Fatalf("clear: %q", got)
	}

	// A config without dns at all is refused.
	if _, err := PatchStaticEntry("global {\n}\n", "nas", StaticEntry{A: []string{"1.1.1.1"}}, nil); err == nil {
		t.Fatal("missing dns section must fail")
	}
}

// TestPatchStaticEntryMultiValue pins the comma-separated rendering the config
// parser expects for []string fields.
func TestPatchStaticEntryMultiValue(t *testing.T) {
	const base = "dns {\n  static {\n  }\n}\n"
	got, err := PatchStaticEntry(base, "multi", StaticEntry{
		A: []string{"1.1.1.1", "2.2.2.2"}, AAAA: []string{"::1"}, TXT: []string{"hello"}, TTL: 30,
	}, nil)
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

// TestPatchCompareAndSwap pins the precondition every write-back uses: the file
// must still hold the value the caller expects, otherwise nothing is written.
func TestPatchCompareAndSwap(t *testing.T) {
	const cfg = "group {\n  fb {\n    redirect: mix\n  }\n  hk {\n    filter: subtag(x) && name(n) [priority: '1']\n  }\n}\n"
	str := func(s string) *string { return &s }

	// Match: the patch goes through.
	if _, err := PatchRedirect(cfg, "fb", "us", str("mix")); err != nil {
		t.Fatalf("matching from must pass: %v", err)
	}
	// Mismatch: refused, and the error says both values.
	_, err := PatchRedirect(cfg, "fb", "us", str("v4"))
	var conflict *ConflictError
	if !errors.As(err, &conflict) {
		t.Fatalf("want ConflictError, got %v", err)
	}
	if conflict.Current != "mix" || conflict.Expected != "v4" {
		t.Fatalf("conflict = %+v", conflict)
	}
	// A group without a redirect line expects "".
	if _, err := PatchRedirect(cfg, "hk", "us", str("")); err != nil {
		t.Fatalf("empty from on a group without redirect: %v", err)
	}
	if _, err := PatchRedirect(cfg, "hk", "us", str("mix")); err == nil {
		t.Fatal("expected a conflict when the file has no redirect line")
	}

	// priority: same rules on the annotation.
	if _, err := PatchPriority(cfg, "hk", 0, "2", str("1")); err != nil {
		t.Fatalf("matching priority from must pass: %v", err)
	}
	if _, err := PatchPriority(cfg, "hk", 0, "2", str("9")); err == nil {
		t.Fatal("expected a priority conflict")
	}
	if _, err := PatchPriority(cfg, "hk", 0, "2", str("")); err == nil {
		t.Fatal("expected a conflict when the line carries an annotation")
	}

	// static: compare the entry the caller saw.
	staticCfg := "dns {\n  static {\n    nas {\n      a: '1.1.1.1'\n      ttl: 60\n    }\n  }\n}\n"
	seen := StaticEntry{A: []string{"1.1.1.1"}, TTL: 60}
	if _, err := PatchStaticEntry(staticCfg, "nas", StaticEntry{A: []string{"2.2.2.2"}, TTL: 60}, &seen); err != nil {
		t.Fatalf("matching static from must pass: %v", err)
	}
	stale := StaticEntry{A: []string{"9.9.9.9"}, TTL: 60}
	if _, err := PatchStaticEntry(staticCfg, "nas", StaticEntry{A: []string{"2.2.2.2"}, TTL: 60}, &stale); err == nil {
		t.Fatal("expected a static conflict")
	}
	// Absent entry: an empty expectation matches, a non-empty one does not.
	empty := StaticEntry{}
	if _, err := PatchStaticEntry(staticCfg, "op", StaticEntry{A: []string{"3.3.3.3"}}, &empty); err != nil {
		t.Fatalf("creating with an empty from must pass: %v", err)
	}
	if _, err := PatchStaticEntry(staticCfg, "op", StaticEntry{A: []string{"3.3.3.3"}}, &seen); err == nil {
		t.Fatal("expected a conflict when creating an entry the caller thought existed")
	}

	// nil from skips the check entirely (scripts that do not track the value).
	if _, err := PatchRedirect(cfg, "fb", "us", nil); err != nil {
		t.Fatalf("nil from must not check: %v", err)
	}
}

// TestPatchPriorityRemove pins the "not set" direction: an empty spec deletes the
// priority key, keeping the rest of the annotation (and dropping the brackets when
// nothing else is left).
func TestPatchPriorityRemove(t *testing.T) {
	str := func(s string) *string { return &s }

	// priority alongside another annotation: only the key goes.
	in := "group {\n  g {\n    filter: subtag(x) && name(n) [priority: '1', dns_cache_tag: 'hk']\n  }\n}\n"
	got, err := PatchPriority(in, "g", 0, "", str("1"))
	if err != nil {
		t.Fatal(err)
	}
	want := "group {\n  g {\n    filter: subtag(x) && name(n) [dns_cache_tag: 'hk']\n  }\n}\n"
	if got != want {
		t.Fatalf("got %q\nwant %q", got, want)
	}

	// priority first, another annotation after it.
	in2 := "group {\n  g {\n    filter: x [priority: '1',dns_cache_tag: 'hk']\n  }\n}\n"
	got, err = PatchPriority(in2, "g", 0, "", str("1"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "[dns_cache_tag: 'hk']") {
		t.Fatalf("kept annotation malformed: %q", got)
	}

	// priority alone: the whole annotation goes, including the space before it.
	in3 := "group {\n  g {\n    filter: subtag(x) && name(n) [priority: '1']\n  }\n}\n"
	got, err = PatchPriority(in3, "g", 0, "", str("1"))
	if err != nil {
		t.Fatal(err)
	}
	want3 := "group {\n  g {\n    filter: subtag(x) && name(n)\n  }\n}\n"
	if got != want3 {
		t.Fatalf("got %q\nwant %q", got, want3)
	}

	// Nothing to remove: a stale expectation is a conflict, an empty one is a no-op.
	if _, err := PatchPriority(in3, "g", 0, "", str("2")); err == nil {
		t.Fatal("expected a conflict when the annotation differs")
	}
	if _, err := PatchPriority(in3, "g", 0, "", str("")); err == nil {
		t.Fatal("expected a conflict when the line has no annotation")
	}
	noAnno := "group {\n  g {\n    filter: subtag(x)\n  }\n}\n"
	out, err := PatchPriority(noAnno, "g", 0, "", str(""))
	if err != nil {
		t.Fatal(err)
	}
	if out != noAnno {
		t.Fatalf("nothing to remove must be a no-op, got %q", out)
	}
}

// TestFilterLineGuard pins the check that keeps a priority write-back on the line
// it was meant for: the file's line must still render the expression the daemon
// parsed.
func TestFilterLineGuard(t *testing.T) {
	const cfg = `group {
    g {
        filter: subtag(x) && name(regex:'a b') [priority: '1']
        filter: subtag(y)
    }
}
`
	got, err := FilterLineValue(cfg, "g", 0)
	if err != nil {
		t.Fatal(err)
	}
	if got != "subtag(x) && name(regex:'a b')" {
		t.Fatalf("value = %q", got)
	}
	// The canonical form the daemon stores has no quotes and no annotation.
	// The daemon's canonical form quotes values, so compare against a quoted form.
	if NormalizeFilterLine(got) != NormalizeFilterLine(`subtag(x) && name(regex:"a b")`) {
		t.Fatalf("normalize mismatch: %q", NormalizeFilterLine(got))
	}
	// A changed param value no longer matches.
	if NormalizeFilterLine(got) == NormalizeFilterLine("subtag(x) && name(regex:c d)") {
		t.Fatal("different expressions must not normalize equal")
	}
	// Out of range lines are reported, not silently patched.
	if _, err := FilterLineValue(cfg, "g", 5); err == nil {
		t.Fatal("expected an error for a missing filter line")
	}
}

// TestNormalizeFilterLineQuoting pins the case that broke a second priority
// write-back: the file keeps the user's single-quoted raw value while the daemon
// reports the parsed value re-quoted with strconv.Quote, which escapes the
// backslash. Both must normalize to the same text.
func TestNormalizeFilterLineQuoting(t *testing.T) {
	file := `subtag(lxy) && name(regex:'日本高速0[1-5]\|BGP')`
	api := `subtag("lxy") && name(regex: "日本高速0[1-5]\\|BGP")`
	if NormalizeFilterLine(file) != NormalizeFilterLine(api) {
		t.Fatalf("same expression normalized differently:\n  file: %q\n  api:  %q",
			NormalizeFilterLine(file), NormalizeFilterLine(api))
	}
	// 引号/空格差异仍然等价
	if NormalizeFilterLine(`name(regex:'x') && subtag(s)`) != NormalizeFilterLine(`name(regex:x)&&subtag(s)`) {
		t.Fatal("quote and whitespace differences should still normalize equal")
	}
	// 真正不同的值不能被吞掉
	if NormalizeFilterLine(`name(regex:'a\d')`) == NormalizeFilterLine(`name(regex:'a\D')`) {
		t.Fatal("different regexes normalized equal")
	}
	if NormalizeFilterLine(`subtag(lxy)`) == NormalizeFilterLine(`subtag(bgp)`) {
		t.Fatal("different subtags normalized equal")
	}
}

func TestFindSectionFilePreferChildSplitDNS(t *testing.T) {
	setup := func(t *testing.T, entryContent string, files map[string]string) (*FilesImpl, string) {
		t.Helper()
		dir := t.TempDir()
		cfg := filepath.Join(dir, "config.dae")
		log := filepath.Join(dir, "dae.log")
		if err := os.WriteFile(cfg, []byte(entryContent), 0640); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(log, nil, 0640); err != nil {
			t.Fatal(err)
		}
		cfgDir := filepath.Join(dir, "config.d")
		if err := os.MkdirAll(cfgDir, 0755); err != nil {
			t.Fatal(err)
		}
		for name, body := range files {
			if err := os.WriteFile(filepath.Join(cfgDir, name), []byte(body), 0640); err != nil {
				t.Fatal(err)
			}
		}
		return NewFilesImpl(cfg, log, func([]byte) error { return nil }), cfgDir
	}

	t.Run("prefers unique dns.static across split files and ignores unincluded backup", func(t *testing.T) {
		f, cfgDir := setup(t,
			"include {\n  config.d/dns.dae\n  config.d/dns.upstream.dae\n  config.d/dns.static.dae\n}\nglobal {}\n",
			map[string]string{
				"dns.dae":            "dns {\n  routing {\n    request {\n      fallback: alidns\n    }\n  }\n}\n",
				"dns.upstream.dae":   "dns {\n  upstream {\n    alidns: 'udp://223.5.5.5:53'\n  }\n}\n",
				"dns.static.dae":     "dns {\n  static {\n    nas {\n      a: '192.168.1.10'\n      ttl: 60\n    }\n  }\n}\n",
				"dns.static.bak.dae": "dns {\n  static {\n    nas {\n      a: '10.0.0.1'\n      ttl: 60\n    }\n  }\n}\n",
			},
		)
		name, err := f.FindSectionFilePreferChild("dns", "static")
		if err != nil {
			t.Fatalf("FindSectionFilePreferChild: %v", err)
		}
		if name != "config.d/dns.static.dae" {
			t.Fatalf("got %q, want config.d/dns.static.dae", name)
		}
		if err := f.PatchConfigFile(name, func(text string) (string, error) {
			return PatchStaticEntry(text, "nas", StaticEntry{A: []string{"192.168.1.20"}, TTL: 120}, nil)
		}); err != nil {
			t.Fatalf("PatchConfigFile: %v", err)
		}
		got, _ := os.ReadFile(filepath.Join(cfgDir, "dns.static.dae"))
		if !strings.Contains(string(got), "a: '192.168.1.20'") || !strings.Contains(string(got), "ttl: 120") {
			t.Fatalf("static file not patched: %q", string(got))
		}
	})

	t.Run("picks empty dns.static block over other dns files", func(t *testing.T) {
		f, cfgDir := setup(t,
			"include {\n  config.d/*.dae\n}\nglobal {}\n",
			map[string]string{
				"dns.dae":          "dns {\n  ipversion_prefer: 4\n}\n",
				"dns.upstream.dae": "dns {\n  upstream {\n    alidns: 'udp://223.5.5.5:53'\n  }\n}\n",
				"dns.static.dae":   "dns {\n  static {}\n}\n",
			},
		)
		name, err := f.FindSectionFilePreferChild("dns", "static")
		if err != nil {
			t.Fatalf("FindSectionFilePreferChild: %v", err)
		}
		if name != "config.d/dns.static.dae" {
			t.Fatalf("got %q, want config.d/dns.static.dae", name)
		}
		if err := f.PatchConfigFile(name, func(text string) (string, error) {
			return PatchStaticEntry(text, "op", StaticEntry{A: []string{"192.168.1.1"}, TTL: 60}, nil)
		}); err != nil {
			t.Fatalf("PatchConfigFile: %v", err)
		}
		got, _ := os.ReadFile(filepath.Join(cfgDir, "dns.static.dae"))
		if !strings.Contains(string(got), "op {") || !strings.Contains(string(got), "a: '192.168.1.1'") || !strings.Contains(string(got), "    }\n  }\n}") {
			t.Fatalf("empty static block not cleanly patched:\n%s", string(got))
		}
	})

	t.Run("falls back to unique dns file when no static block exists", func(t *testing.T) {
		f, cfgDir := setup(t,
			"include {\n  config.d/*.dae\n}\nglobal {}\n",
			map[string]string{
				"dns.dae": "dns {\n  ipversion_prefer: 4\n}\n",
			},
		)
		name, err := f.FindSectionFilePreferChild("dns", "static")
		if err != nil {
			t.Fatalf("FindSectionFilePreferChild: %v", err)
		}
		if name != "config.d/dns.dae" {
			t.Fatalf("got %q, want config.d/dns.dae", name)
		}
		if err := f.PatchConfigFile(name, func(text string) (string, error) {
			return PatchStaticEntry(text, "nas", StaticEntry{A: []string{"10.0.0.2"}, TTL: 300}, nil)
		}); err != nil {
			t.Fatalf("PatchConfigFile: %v", err)
		}
		got, _ := os.ReadFile(filepath.Join(cfgDir, "dns.dae"))
		if !strings.Contains(string(got), "static {") || !strings.Contains(string(got), "nas {") {
			t.Fatalf("fallback dns file did not create static block: %q", string(got))
		}
	})

	t.Run("rejects multiple files defining dns.static", func(t *testing.T) {
		f, _ := setup(t,
			"include {\n  config.d/*.dae\n}\nglobal {}\n",
			map[string]string{
				"a.dae": "dns {\n  static {\n    a {}\n  }\n}\n",
				"b.dae": "dns {\n  static {\n    b {}\n  }\n}\n",
			},
		)
		_, err := f.FindSectionFilePreferChild("dns", "static")
		if err == nil || !strings.Contains(err.Error(), "config.d/a.dae") || !strings.Contains(err.Error(), "config.d/b.dae") {
			t.Fatalf("expected ambiguity error naming both files, got: %v", err)
		}
	})

	t.Run("rejects multiple dns files when none defines static", func(t *testing.T) {
		f, _ := setup(t,
			"include {\n  config.d/*.dae\n}\nglobal {}\n",
			map[string]string{
				"dns.dae":          "dns {\n  ipversion_prefer: 4\n}\n",
				"dns.upstream.dae": "dns {\n  upstream {\n    alidns: 'udp://223.5.5.5:53'\n  }\n}\n",
			},
		)
		_, err := f.FindSectionFilePreferChild("dns", "static")
		if err == nil || !strings.Contains(err.Error(), "config.d/dns.dae") || !strings.Contains(err.Error(), "config.d/dns.upstream.dae") {
			t.Fatalf("expected ambiguity error naming both dns files, got: %v", err)
		}
	})
}

func TestFindNamedBlockRangeSkipsBlockComments(t *testing.T) {
	cfg := `
/* group { fake { a: 1 } } */
group/* { fake_hdr } */{
  /* inner_comment { } */
  real {
    policy: min
  }
}
`
	s, e, found, err := findNamedBlockRange(cfg, 0, "group")
	if err != nil || !found {
		t.Fatalf("findNamedBlockRange(group): found=%v err=%v", found, err)
	}
	body := cfg[s:e]
	if !strings.Contains(body, "real {") || !strings.Contains(body, "inner_comment") || strings.Contains(body, "fake") {
		t.Fatalf("unexpected group body: %q", body)
	}
}

func TestPatchStaticEntryMultipleDNSBlocksInSameFile(t *testing.T) {
	cfg := `dns {
  upstream {
    alidns: 'udp://223.5.5.5:53'
  }
}
dns {
  static {
    nas {
      a: '192.168.1.10'
      ttl: 60
    }
  }
}
`
	got, err := PatchStaticEntry(cfg, "nas", StaticEntry{A: []string{"192.168.1.99"}, TTL: 300}, nil)
	if err != nil {
		t.Fatalf("PatchStaticEntry: %v", err)
	}
	if strings.Count(got, "static {") != 1 {
		t.Fatalf("expected single static block, got:\n%s", got)
	}
	if !strings.Contains(got, "a: '192.168.1.99'") || !strings.Contains(got, "ttl: 300") {
		t.Fatalf("entry not updated in second dns block:\n%s", got)
	}
}

func TestConfigBlockHelpersZeroAlloc(t *testing.T) {
	dnsCfg := "dns {\n  upstream {\n    alidns: 'udp://223.5.5.5:53'\n  }\n}\ndns {\n  static {\n    nas {\n      a: '1.2.3.4'\n    }\n  }\n}\n"
	grpCfg := "group {\n  proxy {\n    filter: subtag(a)\n  }\n}\n"
	body := "\n    a: '1.2.3.4'\n"

	check := func(name string, fn func()) {
		t.Helper()
		if allocs := testing.AllocsPerRun(100, fn); allocs != 0 {
			t.Fatalf("%s allocated %.2f times per run, want 0", name, allocs)
		}
	}

	check("findSectionChild hit", func() {
		_, _, _, _, hasSec, hasChild, err := findSectionChild(dnsCfg, "dns", "static")
		if err != nil || !hasSec || !hasChild {
			t.Fatalf("unexpected result: hasSec=%v hasChild=%v err=%v", hasSec, hasChild, err)
		}
	})
	check("findSectionChild miss", func() {
		_, _, _, _, hasSec, hasChild, err := findSectionChild(dnsCfg, "dns", "missing")
		if err != nil || !hasSec || hasChild {
			t.Fatalf("unexpected result: hasSec=%v hasChild=%v err=%v", hasSec, hasChild, err)
		}
	})
	check("HasGroup hit", func() {
		if !HasGroup(grpCfg, "proxy") {
			t.Fatal("expected HasGroup hit")
		}
	})
	check("HasGroup miss", func() {
		if HasGroup(grpCfg, "missing") {
			t.Fatal("expected HasGroup miss")
		}
	})
	check("indentOf", func() {
		if got := indentOf(body, "  "); got != "    " {
			t.Fatalf("indentOf = %q, want 4 spaces", got)
		}
	})
}
