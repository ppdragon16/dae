/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package config

import (
	"bytes"
	"encoding/binary"
	"hash/maphash"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

var fingerprintSeed = maphash.MakeSeed()

// Fingerprint hashes the contents of the config files a previous Merger.Merge
// read, plus the directory listings of their parents and any directories named
// in `include { ... }` blocks (even if initially empty). A hot update compares
// it with the last successful parse and skips the grammar parse -- which costs
// on the order of 20 MB of allocations for a small config -- when nothing on
// disk changed. Directory listings are part of the hash so a new file matching
// an include glob invalidates the cache even though no existing entry changed.
//
// entries is the file list Merge returned; its order does not matter (it is
// sorted in place, which also makes entries of the same directory contiguous).
// ok is false when an entry cannot be read: the caller then has no cache hit
// and the regular parse path reports the actual error.
func Fingerprint(entries []string) (fp uint64, ok bool) {
	var h maphash.Hash
	h.SetSeed(fingerprintSeed)

	var entryDir string
	if len(entries) > 0 {
		entryDir = filepath.Dir(entries[0])
	}
	sorted := slices.Clone(entries)
	slices.Sort(sorted)
	var lenBuf [8]byte
	hashedDirs := make(map[string]struct{}, 4)
	hashDir := func(dir string, allowMissing bool) bool {
		dir = filepath.Clean(dir)
		if _, seen := hashedDirs[dir]; seen {
			return true
		}
		hashedDirs[dir] = struct{}{}
		des, err := os.ReadDir(dir) // sorted by name
		if err != nil {
			if allowMissing && os.IsNotExist(err) {
				h.WriteString("dir-missing\x00")
				h.WriteString(dir)
				h.WriteByte(0)
				return true
			}
			return false
		}
		h.WriteString("dir\x00")
		h.WriteString(dir)
		h.WriteByte(0)
		for _, de := range des {
			h.WriteString(de.Name())
			h.WriteByte(0)
		}
		return true
	}

	var incDirs []string
	for _, entry := range sorted {
		b, err := os.ReadFile(entry)
		if err != nil {
			return 0, false
		}
		h.WriteString("entry\x00")
		h.WriteString(entry)
		h.WriteByte(0)
		binary.LittleEndian.PutUint64(lenBuf[:], uint64(len(b)))
		h.Write(lenBuf[:])
		h.Write(b)
		dir := filepath.Dir(entry)
		if !hashDir(dir, false) {
			return 0, false
		}
		// Merger.dfsMerge resolves all nested include globs relative to the
		// root entry directory, not each included file's own directory.
		incDirs = append(incDirs, extractIncludeDirs(entryDir, b)...)
	}
	slices.Sort(incDirs)
	for _, dir := range incDirs {
		if !hashDir(dir, true) {
			return 0, false
		}
	}
	return h.Sum64(), true
}

// extractIncludeDirs scans raw config bytes for top-level `include { ... }`
// blocks and returns the parent directory of each include entry so initially
// empty include directories still participate in the fingerprint.
func extractIncludeDirs(baseDir string, content []byte) []string {
	var dirs []string
	i := 0
	n := len(content)
	for i < n {
		// Skip whitespace and comments.
		for i < n {
			c := content[i]
			if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
				i++
				continue
			}
			if c == '#' {
				for i < n && content[i] != '\n' {
					i++
				}
				continue
			}
			break
		}
		if i >= n {
			break
		}
		if content[i] == '\'' || content[i] == '"' {
			q := content[i]
			i++
			for i < n && content[i] != q {
				if content[i] == '\\' && i+1 < n {
					i++
				}
				i++
			}
			if i < n {
				i++
			}
			continue
		}
		start := i
		for i < n && ((content[i] >= 'a' && content[i] <= 'z') || (content[i] >= 'A' && content[i] <= 'Z') ||
			(content[i] >= '0' && content[i] <= '9') || content[i] == '_') {
			i++
		}
		word := content[start:i]
		if i == start {
			if content[i] == '{' {
				i = skipBraceBlock(content, i)
			} else {
				i++
			}
			continue
		}
		// Skip whitespace/comments before '{'.
		p := i
		for p < n && (content[p] == ' ' || content[p] == '\t' || content[p] == '\r' || content[p] == '\n') {
			p++
		}
		if p < n && content[p] == '{' {
			end := skipBraceBlock(content, p)
			if bytes.Equal(word, []byte("include")) && end > p+1 {
				body := string(content[p+1 : end-1])
				for _, line := range strings.Split(body, "\n") {
					if idx := strings.IndexByte(line, '#'); idx >= 0 {
						line = line[:idx]
					}
					line = strings.TrimSpace(line)
					line = strings.Trim(line, `"'`)
					if line == "" {
						continue
					}
					full := line
					if !filepath.IsAbs(full) {
						full = filepath.Join(baseDir, line)
					}
					dirs = append(dirs, filepath.Dir(full))
				}
			}
			i = end
		}
	}
	return dirs
}

func skipBraceBlock(b []byte, open int) int {
	depth := 0
	for i := open; i < len(b); i++ {
		switch b[i] {
		case '#':
			for i < len(b) && b[i] != '\n' {
				i++
			}
		case '\'', '"':
			q := b[i]
			i++
			for i < len(b) && b[i] != q {
				if b[i] == '\\' && i+1 < len(b) {
					i++
				}
				i++
			}
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return i + 1
			}
		}
	}
	return len(b)
}
