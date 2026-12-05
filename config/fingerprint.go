/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package config

import (
	"encoding/binary"
	"hash/maphash"
	"os"
	"path/filepath"
	"slices"
)

var fingerprintSeed = maphash.MakeSeed()

// Fingerprint hashes the contents of the config files a previous Merger.Merge
// read, plus the directory listings of their parents. A hot update compares it
// with the last successful parse and skips the grammar parse -- which costs on
// the order of 20 MB of allocations for a small config -- when nothing on disk
// changed. Directory listings are part of the hash so a new file matching an
// include glob invalidates the cache even though no existing entry changed.
//
// entries is the file list Merge returned; its order does not matter (it is
// sorted in place, which also makes entries of the same directory contiguous).
// ok is false when an entry cannot be read: the caller then has no cache hit
// and the regular parse path reports the actual error.
func Fingerprint(entries []string) (fp uint64, ok bool) {
	var h maphash.Hash
	h.SetSeed(fingerprintSeed)

	// Sorting in place instead of into a copy keeps this allocation-free apart
	// from the file reads themselves, and path order makes every directory's
	// entries contiguous so the listing is hashed once with no set to track.
	slices.Sort(entries)
	var lenBuf [8]byte
	prevDir := ""
	for _, entry := range entries {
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
		if dir == prevDir {
			continue
		}
		des, err := os.ReadDir(dir) // sorted by name
		if err != nil {
			return 0, false
		}
		h.WriteString("dir\x00")
		h.WriteString(dir)
		h.WriteByte(0)
		for _, de := range des {
			h.WriteString(de.Name())
			h.WriteByte(0)
		}
		prevDir = dir
	}
	return h.Sum64(), true
}
