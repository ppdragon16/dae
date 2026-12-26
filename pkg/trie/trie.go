/*
*  SPDX-License-Identifier: AGPL-3.0-only
*  Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

// Package trie is modified from https://github.com/openacid/succinct/blob/loc100/sskv.go.
// Slower than about 30% but more than 40% memory saving.

package trie

import (
	"crypto/sha256"
	"fmt"
	"math/bits"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"sync"
	"weak"

	"github.com/daeuniverse/dae/common/bitlist"
)

var ValidCidrChars = NewValidChars([]byte{'0', '1'})

type ValidChars struct {
	table    [256]byte
	n        uint16
	zeroChar byte
}

func NewValidChars(validChars []byte) (v *ValidChars) {
	v = new(ValidChars)
	// Sort validChars in ascending byte order so packed label indices preserve
	// the lexicographical byte ordering of outgoing edges in NewTrie, allowing
	// HasPrefix / HasSuffix to stop scanning as soon as label > target.
	sorted := append([]byte(nil), validChars...)
	slices.Sort(sorted)
	sorted = slices.Compact(sorted)
	for _, c := range sorted {
		if v.n == 0 {
			v.zeroChar = c
		}
		v.table[c] = byte(v.n)
		v.n++
	}
	return v
}

func (v *ValidChars) Size() int {
	return int(v.n)
}

func (v *ValidChars) IsValidChar(c byte) bool {
	return v.table[c] > 0 || c == v.zeroChar
}

// Trie is a succinct, sorted and static string set impl with compacted trie as
// storage. The space cost is about half lower than the original data.
//
// # Implementation
//
// It stores sorted strings in a compacted trie(AKA prefix tree).
// A trie node has at most 256 outgoing labels.
// A label is just a single byte.
// E.g., [ab, abc, abcd, axy, buv] is represented with a trie like the following:
// (Numbers are node id)
//
//	^ -a-> 1 -b-> 3 $
//	  |      |      `c-> 6 $
//	  |      |             `d-> 9 $
//	  |      `x-> 4 -y-> 7 $
//	  `b-> 2 -u-> 5 -v-> 8 $
//
// Internally it uses a packed []byte and a bitmap with `len([]byte)` bits to
// describe the outgoing labels of a node,:
//
//	^: ab  00
//	1: bx  00
//	2: u   0
//	3: c   0
//	4: y   0
//	5: v   0
//	6: d   0
//	7: ø
//	8: ø
//	9: ø
//
// In storage it packs labels together and bitmaps joined with separator `1`:
//
//	labels(ignore space): "ab bx u c y v d"
//	label bitmap:          0010010101010101111
//
// Finally leaf nodes are indicated by another bitmap `leaves`, in which a `1`
// at i-th bit indicates the i-th node is a leaf:
//
//	leaves: 0001001111
type Trie struct {
	leaves, labelBitmap []uint64
	ranks, selects      []int32
	labels              *bitlist.CompactBitList

	chars *ValidChars

	// Pre-walked 96-bit ::ffff:0:0/96 prefix state for ValidCidrChars tries.
	v4Ready       bool
	v4AlwaysMatch bool
	v4NodeId      int
	v4BmIdx       int
}

func labelBitSize(chars *ValidChars) int {
	if chars == nil || chars.Size() <= 1 {
		return 1
	}
	return max(1, bits.Len(uint(chars.Size()-1)))
}

// bin8[c] holds the 8-bit binary expansion of byte c, most significant bit
// first, as used by Prefix2bin128.
var bin8 [256][8]byte

func init() {
	for c := range 256 {
		for j := 0; j < 8; j++ {
			bin8[c][j] = '0' + byte(c>>(7-j)&1)
		}
	}
}

// Prefix2bin128 renders the prefix as a string of '0'/'1' bits, most
// significant bit first, exactly prefix.Bits() characters long. IPv4 prefixes
// are widened into their 4-in-6 form, so a /32 yields 128 characters.
//
// The buffer is at most 128 bytes (16 bytes x 8 bits), so it lives on the
// stack: the only heap traffic left is the returned string.
func Prefix2bin128(prefix netip.Prefix) (bin128 string) {
	n := prefix.Bits()
	if n == -1 {
		// Same message as before, but without concatenation: the argument of
		// panic(...) is re-evaluated on every iteration, so building it from
		// prefix.String() (which allocates) kept the success path non-trivial.
		panic(fmt.Sprintf("! BadPrefix: %v", prefix))
	}
	if prefix.Addr().Is4() {
		n += 96
	}
	if n == 0 {
		// A zero-bit IPv6 prefix expands to the empty string. The general path
		// below covers this too; the explicit case keeps the intent obvious.
		return ""
	}
	ip := prefix.Addr().As16()
	var buf [128]byte
	for i := range len(ip) {
		copy(buf[i*8:], bin8[ip[i]][:])
	}
	return string(buf[:n])
}

type prefixTrieCleanupArg struct {
	key [32]byte
	wp  weak.Pointer[Trie]
}

var (
	prefixTrieCacheMu sync.Mutex
	prefixTrieCache   = make(map[[32]byte]weak.Pointer[Trie])
)

func cleanupPrefixTrie(arg prefixTrieCleanupArg) {
	prefixTrieCacheMu.Lock()
	if cur, ok := prefixTrieCache[arg.key]; ok && cur == arg.wp {
		delete(prefixTrieCache, arg.key)
	}
	prefixTrieCacheMu.Unlock()
}

func hashSortedKeys(keys []string) [32]byte {
	h := sha256.New()
	var buf [4096]byte
	n := 0
	for _, k := range keys {
		if len(k)+1 <= len(buf)-n {
			n += copy(buf[n:], k)
			buf[n] = 0
			n++
			continue
		}
		if n > 0 {
			_, _ = h.Write(buf[:n])
			n = 0
		}
		for len(k) > len(buf) {
			copy(buf[:], k[:len(buf)])
			_, _ = h.Write(buf[:])
			k = k[len(buf):]
		}
		n = copy(buf[:], k)
		if n == len(buf) {
			_, _ = h.Write(buf[:n])
			n = 0
		}
		buf[n] = 0
		n++
	}
	if n > 0 {
		_, _ = h.Write(buf[:n])
	}
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func NewTrieFromPrefixes(cidrs []netip.Prefix) (*Trie, error) {
	if len(cidrs) == 0 {
		return NewTriePreSorted(nil, ValidCidrChars)
	}
	// Pack all binary-expanded CIDR strings into a single contiguous backing
	// buffer via strings.Builder (zero-copy String() conversion) instead of
	// allocating one heap string per prefix.
	type span struct{ start, end int }
	spans := make([]span, len(cidrs))
	var sb strings.Builder
	sb.Grow(len(cidrs) * 128)
	var buf [128]byte
	for i, prefix := range cidrs {
		n := prefix.Bits()
		if n == -1 {
			panic(fmt.Sprintf("! BadPrefix: %v", prefix))
		}
		if prefix.Addr().Is4() {
			n += 96
		}
		start := sb.Len()
		if n > 0 {
			ip := prefix.Addr().As16()
			for j := range len(ip) {
				copy(buf[j*8:], bin8[ip[j]][:])
			}
			sb.Write(buf[:n])
		}
		spans[i] = span{start: start, end: sb.Len()}
	}
	arena := sb.String()
	keys := make([]string, len(cidrs))
	for i, sp := range spans {
		keys[i] = arena[sp.start:sp.end]
	}
	slices.Sort(keys)
	keys = slices.Compact(keys)

	// Weakly intern larger CIDR tries (e.g. geoip:cn shared between routing
	// and dns.routing.response) so identical lists skip duplicate trie builds
	// and share resident memory, while GC reclaims them automatically when
	// unreferenced.
	if len(keys) < 32 {
		return NewTriePreSorted(keys, ValidCidrChars)
	}
	hashKey := hashSortedKeys(keys)
	prefixTrieCacheMu.Lock()
	if wp, ok := prefixTrieCache[hashKey]; ok {
		if existing := wp.Value(); existing != nil {
			prefixTrieCacheMu.Unlock()
			return existing, nil
		}
	}
	prefixTrieCacheMu.Unlock()

	t, err := NewTriePreSorted(keys, ValidCidrChars)
	if err != nil {
		return nil, err
	}

	prefixTrieCacheMu.Lock()
	if wp, ok := prefixTrieCache[hashKey]; ok {
		if existing := wp.Value(); existing != nil {
			prefixTrieCacheMu.Unlock()
			return existing, nil
		}
	}
	wp := weak.Make(t)
	prefixTrieCache[hashKey] = wp
	prefixTrieCacheMu.Unlock()
	runtime.AddCleanup(t, cleanupPrefixTrie, prefixTrieCleanupArg{key: hashKey, wp: wp})
	return t, nil
}

// NewTrie creates a new *Trie struct, sorting and deduplicating keys in place.
func NewTrie(keys []string, chars *ValidChars) (*Trie, error) {
	// Sort and deduplicate in place. Since the keys are sorted right after,
	// deduplication is a single adjacent-element pass instead of building a
	// map (which used to allocate O(n) buckets).
	slices.Sort(keys)
	keys = slices.Compact(keys)
	return NewTriePreSorted(keys, chars)
}

// NewTriePreSorted creates a new *Trie from keys that are already sorted in
// strictly ascending order (no duplicates). Callers that already sorted and
// compacted keys (e.g. for content-hash interning) avoid a redundant sort pass.
func NewTriePreSorted(keys []string, chars *ValidChars) (*Trie, error) {

	// Check chars.
	for _, key := range keys {
		for i := range len(key) {
			if !chars.IsValidChar(key[i]) {
				return nil, fmt.Errorf("char out of range: %c", key[i])
			}
		}
	}

	if len(keys) == 0 {
		// A trie with no keys matches nothing. Build a degenerate trie
		// instead of panicking on the ranks/selects bookkeeping below.
		return &Trie{chars: chars}, nil
	}

	// Pre-compute the number of trie nodes so the allocations below can be
	// sized exactly. For sorted, deduplicated keys a plain trie has exactly
	// 1 + Σ(len(key_i) - LCP(key_i, key_{i-1})) nodes.
	numNodes := 1
	for i := range keys {
		l := len(keys[i])
		if i > 0 {
			prev := keys[i-1]
			j := 0
			for j < l && j < len(prev) && keys[i][j] == prev[j] {
				j++
			}
			l -= j
		}
		numNodes += l
	}

	ss := &Trie{
		chars:       chars,
		labels:      bitlist.NewCompactBitListWithCap(labelBitSize(chars), numNodes-1),
		leaves:      make([]uint64, 0, (numNodes+63)/64),
		labelBitmap: make([]uint64, 0, (2*numNodes+63)/64),
	}
	lIdx := 0

	// Level-by-level ping-pong BFS queues: each level has at most len(keys)
	// disjoint intervals, bounding transient queue RAM by O(len(keys)) instead
	// of O(numNodes).
	type qElt struct{ s, e, col int32 }

	initCap := min(len(keys), 64)
	cur := make([]qElt, 1, initCap)
	cur[0] = qElt{0, int32(len(keys)), 0}
	next := make([]qElt, 0, initCap)

	nodeID := 0
	for len(cur) > 0 {
		next = next[:0]
		for _, elt := range cur {
			if int(elt.col) == len(keys[elt.s]) {
				// a leaf node
				elt.s++
				setBit(&ss.leaves, nodeID, 1)
			}

			for j := elt.s; j < elt.e; {
				frm := j
				ch := keys[frm][elt.col]

				for ; j < elt.e && keys[j][elt.col] == ch; j++ {
				}

				next = append(next, qElt{frm, j, elt.col + 1})
				ss.labels.Append(uint64(chars.table[ch]))
				setBit(&ss.labelBitmap, lIdx, 0)
				lIdx++
			}

			setBit(&ss.labelBitmap, lIdx, 1)
			lIdx++
			nodeID++
		}
		cur, next = next, cur
	}

	ss.init()

	// Tighten only when backing capacity exceeds length.
	ss.labels.Tighten()

	if cap(ss.leaves) > len(ss.leaves) {
		leaves := make([]uint64, len(ss.leaves))
		copy(leaves, ss.leaves)
		ss.leaves = leaves
	}

	if cap(ss.labelBitmap) > len(ss.labelBitmap) {
		labelBitmap := make([]uint64, len(ss.labelBitmap))
		copy(labelBitmap, ss.labelBitmap)
		ss.labelBitmap = labelBitmap
	}

	ss.ranks = ss.ranks[:len(ss.ranks):len(ss.ranks)]
	ss.selects = ss.selects[:len(ss.selects):len(ss.selects)]

	return ss, nil
}

// HasPrefixAddr query to accept [16]byte to match IP Addr, for zero-alloc.
func (ss *Trie) HasPrefixAddr(ip [16]byte) bool {
	if len(ss.leaves) == 0 {
		// Degenerate (empty) trie: no key was stored, nothing can match.
		// HasPrefix has the same guard; without it this walks into an empty
		// slice instead of answering.
		return false
	}

	nodeId, bmIdx, startBit := 0, 0, 0
	if ss.v4Ready {
		if ip[10] == 0xff && ip[11] == 0xff &&
			(ip[0]|ip[1]|ip[2]|ip[3]|ip[4]|ip[5]|ip[6]|ip[7]|ip[8]|ip[9]) == 0 {
			if ss.v4AlwaysMatch {
				return true
			}
			if ss.v4NodeId < 0 {
				return false
			}
			nodeId = ss.v4NodeId
			bmIdx = ss.v4BmIdx
			startBit = 96
		}

		labelsRaw := ss.labels.Raw()
		for i := startBit; i < 128; i++ {
			if (ss.leaves[nodeId>>6] & (1 << uint(nodeId&63))) != 0 {
				return true
			}

			bit := (ip[i>>3] >> (7 - (i & 7))) & 1

			for ; ; bmIdx++ {
				if (ss.labelBitmap[bmIdx>>6] & (1 << uint(bmIdx&63))) != 0 {
					// no more labels in this node
					return false
				}

				off := bmIdx - nodeId
				if byte((labelsRaw[off>>4]>>uint(off&15))&1) == bit {
					break
				}
			}

			// go to next level
			nodeId = countZeros(ss.labelBitmap, ss.ranks, bmIdx+1)
			bmIdx = selectIthOne(ss.labelBitmap, ss.ranks, ss.selects, nodeId-1) + 1
		}

		return (ss.leaves[nodeId>>6] & (1 << uint(nodeId&63))) != 0
	}

	for i := range 128 {
		if (ss.leaves[nodeId>>6] & (1 << uint(nodeId&63))) != 0 {
			return true
		}

		bit := (ip[i>>3] >> (7 - (i & 7))) & 1

		for ; ; bmIdx++ {
			if (ss.labelBitmap[bmIdx>>6] & (1 << uint(bmIdx&63))) != 0 {
				// no more labels in this node
				return false
			}

			if byte(ss.labels.Get(bmIdx-nodeId)) == byte(bit) {
				break
			}
		}

		// go to next level
		nodeId = countZeros(ss.labelBitmap, ss.ranks, bmIdx+1)
		bmIdx = selectIthOne(ss.labelBitmap, ss.ranks, ss.selects, nodeId-1) + 1
	}

	return (ss.leaves[nodeId>>6] & (1 << uint(nodeId&63))) != 0
}

// HasPrefixAddr query to accept [6]byte to match mac address, for zero-alloc.
func (ss *Trie) HasPrefixMac(mac [6]byte) bool {
	var addr16 [16]byte
	copy(addr16[10:], mac[:])
	return ss.HasPrefixAddr(addr16)
}

// HasPrefix query for a word and return whether a prefix of the word is in the Trie.
func (ss *Trie) HasPrefix(word string) bool {
	if len(ss.leaves) == 0 {
		// Degenerate (empty) trie: no key was stored, nothing can match.
		return false
	}

	nodeId, bmIdx := 0, 0

	for i := 0; i < len(word); i++ {
		if getBit(ss.leaves, nodeId) != 0 {
			return true
		}
		c := word[i]
		if !ss.chars.IsValidChar(c) {
			return false
		}
		charIndex := ss.chars.table[c]
		for ; ; bmIdx++ {
			if getBit(ss.labelBitmap, bmIdx) != 0 {
				// no more labels in this node
				return false
			}

			lbl := byte(ss.labels.Get(bmIdx - nodeId))
			if lbl >= charIndex {
				if lbl == charIndex {
					break
				}
				return false
			}
		}

		// go to next level

		nodeId = countZeros(ss.labelBitmap, ss.ranks, bmIdx+1)
		bmIdx = selectIthOne(ss.labelBitmap, ss.ranks, ss.selects, nodeId-1) + 1
	}

	return getBit(ss.leaves, nodeId) != 0
}

// HasSuffix iterates word backwards and checks if any suffix matches the Trie.
// The Trie must have been built with reversed strings (via ToSuffixTrieString).
func (ss *Trie) HasSuffix(word []byte) bool {
	if len(ss.leaves) == 0 {
		// Degenerate (empty) trie: no key was stored, nothing can match.
		// HasPrefix has the same guard; without it this walks into an empty
		// slice instead of answering.
		return false
	}

	// Determine label bit size from chars.
	unitBitSize := labelBitSize(ss.chars)

	nodeId, bmIdx := 0, 0
	labelsRaw := ss.labels.Raw()

	// Fast path for domain trie (6-bit labels) without branching inside loop
	if unitBitSize == 6 {
		for i := len(word) - 1; i >= 0; i-- {
			c := word[i]
			if (ss.leaves[nodeId>>6] & (1 << uint(nodeId&63))) != 0 {
				return true
			}

			charIndex := ss.chars.table[c]
			if charIndex == 0 && c != ss.chars.zeroChar {
				return false
			}

			for ; ; bmIdx++ {
				if (ss.labelBitmap[bmIdx>>6] & (1 << uint(bmIdx&63))) != 0 {
					return false
				}

				offset := bmIdx - nodeId
				bitPos := offset * 6
				wordIdx := bitPos >> 4
				bitShift := bitPos & 15

				v := labelsRaw[wordIdx] >> bitShift
				if bitShift > 10 {
					v |= labelsRaw[wordIdx+1] << (16 - bitShift)
				}

				lbl := byte(v & 0x3F)
				if lbl >= charIndex {
					if lbl == charIndex {
						break
					}
					return false
				}
			}

			rankIdx := bmIdx + 1
			rankVal := int(ss.ranks[rankIdx>>6])
			bitCnt := bits.OnesCount64(ss.labelBitmap[rankIdx>>6] & ((1 << uint(rankIdx&63)) - 1))
			nodeId = rankIdx - rankVal - bitCnt
			bmIdx = selectIthOne(ss.labelBitmap, ss.ranks, ss.selects, nodeId-1) + 1
		}
		return (ss.leaves[nodeId>>6] & (1 << uint(nodeId&63))) != 0
	}

	// Generic Path
	for i := len(word) - 1; i >= 0; i-- {
		c := word[i]
		if (ss.leaves[nodeId>>6] & (1 << uint(nodeId&63))) != 0 {
			return true
		}

		charIndex := ss.chars.table[c]
		if charIndex == 0 && c != ss.chars.zeroChar {
			return false
		}

		for ; ; bmIdx++ {
			if (ss.labelBitmap[bmIdx>>6] & (1 << uint(bmIdx&63))) != 0 {
				return false
			}

			lbl := byte(ss.labels.Get(bmIdx - nodeId))
			if lbl >= charIndex {
				if lbl == charIndex {
					break
				}
				return false
			}
		}

		rankIdx := bmIdx + 1
		rankVal := int(ss.ranks[rankIdx>>6])
		bitCnt := bits.OnesCount64(ss.labelBitmap[rankIdx>>6] & ((1 << uint(rankIdx&63)) - 1))
		nodeId = rankIdx - rankVal - bitCnt
		bmIdx = selectIthOne(ss.labelBitmap, ss.ranks, ss.selects, nodeId-1) + 1
	}

	return (ss.leaves[nodeId>>6] & (1 << uint(nodeId&63))) != 0
}

func setBit(bm *[]uint64, i int, v int) {
	for i>>6 >= len(*bm) {
		*bm = append(*bm, 0)
	}
	(*bm)[i>>6] |= uint64(v) << uint(i&63)
}

func getBit(bm []uint64, i int) uint64 {
	return bm[i>>6] & (1 << uint(i&63))
}

// init builds pre-calculated cache to speed up rank() and select()
func (ss *Trie) init() {
	nWords := len(ss.labelBitmap)
	ss.ranks = make([]int32, nWords+1)
	var total int32
	for i, w := range ss.labelBitmap {
		total += int32(bits.OnesCount64(w))
		ss.ranks[i+1] = total
	}

	nSelects := (int(total) + 63) / 64
	ss.selects = make([]int32, 0, nSelects)
	nextTarget := 0
	seen := 0
	for wIdx, w := range ss.labelBitmap {
		c := bits.OnesCount64(w)
		for nextTarget < seen+c {
			ss.selects = append(ss.selects, int32(wIdx<<6+select64(w, nextTarget-seen)))
			nextTarget += 64
		}
		seen += c
	}

	// For binary CIDR tries, pre-walk the 96-bit ::ffff:0:0/96 prefix once at
	// build time so IPv4 lookups skip 96 levels of rank/select traversal.
	if ss.chars == ValidCidrChars && len(ss.leaves) > 0 {
		ss.v4Ready = true
		nodeId, bmIdx := 0, 0
		labelsRaw := ss.labels.Raw()
		matchedAll := false
		dead := false
		for i := range 96 {
			if (ss.leaves[nodeId>>6] & (1 << uint(nodeId&63))) != 0 {
				matchedAll = true
				break
			}
			var bit byte
			if i >= 80 {
				bit = 1
			}
			found := false
			for ; ; bmIdx++ {
				if (ss.labelBitmap[bmIdx>>6] & (1 << uint(bmIdx&63))) != 0 {
					break
				}
				off := bmIdx - nodeId
				if byte((labelsRaw[off>>4]>>uint(off&15))&1) == bit {
					found = true
					break
				}
			}
			if !found {
				dead = true
				break
			}
			nodeId = countZeros(ss.labelBitmap, ss.ranks, bmIdx+1)
			bmIdx = selectIthOne(ss.labelBitmap, ss.ranks, ss.selects, nodeId-1) + 1
		}
		if matchedAll || (!dead && (ss.leaves[nodeId>>6]&(1<<uint(nodeId&63))) != 0) {
			ss.v4AlwaysMatch = true
		} else if dead {
			ss.v4NodeId = -1
		} else {
			ss.v4NodeId = nodeId
			ss.v4BmIdx = bmIdx
		}
	}
}

// countZeros counts the number of "0" in a bitmap before the i-th bit(excluding
// the i-th bit) on behalf of rank index.
// E.g.:
//
//	countZeros("010010", 4) == 3
//	//          012345
func countZeros(bm []uint64, ranks []int32, i int) int {
	return i - int(ranks[i>>6]) - bits.OnesCount64(bm[i>>6]&(1<<uint(i&63)-1))
}

// selectIthOne returns the index of the i-th "1" in a bitmap, on behalf of rank
// and select indexes.
// E.g.:
//
//	selectIthOne("010010", 1) == 4
//	//            012345
func selectIthOne(bm []uint64, ranks, selects []int32, i int) int {
	base := int(selects[i>>6]) & ^63
	findIthOne := i - int(ranks[base>>6])

	for i := base >> 6; i < len(bm); i++ {
		w := bm[i]
		c := bits.OnesCount64(w)
		if findIthOne < c {
			return i<<6 + select64(w, findIthOne)
		}
		findIthOne -= c
	}
	panic("no more ones")
}

// selectByte holds the popcount of a byte and the offsets of its set bits, so
// that select inside a byte is a table lookup instead of a bit-clearing loop.
type selectByte struct {
	ones int8
	pos  [8]int8
}

var selectByteTab = func() (tab [256]selectByte) {
	for v := range tab {
		e := &tab[v]
		n := 0
		for j := range 8 {
			if v>>j&1 == 1 {
				e.pos[n] = int8(j)
				n++
			}
		}
		e.ones = int8(n)
	}
	return tab
}()

// select64 returns the offset of the k-th (0-indexed) set bit in v.
// k must be less than bits.OnesCount64(v).
//
// It walks the word a byte at a time and skips any byte whose popcount is below
// k, so the O(k) bit-clearing loop this used to be is bounded by 8 iterations
// of a table lookup. That matters because selectIthOne runs once per level of a
// 128-level lookup, so k reaches the number of set bits below the cursor.
func select64(v uint64, k int) int {
	for i := 0; i < 8; i++ {
		e := &selectByteTab[byte(v)]
		c := int(e.ones)
		if k < c {
			return i<<3 + int(e.pos[k])
		}
		k -= c
		v >>= 8
	}
	// Callers contract that k < bits.OnesCount64(v); keep the old failure mode
	// (bits.TrailingZeros64(0) == 64) instead of panicking on a huge index.
	return 8 << 3
}
