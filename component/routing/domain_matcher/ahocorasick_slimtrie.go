/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package domain_matcher

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/pkg/ahocorasick"
	log "github.com/daeuniverse/dae/pkg/logger"
	"github.com/daeuniverse/dae/pkg/trie"
)

var ValidDomainChars = trie.NewValidChars([]byte("0123456789abcdefghijklmnopqrstuvwxyz-.^_"))

// regexpDomainBufPool holds a 256-byte scratch buffer solely for regexp.Match,
// whose internal (*Regexp).find leaks its []byte argument. Isolating it keeps
// MatchDomainBitmapInplace's primary stack [256]byte non-escaping (0 allocs,
// 0 pool ops whenever no regexp rules are present).
var regexpDomainBufPool = sync.Pool{
	New: func() any {
		return new([256]byte)
	},
}

// Intern caches for content-addressed matcher structures. The routing,
// DNS-request and DNS-response matchers are built independently but commonly
// reference the same domain lists (e.g. geosite:cn referenced from several
// sections). Interning lets identical lists share one underlying
// trie / AC-automaton / compiled-regexp, cutting resident memory roughly by
// the overlap factor. The built structures are immutable after construction,
// so sharing them across rule indexes is safe.
//
// Keys are SHA-256 content hashes rather than the raw pattern strings: a
// large list such as geosite:cn runs into the multi-MB range as raw strings,
// which would dominate the cache entry it describes (the succinct trie itself
// is only ~800 KB). SHA-256 collisions are treated as impossible at this
// scale (~2^-128 birthday bound).
type trieInternEntry struct {
	trie *trie.Trie
	refs int
}
type acInternEntry struct {
	matcher *ahocorasick.Matcher
	refs    int
}
type regexpInternEntry struct {
	re   *regexp.Regexp
	refs int
}

// Intern entries are reference-counted: refs = number of live (matcher, rule)
// references. AhocorasickSlimtrie.Release() decrements on hot-swap so a shared
// structure is reclaimed from the cache once no matcher references it (no
// unbounded growth across reloads).
var (
	internMu     sync.Mutex
	internTries  = make(map[[32]byte]*trieInternEntry)
	internAcs    = make(map[[32]byte]*acInternEntry)
	internRegexp = make(map[string]*regexpInternEntry)
)

// hashStrings returns a canonical content hash for a sorted list of strings.
// The caller must sort strs first so the hash is order-independent.
// Batches strings into a stack buffer to avoid io.WriteString's per-string
// []byte heap allocation (sha256.Digest does not implement io.StringWriter).
func hashStrings(strs []string) [32]byte {
	h := sha256.New()
	var buf [4096]byte
	n := 0
	for _, s := range strs {
		if len(s)+1 <= len(buf)-n {
			n += copy(buf[n:], s)
			buf[n] = 0 // separator: domain strings never contain NUL
			n++
			continue
		}
		if n > 0 {
			_, _ = h.Write(buf[:n])
			n = 0
		}
		for len(s) > len(buf) {
			copy(buf[:], s[:len(buf)])
			_, _ = h.Write(buf[:])
			s = s[len(buf):]
		}
		n = copy(buf[:], s)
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

// hashBytes is the [][]byte analogue of hashStrings.
func hashBytes(strs [][]byte) [32]byte {
	h := sha256.New()
	var buf [4096]byte
	n := 0
	for _, s := range strs {
		if len(s)+1 <= len(buf)-n {
			n += copy(buf[n:], s)
			buf[n] = 0
			n++
			continue
		}
		if n > 0 {
			_, _ = h.Write(buf[:n])
			n = 0
		}
		if len(s) >= len(buf) {
			_, _ = h.Write(s)
		} else {
			n = copy(buf[:], s)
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

// internTrie returns a shared *trie.Trie for the given (already reversed)
// pattern list. It sorts and deduplicates the list in place to obtain a
// canonical, order-independent hash key, releases internMu before running
// trie.NewTriePreSorted so concurrent slots can build tries in parallel, and
// double-checks the cache on insert.
func internTrie(patterns []string) (t *trie.Trie, key [32]byte, created bool, err error) {
	slices.Sort(patterns)
	patterns = slices.Compact(patterns)
	key = hashStrings(patterns)

	internMu.Lock()
	if e, ok := internTries[key]; ok {
		e.refs++
		t = e.trie
		internMu.Unlock()
		return t, key, false, nil
	}
	internMu.Unlock()

	built, err := trie.NewTriePreSorted(patterns, ValidDomainChars)
	if err != nil {
		return nil, key, false, err
	}

	internMu.Lock()
	defer internMu.Unlock()
	if e, ok := internTries[key]; ok {
		e.refs++
		return e.trie, key, false, nil
	}
	internTries[key] = &trieInternEntry{trie: built, refs: 1}
	return built, key, true, nil
}

// internAc returns a shared *ahocorasick.Matcher for the given keyword list.
// Unlike trie.NewTrie, ahocorasick.NewMatcher does not canonicalize input
// order, so we sort and deduplicate a copy to obtain both a stable key and a
// stable build, releasing internMu during matcher construction.
func internAc(patterns [][]byte) (m *ahocorasick.Matcher, key [32]byte, created bool, err error) {
	sorted := slices.Clone(patterns)
	slices.SortFunc(sorted, bytes.Compare)
	sorted = slices.CompactFunc(sorted, bytes.Equal)
	key = hashBytes(sorted)

	internMu.Lock()
	if e, ok := internAcs[key]; ok {
		e.refs++
		m = e.matcher
		internMu.Unlock()
		return m, key, false, nil
	}
	internMu.Unlock()

	built, err := ahocorasick.NewMatcher(sorted)
	if err != nil {
		return nil, key, false, err
	}

	internMu.Lock()
	defer internMu.Unlock()
	if e, ok := internAcs[key]; ok {
		e.refs++
		return e.matcher, key, false, nil
	}
	internAcs[key] = &acInternEntry{matcher: built, refs: 1}
	return built, key, true, nil
}

// compileInternedRegexp compiles src, returning a shared *regexp.Regexp.
// regexp.Regexp is immutable and safe for concurrent use.
func compileInternedRegexp(src string) (*regexp.Regexp, error) {
	internMu.Lock()
	defer internMu.Unlock()
	if e, ok := internRegexp[src]; ok {
		e.refs++
		return e.re, nil
	}
	r, err := regexp.Compile(src)
	if err != nil {
		return nil, err
	}
	internRegexp[src] = &regexpInternEntry{re: r, refs: 1}
	return r, nil
}

func releaseTrieKeys(keys [][32]byte) {
	internMu.Lock()
	defer internMu.Unlock()
	for _, k := range keys {
		if e, ok := internTries[k]; ok {
			e.refs--
			if e.refs <= 0 {
				delete(internTries, k)
			}
		}
	}
}

func releaseAcKeys(keys [][32]byte) {
	internMu.Lock()
	defer internMu.Unlock()
	for _, k := range keys {
		if e, ok := internAcs[k]; ok {
			e.refs--
			if e.refs <= 0 {
				delete(internAcs, k)
			}
		}
	}
}

func releaseRegexpSources(sources []string) {
	internMu.Lock()
	defer internMu.Unlock()
	for _, src := range sources {
		if e, ok := internRegexp[src]; ok {
			e.refs--
			if e.refs <= 0 {
				delete(internRegexp, src)
			}
		}
	}
}

type AhocorasickSlimtrie struct {
	validAcIndexes     []int
	validTrieIndexes   []int
	validRegexpIndexes []int
	ac                 []*ahocorasick.Matcher
	trie               []*trie.Trie
	regexp             [][]*regexp.Regexp

	toBuildAc   [][][]byte
	toBuildTrie [][]string
	err         error

	// Intern keys referenced by this matcher (with multiplicity), for
	// releasing refcounts when the matcher is discarded on reload.
	trieInternKeys [][32]byte
	acInternKeys   [][32]byte
	regexpSources  []string
}

func NewAhocorasickSlimtrie(bitLength int) *AhocorasickSlimtrie {
	return &AhocorasickSlimtrie{
		ac:          make([]*ahocorasick.Matcher, bitLength),
		trie:        make([]*trie.Trie, bitLength),
		regexp:      make([][]*regexp.Regexp, bitLength),
		toBuildAc:   make([][][]byte, bitLength),
		toBuildTrie: make([][]string, bitLength),
	}
}
func (n *AhocorasickSlimtrie) AddSet(bitIndex int, patterns []string, typ consts.RoutingDomainKey) {
	if n.err != nil {
		return
	}
	// Rule indices come from len(builder.rules) and index the per-rule
	// slices allocated with bitLength. An out-of-range index would panic on
	// the slice writes below; record it as a build error so oversized
	// configurations fail with a message instead of crashing.
	if bitIndex < 0 || bitIndex >= len(n.toBuildTrie) {
		n.err = fmt.Errorf("domain rule index %d is out of range [0, %d): too many routing rules", bitIndex, len(n.toBuildTrie))
		return
	}
	// Pre-size the target slice and pack reversed lowercased trie patterns into
	// a single contiguous strings.Builder arena (1 heap allocation per AddSet
	// instead of 2-4 allocations per pattern for ToLower + anchor concat +
	// reverse in ToSuffixTrieStrings).
	switch typ {
	case consts.RoutingDomainKey_Full, consts.RoutingDomainKey_Suffix:
		isSuffix := typ == consts.RoutingDomainKey_Suffix
		totalBytes := 0
		for _, d := range patterns {
			if isSuffix && !strings.HasPrefix(d, ".") {
				totalBytes += 2 * (len(d) + 1)
			} else {
				totalBytes += len(d) + 1
			}
		}
		type span struct{ start, end int }
		var spans []span
		if isSuffix {
			spans = make([]span, 0, 2*len(patterns))
		} else {
			spans = make([]span, 0, len(patterns))
		}
		var sb strings.Builder
		sb.Grow(totalBytes)
		var revBuf [256]byte
		var heapRev []byte
	nextTriePattern:
		for _, d := range patterns {
			dLen := len(d)
			var rev []byte
			if dLen+1 <= len(revBuf) {
				rev = revBuf[:dLen+1]
			} else {
				if cap(heapRev) < dLen+1 {
					heapRev = make([]byte, dLen+1)
				}
				rev = heapRev[:dLen+1]
			}
			for i := range dLen {
				c := d[dLen-1-i]
				if c >= 'A' && c <= 'Z' {
					c += 'a' - 'A'
				}
				if isInvalidDomainPatternByte(c) {
					kind := "full"
					if isSuffix {
						kind = "suffix"
					}
					log.Warnf("DomainMatcher: skip bad %s domain: %v: unexpected char: %v", kind, strings.ToLower(d), string(c))
					continue nextTriePattern
				}
				rev[i] = c
			}
			if !isSuffix {
				// Full: reversed("^" + d) == reverse(d) + "^"
				rev[dLen] = '^'
				start := sb.Len()
				sb.Write(rev[:dLen+1])
				spans = append(spans, span{start: start, end: sb.Len()})
			} else if dLen > 0 && d[0] == '.' {
				// Suffix with leading dot: reversed(d) == reverse(d) (ends with '.')
				start := sb.Len()
				sb.Write(rev[:dLen])
				spans = append(spans, span{start: start, end: sb.Len()})
			} else {
				// Suffix without leading dot:
				//   xxx.example.com -> reverse(d) + "."
				//   example.com     -> reverse(d) + "^"
				rev[dLen] = '.'
				start := sb.Len()
				sb.Write(rev[:dLen+1])
				spans = append(spans, span{start: start, end: sb.Len()})

				rev[dLen] = '^'
				start = sb.Len()
				sb.Write(rev[:dLen+1])
				spans = append(spans, span{start: start, end: sb.Len()})
			}
		}
		arena := sb.String()
		dst := slices.Grow(n.toBuildTrie[bitIndex], len(spans))
		for _, sp := range spans {
			dst = append(dst, arena[sp.start:sp.end])
		}
		n.toBuildTrie[bitIndex] = dst
		return
	case consts.RoutingDomainKey_Keyword:
		n.toBuildAc[bitIndex] = slices.Grow(n.toBuildAc[bitIndex], len(patterns))
		for _, d := range patterns {
			n.toBuildAc[bitIndex] = append(n.toBuildAc[bitIndex], []byte(strings.ToLower(d)))
		}
		return
	case consts.RoutingDomainKey_Regex:
		n.regexp[bitIndex] = slices.Grow(n.regexp[bitIndex], len(patterns))
		for _, d := range patterns {
			r, err := compileInternedRegexp(d)
			if err != nil {
				n.err = fmt.Errorf("failed to compile regex: %v", d)
				return
			}
			n.regexp[bitIndex] = append(n.regexp[bitIndex], r)
			n.regexpSources = append(n.regexpSources, d)
		}
		return
	default:
		n.err = fmt.Errorf("unknown RoutingDomainKey: %v", typ)
		return
	}
}

// PreparedDomain holds a normalized domain string prepared for lazy per-rule
// evaluation via (*AhocorasickSlimtrie).MatchRule. Keep it on the stack.
type PreparedDomain struct {
	buf       [256]byte
	dLen      int
	hasAnchor bool
	valid     bool
}

// PrepareDomain normalizes domain into a stack-allocated PreparedDomain.
func PrepareDomain(domain string) (p PreparedDomain) {
	dLen := len(domain)
	if dLen == 0 {
		return p
	}
	// Strip trailing root dot before enforcing RFC 1035 max FQDN length (253).
	if domain[dLen-1] == '.' {
		dLen--
	}
	if dLen == 0 || dLen > 253 {
		return p
	}
	p.buf[0] = '^'
	for i := 0; i < dLen; i++ {
		c := domain[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		} else if c == '^' || c == '$' {
			p.hasAnchor = true
		}
		p.buf[i+1] = c
	}
	p.buf[dLen+1] = '$'
	p.dLen = dLen
	p.valid = true
	return p
}

// MatchRule evaluates a single domain rule index against a prepared domain.
func (n *AhocorasickSlimtrie) MatchRule(ruleIdx int, p *PreparedDomain) bool {
	if !p.valid || ruleIdx < 0 || ruleIdx >= len(n.ac) {
		return false
	}
	if !p.hasAnchor {
		if tr := n.trie[ruleIdx]; tr != nil && tr.HasSuffix(p.buf[:p.dLen+1]) {
			return true
		}
		if ac := n.ac[ruleIdx]; ac != nil && ac.Contains(p.buf[:p.dLen+2]) {
			return true
		}
	}
	if regexps := n.regexp[ruleIdx]; len(regexps) > 0 {
		regBuf := regexpDomainBufPool.Get().(*[256]byte)
		copy(regBuf[:p.dLen], p.buf[1:p.dLen+1])
		domainBytes := regBuf[:p.dLen]
		matched := false
		for _, r := range regexps {
			if r.Match(domainBytes) {
				matched = true
				break
			}
		}
		regexpDomainBufPool.Put(regBuf)
		return matched
	}
	return false
}

func (n *AhocorasickSlimtrie) MatchDomainBitmap(domain string) (bitmap []uint32) {
	N := (len(n.ac) + 31) / 32
	bitmap = make([]uint32, N)
	n.MatchDomainBitmapInplace(domain, bitmap)
	return bitmap
}
func (n *AhocorasickSlimtrie) MatchDomainBitmapInplace(domain string, bitmap []uint32) {
	N := len(n.ac) / 32
	if len(n.ac)%32 != 0 {
		N++
	}
	if len(bitmap) < N {
		return
	}
	for i := range bitmap {
		bitmap[i] = 0
	}

	var buf [256]byte
	dLen := len(domain)
	if dLen == 0 {
		return
	}
	// Strip trailing root dot before enforcing RFC 1035 max FQDN length (253).
	if domain[dLen-1] == '.' {
		dLen--
	}
	if dLen == 0 || dLen > 253 {
		return
	}
	acDomainBytes := buf[:dLen+2] // ^domain$
	acDomainBytes[0] = '^'
	hasAnchor := false
	for i := 0; i < dLen; i++ {
		c := domain[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		} else if c == '^' || c == '$' {
			hasAnchor = true
		}
		acDomainBytes[i+1] = c
	}
	acDomainBytes[dLen+1] = '$'

	// "^" and "$" are the anchors of the stored patterns and never part of a
	// name. A query carrying one would forge them -- x^example.com matched
	// full:example.com -- so such a name skips the anchored matchers. Every
	// other byte of the name stays unverified on purpose (dae#528).
	if !hasAnchor {
		// Suffix matching via backward iteration (avoids string reversal allocation).
		checkDomain := acDomainBytes[:dLen+1] // ^domain
		for _, i := range n.validTrieIndexes {
			if n.trie[i].HasSuffix(checkDomain) {
				bitmap[i>>5] |= 1 << (uint(i) & 31)
			}
		}
		// Keyword matching.
		// Add magic chars as head and tail.
		for _, i := range n.validAcIndexes {
			idx, bit := i>>5, uint(i)&31
			if bitmap[idx]&(1<<bit) != 0 {
				continue
			}
			if n.ac[i].Contains(acDomainBytes) {
				bitmap[idx] |= 1 << bit
			}
		}
	}
	// Regex matching.
	if len(n.validRegexpIndexes) > 0 {
		regBuf := regexpDomainBufPool.Get().(*[256]byte)
		copy(regBuf[:dLen], acDomainBytes[1:dLen+1])
		domainBytes := regBuf[:dLen]
		for _, i := range n.validRegexpIndexes {
			idx, bit := i>>5, uint(i)&31
			if bitmap[idx]&(1<<bit) != 0 {
				continue
			}
			for _, r := range n.regexp[i] {
				if r.Match(domainBytes) {
					bitmap[idx] |= 1 << bit
					break
				}
			}
		}
		regexpDomainBufPool.Put(regBuf)
	}
}

func ToSuffixTrieString(s string) string {
	// No need for end char "$".
	b := []byte(strings.TrimSuffix(s, "$"))
	// Reverse.
	half := len(b) / 2
	for i := range half {
		b[i], b[len(b)-i-1] = b[len(b)-i-1], b[i]
	}
	return string(b)
}
func ToSuffixTrieStrings(s []string) []string {
	to := make([]string, len(s))
	for i := range s {
		to[i] = ToSuffixTrieString(s[i])
	}
	return to
}
func (n *AhocorasickSlimtrie) Build() (err error) {
	defer func() {
		if err != nil {
			n.Release()
		}
	}()
	if n.err != nil {
		return n.err
	}
	n.validAcIndexes = make([]int, 0, len(n.toBuildAc)/8)
	n.validTrieIndexes = make([]int, 0, len(n.toBuildAc)/8)
	n.validRegexpIndexes = make([]int, 0, len(n.toBuildAc)/8)

	// Intern stats: "built" counts structures created in this Build, "reused"
	// counts structures shared from an earlier matcher build (dedup savings).
	var acBuilt, acReused, trieBuilt, trieReused int

	// Collect non-empty AC and Trie slots so multiple large rule lists (e.g.
	// geosite:cn + geosite:geolocation-!cn) build concurrently across cores.
	type buildJob struct {
		isTrie bool
		index  int
	}
	type buildOut struct {
		ac      *ahocorasick.Matcher
		tr      *trie.Trie
		key     [32]byte
		created bool
		err     error
	}
	var jobs []buildJob
	for i, toBuild := range n.toBuildAc {
		if len(toBuild) > 0 {
			jobs = append(jobs, buildJob{isTrie: false, index: i})
		}
	}
	for i, toBuild := range n.toBuildTrie {
		if len(toBuild) > 0 {
			jobs = append(jobs, buildJob{isTrie: true, index: i})
		}
	}

	outs := make([]buildOut, len(jobs))
	runJob := func(j int) {
		job := jobs[j]
		if !job.isTrie {
			m, key, created, jerr := internAc(n.toBuildAc[job.index])
			outs[j] = buildOut{ac: m, key: key, created: created, err: jerr}
			return
		}
		// AddSet already stored reversed lowercased patterns.
		t, key, created, jerr := internTrie(n.toBuildTrie[job.index])
		outs[j] = buildOut{tr: t, key: key, created: created, err: jerr}
	}

	if len(jobs) <= 1 || runtime.GOMAXPROCS(0) <= 1 {
		for j := range jobs {
			runJob(j)
		}
	} else {
		workers := min(len(jobs), min(runtime.GOMAXPROCS(0), 4))
		jobCh := make(chan int, len(jobs))
		for j := range jobs {
			jobCh <- j
		}
		close(jobCh)
		var wg sync.WaitGroup
		for range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for j := range jobCh {
					runJob(j)
				}
			}()
		}
		wg.Wait()
	}

	// Commit all acquired intern keys before checking errors so defer n.Release()
	// balances every refcount even when one slot fails.
	var firstErr error
	for j, job := range jobs {
		o := &outs[j]
		if o.err != nil {
			if firstErr == nil {
				firstErr = o.err
			}
			continue
		}
		if !job.isTrie {
			n.ac[job.index] = o.ac
			n.acInternKeys = append(n.acInternKeys, o.key)
			if o.created {
				acBuilt++
			} else {
				acReused++
			}
			n.validAcIndexes = append(n.validAcIndexes, job.index)
		} else {
			n.trie[job.index] = o.tr
			n.trieInternKeys = append(n.trieInternKeys, o.key)
			if o.created {
				trieBuilt++
			} else {
				trieReused++
			}
			n.validTrieIndexes = append(n.validTrieIndexes, job.index)
		}
	}
	if firstErr != nil {
		return firstErr
	}

	// Regexp.
	for i := range n.regexp {
		if len(n.regexp[i]) == 0 {
			continue
		}
		n.validRegexpIndexes = append(n.validRegexpIndexes, i)
	}

	// Release unused data.
	n.toBuildAc = nil
	n.toBuildTrie = nil

	log.Infof("domain matcher intern: ac=%d built/%d reused, trie=%d built/%d reused, regexp=%d rules",
		acBuilt, acReused, trieBuilt, trieReused, len(n.validRegexpIndexes))
	return nil
}

// Release decrements the intern-cache refcounts held by this matcher. Call it
// when the matcher is discarded (e.g. hot-swap on routing/DNS update) so the
// shared tries/AC-automata/regexps it referenced can be reclaimed from the
// cache once no matcher references them anymore.
func (n *AhocorasickSlimtrie) Release() {
	releaseTrieKeys(n.trieInternKeys)
	releaseAcKeys(n.acInternKeys)
	releaseRegexpSources(n.regexpSources)
	n.trieInternKeys = nil
	n.acInternKeys = nil
	n.regexpSources = nil
}

// isInvalidDomainPatternByte reports whether r may not appear in a full or
// suffix pattern. "^" is a valid trie character only because the builder adds
// it as the anchor itself: a pattern carrying its own can never match.
func isInvalidDomainPatternByte(r byte) bool {
	return r == '^' || !ValidDomainChars.IsValidChar(r)
}
