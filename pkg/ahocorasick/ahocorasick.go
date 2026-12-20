/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

// Package ahocorasick implements Aho-Corasick string matching against []byte.
// It is a compact rewrite of github.com/v2rayA/ahocorasick-domain: the
// original node carried two 41-element pointer arrays (child + fails, ~656
// bytes per node). This version stores sparse children as (char, index) edges
// and the goto table as a flat []int32, cutting each node from ~704 bytes to
// ~24 bytes while preserving the exact matching semantics.
package ahocorasick

import (
	"fmt"
)

// table maps a byte to a compact alphabet index (0..N-1); invalid bytes map
// to 0.
var table = [256]byte{
	97:  0,
	98:  1,
	99:  2,
	100: 3,
	101: 4,
	102: 5,
	103: 6,
	104: 7,
	105: 8,
	106: 9,
	107: 10,
	108: 11,
	109: 12,
	110: 13,
	111: 14,
	112: 15,
	113: 16,
	114: 17,
	115: 18,
	116: 19,
	117: 20,
	118: 21,
	119: 22,
	120: 23,
	121: 24,
	122: 25,
	'-': 26,
	'.': 27,
	'^': 28,
	'$': 29,
	'1': 30,
	'2': 31,
	'3': 32,
	'4': 33,
	'5': 34,
	'6': 35,
	'7': 36,
	'8': 37,
	'9': 38,
	'0': 39,
	'_': 40,
	// Do not forget to modify N below.
}

const N = 41

func IsValidChar(b byte) bool {
	return table[b] > 0 || b == 'a'
}

// dfaMaxStates is the state-count threshold below which Matcher compiles into
// a complete next-state int16 DFA (82 B/state, 0 pointers, 1 array load/byte).
// Above this threshold it compiles into a zero-pointer flat CSR automaton
// (~14 B/state, 0 pointers).
const dfaMaxStates = 4096

// buildEdge is a temporary transition used only during construction.
type buildEdge struct {
	char byte
	next int32
}

// buildNode is a temporary trie state discarded once the final automaton is built.
type buildNode struct {
	output   bool
	fail     int32
	children []buildEdge
}

// Matcher is a zero-pointer Aho-Corasick automaton.
//
// Small/medium keyword sets (<= dfaMaxStates states) use a dense []int16 DFA
// where match transitions are encoded as -1. Large sets use flat CSR arrays
// with sorted per-state edges, fail links, and a match bitset. Both forms
// contain zero GC-scanned pointers.
type Matcher struct {
	rootMatch bool

	// Small/medium automaton (<= dfaMaxStates): dfa[state*N + charIdx] is the
	// next state index, or -1 when the transition enters a match state.
	dfa []int16

	// Large automaton (> dfaMaxStates): zero-pointer flat CSR representation.
	childStart []int32
	edgeChars  []byte
	edgeNext   []int32
	fail       []int32
	match      []uint64
}

func findBuildChild(nodes []buildNode, n int32, c byte) int32 {
	for _, e := range nodes[n].children {
		if e.char == c {
			return e.next
		}
	}
	return -1
}

func (m *Matcher) build(dictionary [][]byte) error {
	maxStates := 1
	for _, blice := range dictionary {
		maxStates += len(blice)
	}
	nodes := make([]buildNode, 1, maxStates) // root = 0

	// Build temporary trie.
	for _, blice := range dictionary {
		n := int32(0)
		for _, b := range blice {
			if !IsValidChar(b) {
				return fmt.Errorf("char out of range: %c", b)
			}
			next := findBuildChild(nodes, n, b)
			if next < 0 {
				next = int32(len(nodes))
				nodes = append(nodes, buildNode{})
				nodes[n].children = append(nodes[n].children, buildEdge{char: b, next: next})
			}
			n = next
		}
		nodes[n].output = true
	}

	numStates := len(nodes)
	isMatch := make([]bool, numStates)
	isMatch[0] = nodes[0].output
	m.rootMatch = nodes[0].output

	// BFS to compute fail links and propagate match flags along fail chains.
	queue := make([]int32, 0, numStates)
	for _, e := range nodes[0].children {
		nodes[e.next].fail = 0
		isMatch[e.next] = nodes[e.next].output || isMatch[0]
		queue = append(queue, e.next)
	}
	for head := 0; head < len(queue); head++ {
		n := queue[head]
		for _, e := range nodes[n].children {
			c := e.next
			f := nodes[n].fail
			for f != 0 && findBuildChild(nodes, f, e.char) < 0 {
				f = nodes[f].fail
			}
			if child := findBuildChild(nodes, f, e.char); child >= 0 {
				nodes[c].fail = child
			} else {
				nodes[c].fail = 0
			}
			isMatch[c] = nodes[c].output || isMatch[nodes[c].fail]
			queue = append(queue, c)
		}
	}

	if numStates <= dfaMaxStates {
		// Complete next-state DFA via O(numStates * N) BFS DP.
		dfa := make([]int16, numStates*N)
		for _, e := range nodes[0].children {
			cIdx := int(table[e.char])
			if isMatch[e.next] {
				dfa[cIdx] = -1
			} else {
				dfa[cIdx] = int16(e.next)
			}
		}
		for _, s := range queue {
			f := int(nodes[s].fail)
			base := int(s) * N
			copy(dfa[base:base+N], dfa[f*N:f*N+N])
			for _, e := range nodes[s].children {
				cIdx := int(table[e.char])
				if isMatch[e.next] {
					dfa[base+cIdx] = -1
				} else {
					dfa[base+cIdx] = int16(e.next)
				}
			}
		}
		m.dfa = dfa
		return nil
	}

	// Large automaton: flatten into zero-pointer CSR arrays.
	totalEdges := numStates - 1
	childStart := make([]int32, numStates+1)
	edgeChars := make([]byte, totalEdges)
	edgeNext := make([]int32, totalEdges)
	fail := make([]int32, numStates)
	match := make([]uint64, (numStates+63)/64)

	pos := 0
	for s := 0; s < numStates; s++ {
		childStart[s] = int32(pos)
		fail[s] = nodes[s].fail
		if isMatch[s] {
			match[s>>6] |= 1 << uint(s&63)
		}
		children := nodes[s].children
		// Sort children by byte so lookup can early-exit or binary-search.
		for i := 1; i < len(children); i++ {
			key := children[i]
			j := i - 1
			for j >= 0 && children[j].char > key.char {
				children[j+1] = children[j]
				j--
			}
			children[j+1] = key
		}
		for _, e := range children {
			edgeChars[pos] = e.char
			edgeNext[pos] = e.next
			pos++
		}
	}
	childStart[numStates] = int32(pos)

	m.childStart = childStart
	m.edgeChars = edgeChars
	m.edgeNext = edgeNext
	m.fail = fail
	m.match = match
	return nil
}

// NewMatcher creates a Matcher used to match against a set of blices.
func NewMatcher(dictionary [][]byte) (m *Matcher, err error) {
	m = new(Matcher)
	if err = m.build(dictionary); err != nil {
		return nil, err
	}
	return m, nil
}

func (m *Matcher) findChildCSR(n int32, b byte) int32 {
	lo := m.childStart[n]
	hi := m.childStart[n+1]
	if hi-lo <= 8 {
		for i := lo; i < hi; i++ {
			c := m.edgeChars[i]
			if c == b {
				return m.edgeNext[i]
			}
			if c > b {
				return -1
			}
		}
		return -1
	}
	for lo < hi {
		mid := int32(uint32(lo+hi) >> 1)
		c := m.edgeChars[mid]
		if c < b {
			lo = mid + 1
		} else if c > b {
			hi = mid
		} else {
			return m.edgeNext[mid]
		}
	}
	return -1
}

// Contains returns true if any dictionary blice is a substring of in.
//
// Unlike the original v2rayA/ahocorasick-domain, bytes outside the valid
// alphabet are NOT collapsed to 'a'. Invalid bytes reset the automaton to the
// root state — consistent with Trie.HasSuffix, which also rejects them.
func (m *Matcher) Contains(in []byte) bool {
	if m.rootMatch {
		return true
	}
	if dfa := m.dfa; len(dfa) > 0 {
		n := int32(0)
		for _, b := range in {
			c := table[b]
			if c == 0 && b != 'a' {
				n = 0
				continue
			}
			next := dfa[int(n)*N+int(c)]
			if next < 0 {
				return true
			}
			n = int32(next)
		}
		return false
	}

	n := int32(0)
	for _, b := range in {
		if !IsValidChar(b) {
			n = 0
			continue
		}
		for {
			if next := m.findChildCSR(n, b); next >= 0 {
				n = next
				if (m.match[n>>6] & (1 << uint(n&63))) != 0 {
					return true
				}
				break
			}
			if n == 0 {
				break
			}
			n = m.fail[n]
		}
	}
	return false
}
