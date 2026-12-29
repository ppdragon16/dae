/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package trace

import (
	"bufio"
	"cmp"
	"os"
	"slices"

	log "github.com/daeuniverse/dae/pkg/logger"
)

type Symbol struct {
	Name string
	Addr uint64
}

var kallsyms []Symbol

func parseHexUint64(b []byte) (uint64, bool) {
	if len(b) == 0 || len(b) > 16 {
		return 0, false
	}
	var v uint64
	for _, c := range b {
		var d uint64
		switch {
		case c >= '0' && c <= '9':
			d = uint64(c - '0')
		case c >= 'a' && c <= 'f':
			d = uint64(c - 'a' + 10)
		case c >= 'A' && c <= 'F':
			d = uint64(c - 'A' + 10)
		default:
			return 0, false
		}
		v = (v << 4) | d
	}
	return v, true
}

// nextToken scans the next ASCII-whitespace-delimited token from b.
func nextToken(b []byte) (tok, rest []byte) {
	i := 0
	for i < len(b) && (b[i] == ' ' || b[i] == '\t') {
		i++
	}
	start := i
	for i < len(b) && b[i] != ' ' && b[i] != '\t' {
		i++
	}
	return b[start:i], b[i:]
}

func ReadKallsyms() {
	file, err := os.Open("/proc/kallsyms")
	if err != nil {
		log.Fatalf("failed to open /proc/kallsyms: %v", err)
	}
	defer file.Close()
	kallsyms = kallsyms[:0]
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		addrTok, rest := nextToken(scanner.Bytes())
		if len(addrTok) == 0 {
			continue
		}
		typeTok, rest := nextToken(rest)
		if len(typeTok) == 0 {
			continue
		}
		nameTok, _ := nextToken(rest)
		if len(nameTok) == 0 {
			continue
		}
		addr, ok := parseHexUint64(addrTok)
		if !ok {
			continue
		}
		// Copy only the symbol name out of scanner's reused line buffer.
		kallsyms = append(kallsyms, Symbol{Name: string(nameTok), Addr: addr})
	}
	slices.SortFunc(kallsyms, func(a, b Symbol) int {
		return cmp.Compare(a.Addr, b.Addr)
	})
}

func NearestSymbol(addr uint64) Symbol {
	if len(kallsyms) == 0 {
		// Without a table there is no nearest symbol: a /proc/kallsyms whose
		// every address is hidden (kptr_restrict) parses to no entry at all,
		// and the lookups below would index kallsyms[-1] and panic. Callers
		// render the zero Symbol as an unknown address.
		return Symbol{}
	}
	idx, _ := slices.BinarySearchFunc(kallsyms, addr, func(x Symbol, addr uint64) int { return cmp.Compare(x.Addr, addr) })
	if idx == len(kallsyms) {
		return kallsyms[idx-1]
	}
	if kallsyms[idx].Addr == addr {
		return kallsyms[idx]
	}
	if idx == 0 {
		return kallsyms[0]
	}
	return kallsyms[idx-1]
}
