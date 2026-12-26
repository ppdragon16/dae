/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package bitlist

import (
	"fmt"
	"math/bits"
	"slices"
)

// CompactBitList allows your units to be of arbitrary bit size.
type CompactBitList struct {
	unitBitSize int
	b           []uint16
	unitNum     int
}

func NewCompactBitList(unitBitSize int) *CompactBitList {
	return &CompactBitList{
		unitBitSize: unitBitSize,
		b:           make([]uint16, 0, 8),
	}
}

// NewCompactBitListWithCap creates a CompactBitList pre-sized to hold unitCap
// units without reallocation.
func NewCompactBitListWithCap(unitBitSize, unitCap int) *CompactBitList {
	wordCap := 8
	if unitCap > 0 {
		wordCap = max(1, (unitCap*unitBitSize+15)/16)
	}
	return &CompactBitList{
		unitBitSize: unitBitSize,
		b:           make([]uint16, 0, wordCap),
	}
}

// Reserve pre-allocates the underlying buffer so that unitNum units can be
// appended without further reallocation. It is a no-op for non-positive counts
// and when the buffer already has enough space.
func (m *CompactBitList) Reserve(unitNum int) {
	if unitNum <= 0 {
		return
	}
	need := (unitNum*m.unitBitSize + 15) / 16
	if d := need - len(m.b); d > 0 {
		m.b = slices.Grow(m.b, d)
	}
}

// Set writes the unitBitSize-bit value v at unit index iUnit using word-level
// bitmask writes rather than per-bit loops.
func (m *CompactBitList) Set(iUnit int, v uint64) {
	if bits.Len64(v) > m.unitBitSize {
		panic(fmt.Sprintf("value %v exceeds unit bit size", v))
	}
	m.growByUnitIndex(iUnit)
	b := m.b
	bitPos := iUnit * m.unitBitSize
	i := bitPos >> 4
	j := bitPos & 15
	rem := m.unitBitSize
	for rem > 0 {
		avail := 16 - j
		if rem <= avail {
			mask := uint16((uint32(1)<<rem - 1) << j)
			b[i] = (b[i] &^ mask) | (uint16(v) << j)
			break
		}
		mask := uint16(0xffff) << j
		b[i] = (b[i] &^ mask) | (uint16(v) << j)
		v >>= avail
		rem -= avail
		i++
		j = 0
	}
	if iUnit+1 > m.unitNum {
		m.unitNum = iUnit + 1
	}
}

func (m *CompactBitList) Get(iUnit int) (v uint64) {
	bitBoundary := (iUnit + 1) * m.unitBitSize
	if len(m.b)*16 < bitBoundary {
		return 0
	}

	b := m.b
	bitPos := iUnit * m.unitBitSize
	i := bitPos >> 4
	j := bitPos & 15

	// Fast path: value fits in single uint16.
	if j+m.unitBitSize <= 16 {
		return uint64((b[i] >> j) & (1<<m.unitBitSize - 1))
	}

	v = uint64(b[i] >> j)
	offset := 16 - j
	i++
	unitToTravel := m.unitBitSize - offset
	for ; unitToTravel >= 16; unitToTravel, i, offset = unitToTravel-16, i+1, offset+16 {
		v |= uint64(b[i]) << offset
	}
	if unitToTravel > 0 {
		v |= uint64(b[i]&((1<<unitToTravel)-1)) << offset
	}
	return v
}

func (m *CompactBitList) Append(v uint64) {
	m.Set(m.unitNum, v)
}

func (m *CompactBitList) growByUnitIndex(i int) {
	if bitBoundary := (i + 1) * m.unitBitSize; len(m.b)*16 < bitBoundary {
		oldLen := len(m.b)
		need := (bitBoundary + 15) / 16
		m.b = slices.Grow(m.b, need-oldLen)[:need]
		clear(m.b[oldLen:need])
	}
}

func (m *CompactBitList) Tighten() {
	if cap(m.b) == len(m.b) {
		return
	}
	a := make([]uint16, len(m.b))
	copy(a, m.b)
	m.b = a
}

func (m *CompactBitList) Raw() []uint16 {
	return m.b
}
