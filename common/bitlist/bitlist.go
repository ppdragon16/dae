/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package bitlist

import (
	"fmt"
	"math/bits"

	"github.com/daeuniverse/dae/pkg/anybuffer"
)

// CompactBitList allows your units to be of arbitrary bit size.
type CompactBitList struct {
	unitBitSize int
	b           *anybuffer.Buffer[uint16]
	unitNum     int
}

func NewCompactBitList(unitBitSize int) *CompactBitList {
	return &CompactBitList{
		unitBitSize: unitBitSize,
		b:           anybuffer.NewBuffer[uint16](8),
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
		b:           anybuffer.NewBuffer[uint16](wordCap),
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
	if d := need - m.b.Len(); d > 0 {
		m.b.Grow(d)
	}
}

// Set writes the unitBitSize-bit value v at unit index iUnit using word-level
// bitmask writes rather than per-bit loops.
func (m *CompactBitList) Set(iUnit int, v uint64) {
	if bits.Len64(v) > m.unitBitSize {
		panic(fmt.Sprintf("value %v exceeds unit bit size", v))
	}
	m.growByUnitIndex(iUnit)
	b := m.b.Slice()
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
	if m.b.Len()*16 < bitBoundary {
		return 0
	}

	b := m.b.Slice()
	i := iUnit * m.unitBitSize / 16
	j := iUnit * m.unitBitSize % 16

	// Fast path: value fits in single uint16.
	if j+m.unitBitSize <= 16 {
		return uint64((b[i] >> j) & (1<<m.unitBitSize - 1))
	}

	var val uint16
	byteSpace := 16 - j
	// 11111111
	//      |
	//      j   byteSpace = 6, unitBitSize = 2
	//     11   We only copy those 2 bits, so we left shift 4 and right shift 4+2.
	if byteSpace > m.unitBitSize {
		toTrimLeft := byteSpace - m.unitBitSize
		return uint64((b[i] << toTrimLeft) >> (toTrimLeft + j))
	} else {
		// Trim right only.
		val = b[i] >> j
	}
	v |= uint64(val)

	offset := 16 - j
	i++
	// Now we have multiple of 16 bits spaces to move.
	unitToTravel := m.unitBitSize - offset
	for ; unitToTravel >= 16; unitToTravel, i, offset = unitToTravel-16, i+1, offset+16 {
		// 11111111
		//        |
		//        p
		// 11111111 We copy whole 16 bits
		v |= uint64(b[i]) << offset
	}
	if unitToTravel == 0 {
		return v
	}

	// 11111111
	//        |
	//        p   unitToTravel = 3
	//      111   We only copy those 3 bits, so we left shift 5 and right shift 5.
	toTrimLeft := 16 - unitToTravel
	if offset > toTrimLeft {
		v |= uint64(b[i]<<toTrimLeft) << (offset - toTrimLeft)
	} else {
		v |= uint64(b[i]<<toTrimLeft) >> (toTrimLeft - offset)
	}
	return v
}

func (m *CompactBitList) Append(v uint64) {
	m.Set(m.unitNum, v)
}

func (m *CompactBitList) growByUnitIndex(i int) {
	if bitBoundary := (i + 1) * m.unitBitSize; m.b.Len()*16 < bitBoundary {
		needBytes := bitBoundary / 16
		if bitBoundary%16 != 0 {
			needBytes++
		}
		m.b.Extend(needBytes - m.b.Len())
	}
}

func (m *CompactBitList) Tighten() {
	if m.b.Cap() == m.b.Len() {
		return
	}
	a := make([]uint16, m.b.Len())
	copy(a, m.b.Slice())
	m.b = anybuffer.NewBufferFrom(a)
}

func (m *CompactBitList) Raw() []uint16 {
	return m.b.Slice()
}
