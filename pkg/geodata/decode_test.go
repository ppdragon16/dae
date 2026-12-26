// SPDX-License-Identifier: AGPL-3.0-only

package geodata

import (
	"bytes"
	"errors"
	"testing"
)

func TestEmitBytesCorruptedLengthNoInfiniteLoopAndShortReads(t *testing.T) {
	// Outer tag=0x0a, outer len=2 (< inner headerLen = 1 + 1 + 2 = 4),
	// inner tag=0x0a, inner len=2, code="US" (unmatched when searching "CN").
	// Previously offset = 2 - 2 - 1 - 1 = -2 caused an infinite backward-seek loop.
	corrupt := []byte{0x0a, 0x02, 0x0a, 0x02, 'U', 'S'}
	if _, err := emitBytesReaderAt(bytes.NewReader(corrupt), "CN"); !errors.Is(err, errInvalidGeodataVarintLength) {
		t.Fatalf("corrupt geodata err = %v, want errInvalidGeodataVarintLength", err)
	}

	valid := []byte{0x0a, 0x04, 0x0a, 0x02, 'C', 'N'}
	got, err := emitBytesReaderAt(bytes.NewReader(valid), "cn")
	if err != nil {
		t.Fatalf("emitBytesReaderAt failed: %v", err)
	}
	if !bytes.Equal(got, []byte{0x0a, 0x02, 'C', 'N'}) {
		t.Fatalf("got %x, want 0a02434e", got)
	}
}
