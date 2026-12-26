/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

// Modified from https://github.com/v2fly/v2ray-core/blob/42b166760b2ba8d984e514b830fcd44e23728e43/infra/conf/geodata/memconservative

package geodata

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"google.golang.org/protobuf/encoding/protowire"
)

var (
	errFailedToReadBytes            = errors.New("failed to read bytes")
	errFailedToReadExpectedLenBytes = errors.New("failed to read expected length of bytes")
	errInvalidGeodataFile           = errors.New("invalid geodata file")
	errInvalidGeodataVarintLength   = errors.New("invalid geodata varint length")
	errCodeNotFound                 = errors.New("code not found")
)

// maxGeoEntryLength bounds a single varint-declared record length so that a
// corrupted or hostile .dat file cannot request a huge allocation.
const maxGeoEntryLength = 1 << 28 // 256 MiB

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func equalFoldASCII(b []byte, s string) bool {
	if len(b) != len(s) {
		return false
	}
	for i := 0; i < len(b); i++ {
		cb := b[i]
		cs := s[i]
		if cb == cs {
			continue
		}
		if cb >= 'A' && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		if cs >= 'A' && cs <= 'Z' {
			cs += 'a' - 'A'
		}
		if cb != cs {
			return false
		}
	}
	return true
}

func emitBytesReaderAt(ra io.ReaderAt, code string) ([]byte, error) {
	codeASCII := isASCII(code)
	var hdr [64]byte
	var off int64

	for {
		n, err := ra.ReadAt(hdr[:], off)
		if n == 0 {
			if err == io.EOF {
				return nil, errCodeNotFound
			}
			return nil, errFailedToReadBytes
		}
		if err != nil && err != io.EOF {
			return nil, errFailedToReadBytes
		}
		buf := hdr[:n]

		// Outer field 1 tag: (1 << 3) | 2 = 0x0a.
		if buf[0] != 0x0a {
			return nil, errInvalidGeodataFile
		}
		geoDataLen, outerVarintLen := protowire.ConsumeVarint(buf[1:])
		if outerVarintLen < 0 || geoDataLen > maxGeoEntryLength {
			return nil, errInvalidGeodataVarintLength
		}

		entryRel := 1 + outerVarintLen
		entryStart := off + int64(entryRel)
		if geoDataLen == 0 {
			return nil, errInvalidGeodataVarintLength
		}

		// Inner field 1 tag: 0x0a.
		if entryRel >= len(buf) {
			return nil, errFailedToReadExpectedLenBytes
		}
		if buf[entryRel] != 0x0a {
			return nil, errInvalidGeodataFile
		}
		codeLen, codeVarintLen := protowire.ConsumeVarint(buf[entryRel+1:])
		if codeVarintLen < 0 || codeLen > maxGeoEntryLength {
			return nil, errInvalidGeodataVarintLength
		}

		headerLen := 1 + uint64(codeVarintLen) + codeLen
		if geoDataLen < headerLen {
			return nil, errInvalidGeodataVarintLength
		}

		codeRel := entryRel + 1 + codeVarintLen
		codeStart := entryStart + 1 + int64(codeVarintLen)

		matched := false
		if !codeASCII || codeLen == uint64(len(code)) {
			var codeBytes []byte
			if uint64(codeRel)+codeLen <= uint64(len(buf)) {
				codeBytes = buf[codeRel : uint64(codeRel)+codeLen]
			} else {
				codeBytes = make([]byte, codeLen)
				cn, cerr := ra.ReadAt(codeBytes, codeStart)
				if uint64(cn) < codeLen {
					if cerr == io.EOF || cerr == io.ErrUnexpectedEOF {
						return nil, errFailedToReadExpectedLenBytes
					}
					return nil, errFailedToReadBytes
				}
			}
			if codeASCII {
				matched = equalFoldASCII(codeBytes, code)
			} else {
				matched = strings.EqualFold(string(codeBytes), code)
			}
		}

		if matched {
			result := make([]byte, geoDataLen)
			if uint64(entryRel)+geoDataLen <= uint64(len(buf)) {
				copy(result, buf[entryRel:uint64(entryRel)+geoDataLen])
				return result, nil
			}
			rn, rerr := ra.ReadAt(result, entryStart)
			if uint64(rn) < geoDataLen {
				if rerr == io.EOF || rerr == io.ErrUnexpectedEOF {
					return nil, errFailedToReadExpectedLenBytes
				}
				return nil, errFailedToReadBytes
			}
			return result, nil
		}

		off = entryStart + int64(geoDataLen)
	}
}

func Decode(filename, code string) ([]byte, error) {
	f, err := os.Open(filename)
	if err != nil {
		return nil, fmt.Errorf("failed to open file: %v: %w", filename, err)
	}
	defer f.Close()

	geoBytes, err := emitBytesReaderAt(f, code)
	if err != nil {
		return nil, err
	}
	return geoBytes, nil
}
