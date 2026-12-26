/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package trace

import (
	"encoding/binary"
	"strings"
)

func Htons(x uint16) uint16 {
	var data [2]byte
	binary.NativeEndian.PutUint16(data[:], x)
	return binary.BigEndian.Uint16(data[:])
}

func Ntohs(x uint16) uint16 {
	var data [2]byte
	binary.BigEndian.PutUint16(data[:], x)
	return binary.NativeEndian.Uint16(data[:])
}

func TrimNull(s string) string {
	return strings.TrimRight(s, "\x00")
}

func TcpFlags(data uint8) string {
	var buf [6]byte
	n := 0
	if data&0b00100000 != 0 {
		buf[n] = 'U'
		n++
	}
	if data&0b00010000 != 0 {
		buf[n] = '.'
		n++
	}
	if data&0b00001000 != 0 {
		buf[n] = 'P'
		n++
	}
	if data&0b00000100 != 0 {
		buf[n] = 'R'
		n++
	}
	if data&0b00000010 != 0 {
		buf[n] = 'S'
		n++
	}
	if data&0b00000001 != 0 {
		buf[n] = 'F'
		n++
	}
	return string(buf[:n])
}
