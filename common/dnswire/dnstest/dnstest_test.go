/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package dnstest

import (
	"bytes"
	"net"
	"testing"

	"github.com/daeuniverse/dae/common/dnswire"
)

func TestRoundtripWithOPTAndECS(t *testing.T) {
	ecs := ECSOption(1, 24, net.IPv4(198, 51, 100, 0))
	cookie := CookieOption("0123456789abcdef")
	opt := OPT(1232, true, ecs, cookie)
	raw := MustPackQuery(t, "example.com.", dnswire.TypeA, opt)

	got := MustUnpack(t, raw)
	if len(got.Question) != 1 || got.Question[0].Name != "example.com." {
		t.Fatalf("unexpected question: %+v", got.Question)
	}
	optGot := got.IsEdns0()
	if optGot == nil || optGot.UDPSize() != 1232 || !optGot.Do() {
		t.Fatalf("unexpected OPT: %+v", optGot)
	}
	opts, err := optGot.EDNS0Options()
	if err != nil || len(opts) != 2 {
		t.Fatalf("EDNS0Options = (%v, %v)", opts, err)
	}
	parsed, ok := ParseECS(opts[0])
	if !ok || parsed.Family != 1 || parsed.SourceNetmask != 24 || !parsed.Address.Equal(net.IPv4(198, 51, 100, 0)) {
		t.Fatalf("unexpected ECS: %+v (ok=%v)", parsed, ok)
	}
	if opts[1].Code != dnswire.EDNS0COOKIE || !bytes.Equal(opts[1].Data, cookie.Data) {
		t.Fatalf("unexpected cookie: %+v", opts[1])
	}
}

func TestOPTPreservesZeroUDPSize(t *testing.T) {
	opt := OPT(0, false, ECSOption(1, 24, net.IPv4(203, 0, 113, 0)))
	raw := MustPackQuery(t, "example.com.", dnswire.TypeA, opt)
	got := MustUnpack(t, raw)
	if got.IsEdns0() == nil || got.IsEdns0().UDPSize() != 0 {
		t.Fatalf("expected UDPSize 0 to be preserved, got %+v", got.IsEdns0())
	}
}

func TestUnpackRejectsTrailingAndBadOPT(t *testing.T) {
	raw := MustPackQuery(t, "example.com.", dnswire.TypeA)
	if _, err := Unpack(append(raw, 0x00)); err == nil {
		t.Fatal("expected error for trailing byte")
	}
	badOPT := append(append([]byte(nil), raw...), 0x00, 0, byte(dnswire.TypeOPT), 0x04, 0xd2, 0, 0, 0, 0, 0, 2, 0, 8)
	badOPT[11] = 1 // ARCOUNT=1
	if _, err := Unpack(badOPT); err == nil {
		t.Fatal("expected error for truncated EDNS0 option")
	}
}
