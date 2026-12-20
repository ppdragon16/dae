// SPDX-License-Identifier: AGPL-3.0-only

package fastlog

import (
	"strings"
	"testing"
)

func TestAppendStrAndPnameEscapeQuotesAndNewlines(t *testing.T) {
	got := string(appendStr(nil, "d", "evil.com\"\nlevel=error msg=\"injected"))
	if strings.ContainsAny(got, "\n\r") {
		t.Fatalf("appendStr allowed raw newline injection: %q", got)
	}
	if !strings.Contains(got, `\"`) || !strings.Contains(got, `\n`) {
		t.Fatalf("appendStr did not escape quote/newline: %q", got)
	}

	var pname [16]uint8
	copy(pname[:], "p\"\nfake")
	gotPname := string(appendPnameField(nil, pname))
	if strings.ContainsAny(gotPname, "\n\r") {
		t.Fatalf("appendPnameField allowed raw newline injection: %q", gotPname)
	}
	if !strings.Contains(gotPname, `\"`) || !strings.Contains(gotPname, `\n`) {
		t.Fatalf("appendPnameField did not escape quote/newline: %q", gotPname)
	}
}
