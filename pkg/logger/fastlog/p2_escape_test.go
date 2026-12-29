// SPDX-License-Identifier: AGPL-3.0-only

package fastlog

import (
	"bytes"
	"net/netip"
	"strings"
	"testing"
	"unicode/utf8"

	log "github.com/daeuniverse/dae/pkg/logger"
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

func TestTruncatedUTF8PnameAndUntrustedDialTargetPassByteValidator(t *testing.T) {
	// Simulate Linux TASK_COMM_LEN (15 bytes + NUL) truncating a 3-byte UTF-8 rune.
	var pname [16]uint8
	copy(pname[:15], "中文进程名称测试"[:15])
	gotPname := appendPnameField(nil, pname)
	if !utf8.Valid(gotPname) {
		t.Fatalf("appendPnameField produced invalid UTF-8: %q", gotPname)
	}

	var out bytes.Buffer
	oldOverride := override.Load()
	oldLvl := log.GetLevel()
	Configure(&out)
	// Override logger must respect its own level even if StandardLogger is higher.
	log.SetLevel(log.WarnLevel)
	defer func() {
		override.Store(oldOverride)
		log.SetLevel(oldLvl)
	}()

	src := netip.MustParseAddrPort("127.0.0.1:12345")
	dst := netip.MustParseAddrPort("1.1.1.1:443")
	LogDial(src, dst, "tcp4", "bad\"name\n\xff.example", pname, [6]uint8{1, 2, 3, 4, 5, 6},
		10, 2, 0, false, false, "1.1.1.1:443", false, "proxy", "min", "n1", "", "", "")
	line := out.String()
	if line == "" {
		t.Fatal("LogDial line was dropped by ByteValidator")
	}
	if strings.Count(line, "\n") != 1 {
		t.Fatalf("LogDial line contained injected newline: %q", line)
	}
}
