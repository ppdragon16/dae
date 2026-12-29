/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package fastlog

import (
	"bytes"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	log "github.com/daeuniverse/dae/pkg/logger"
)

func mustAddrPort(s string) netip.AddrPort {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		panic(err)
	}
	return ap
}

func makePname(s string) [16]uint8 {
	var p [16]uint8
	copy(p[:], s)
	return p
}

func makeMac(s string) [6]uint8 {
	// Parse "aa:bb:cc:dd:ee:ff" format with simple hex decode
	var mac [6]uint8
	for i := 0; i < 6 && i*3+2 <= len(s); i++ {
		hi := s[i*3]
		lo := s[i*3+1]
		if hi >= 'a' {
			hi -= 'a' - 10
		} else if hi >= 'A' {
			hi -= 'A' - 10
		} else {
			hi -= '0'
		}
		if lo >= 'a' {
			lo -= 'a' - 10
		} else if lo >= 'A' {
			lo -= 'A' - 10
		} else {
			lo -= '0'
		}
		mac[i] = hi<<4 | lo
	}
	return mac
}

func TestLogDialFormat(t *testing.T) {
	var buf bytes.Buffer
	Configure(&buf)

	LogDial(
		mustAddrPort("192.168.1.1:54321"),
		mustAddrPort("1.2.3.4:443"),
		"tcp4", "example.com",
		makePname("curl"), makeMac("aa:bb:cc:dd:ee:ff"),
		1234, 2, 0,
		false, // controlPlaneRoute
		false, // fallbackIpVersion
		"1.2.3.4:443",
		false, // fallback
		"my-out", "min_moving_avg", "my-dialer",
		"", "", "",
	)

	output := buf.String()
	t.Logf("LogDial output:\n%s", output)

	checks := []string{
		`level=info`,
		`[TCP4] 192.168.1.1:54321 <-> example.com:443`,
		`network=tcp4`,
		`sniffed=example.com`,
		`ip="1.2.3.4:443"`,
		`pid=1234`,
		`ifindex=2`,
		`dscp=0`,
		`pname=curl`,
		`mac="aa:bb:cc:dd:ee:ff"`,
		`outbound=my-out`,
		`policy="min_moving_avg"`,
		`dialer=my-dialer`,
	}
	for _, check := range checks {
		if !strings.Contains(output, check) {
			t.Errorf("output missing %q", check)
		}
	}

	if !strings.Contains(output, `time="`) {
		t.Error("output missing time=\" prefix")
	}
}

func TestLogDialFallback(t *testing.T) {
	var buf bytes.Buffer
	Configure(&buf)

	LogDial(
		mustAddrPort("192.168.1.1:54321"),
		mustAddrPort("1.2.3.4:443"),
		"tcp4", "example.com",
		makePname("curl"), makeMac("aa:bb:cc:dd:ee:ff"),
		1234, 2, 0,
		false, // controlPlaneRoute
		false, // fallbackIpVersion
		"1.2.3.4:443",
		true,                               // fallback
		"fb-out", "fb-policy", "fb-dialer", // the group that actually serves
		"orig-out", "orig-policy", "fb-dialer", // the group routing chose
	)

	output := buf.String()
	t.Logf("LogDial fallback output:\n%s", output)

	checks := []string{
		`<-(fallback)->`,
		// The serving side is reported too, so consumers that key on
		// outbound/dialer (the log panel) still see the row.
		`outbound=fb-out`,
		`policy=fb-policy`,
		`dialer=fb-dialer`,
		`originalOutbound=orig-out`,
		`originalPolicy=orig-policy`,
		`fallbackDialer=fb-dialer`,
	}
	for _, check := range checks {
		if !strings.Contains(output, check) {
			t.Errorf("output missing %q", check)
		}
	}
	if strings.Contains(output, ` outbound=orig-out`) {
		t.Error("fallback output must not report the routed group as the serving outbound")
	}
}

func TestLogDialControlPlaneRoute(t *testing.T) {
	var buf bytes.Buffer
	Configure(&buf)

	LogDial(
		mustAddrPort("192.168.1.1:54321"),
		mustAddrPort("1.2.3.4:443"),
		"tcp4", "example.com",
		makePname("curl"), makeMac("aa:bb:cc:dd:ee:ff"),
		1234, 2, 0,
		true, // controlPlaneRoute
		false,
		"1.2.3.4:443",
		false,
		"my-out", "min_moving_avg", "my-dialer",
		"", "", "",
	)

	output := buf.String()
	if !strings.Contains(output, `controlPlaneRoute=true`) {
		t.Errorf("output missing controlPlaneRoute=true:\n%s", output)
	}
}

func TestLogDialFallbackIpVersion(t *testing.T) {
	var buf bytes.Buffer
	Configure(&buf)

	LogDial(
		mustAddrPort("192.168.1.1:54321"),
		mustAddrPort("1.2.3.4:443"),
		"tcp4", "example.com",
		makePname("curl"), makeMac("aa:bb:cc:dd:ee:ff"),
		1234, 2, 0,
		false, // controlPlaneRoute
		true,  // fallbackIpVersion
		"1.2.3.4:443",
		false,
		"my-out", "min_moving_avg", "my-dialer",
		"", "", "",
	)

	output := buf.String()
	if !strings.Contains(output, `[TCP4 (fallback)]`) {
		t.Errorf("output missing fallback IP version label:\n%s", output)
	}
}

func TestLogDnsResponseFormat(t *testing.T) {
	var buf bytes.Buffer
	Configure(&buf)

	LogDnsResponse(
		mustAddrPort("192.168.1.1:54321"),
		mustAddrPort("8.8.8.8:53"),
		false,                      // not TCP
		mustAddrPort("8.8.8.8:53"), // same as dst
		"",                         // not a static answer
		"udp4", "my-out", "min_moving_avg", "my-dialer",
		"example.com", 1,
		makePname("curl"), makeMac("aa:bb:cc:dd:ee:ff"),
		1234, 2, 0,
		true, // accepted
	)

	output := buf.String()
	t.Logf("LogDnsResponse output:\n%s", output)

	checks := []string{
		`level=info`,
		`[DNS] 192.168.1.1:54321 <-> 8.8.8.8:53`,
		`network=udp4`,
		`outbound=my-out`,
		`policy="min_moving_avg"`,
		`dialer=my-dialer`,
		`qname=example.com`,
		`qtype=1`,
		`pid=1234`,
		`ifindex=2`,
		`dscp=0`,
		`pname=curl`,
		`mac="aa:bb:cc:dd:ee:ff"`,
	}
	for _, check := range checks {
		if !strings.Contains(output, check) {
			t.Errorf("output missing %q", check)
		}
	}
}

func TestLogDnsResponseTcp(t *testing.T) {
	var buf bytes.Buffer
	Configure(&buf)

	LogDnsResponse(
		mustAddrPort("192.168.1.1:54321"),
		mustAddrPort("8.8.8.8:53"),
		true, // TCP
		mustAddrPort("8.8.8.8:53"),
		"", // not a static answer
		"tcp4", "my-out", "min_moving_avg", "my-dialer",
		"example.com", 1,
		makePname("curl"), makeMac("aa:bb:cc:dd:ee:ff"),
		1234, 2, 0,
		true,
	)

	output := buf.String()
	if !strings.Contains(output, `[DNS(TCP)]`) {
		t.Errorf("output missing [DNS(TCP)]:\n%s", output)
	}
}

func TestLogDnsResponseDifferentTarget(t *testing.T) {
	var buf bytes.Buffer
	Configure(&buf)

	// actual target differs from original dst
	LogDnsResponse(
		mustAddrPort("192.168.1.1:54321"),
		mustAddrPort("8.8.8.8:53"),
		false,
		mustAddrPort("1.1.1.1:53"), // different actual target
		"",                         // not a static answer
		"udp4", "my-out", "min_moving_avg", "my-dialer",
		"example.com", 1,
		makePname("curl"), makeMac("aa:bb:cc:dd:ee:ff"),
		1234, 2, 0,
		true,
	)

	output := buf.String()
	if !strings.Contains(output, `1.1.1.1:53 (8.8.8.8:53)`) {
		t.Errorf("output missing alternate target format:\n%s", output)
	}
}

func TestLogDnsResponseReject(t *testing.T) {
	var buf bytes.Buffer
	Configure(&buf)

	LogDnsResponse(
		mustAddrPort("192.168.1.1:54321"),
		mustAddrPort("8.8.8.8:53"),
		false,
		mustAddrPort("8.8.8.8:53"),
		"", // not a static answer
		"udp4", "my-out", "min_moving_avg", "my-dialer",
		"example.com", 1,
		makePname("curl"), makeMac("aa:bb:cc:dd:ee:ff"),
		1234, 2, 0,
		false, // rejected
	)

	output := buf.String()
	if !strings.Contains(output, `Reject with empty answer`) {
		t.Errorf("output missing rejection message:\n%s", output)
	}
}

func TestConcurrentSafety(t *testing.T) {
	var buf bytes.Buffer
	Configure(&buf)

	const goroutines = 50
	const iterations = 200
	var wg sync.WaitGroup
	wg.Add(goroutines)

	for range goroutines {
		go func() {
			defer wg.Done()
			for range iterations {
				LogDial(
					mustAddrPort("192.168.1.1:54321"),
					mustAddrPort("1.2.3.4:443"),
					"tcp4", "example.com",
					makePname("curl"), makeMac("aa:bb:cc:dd:ee:ff"),
					1234, 2, 0,
					false, false,
					"1.2.3.4:443",
					false,
					"my-out", "min_moving_avg", "my-dialer",
					"", "", "",
				)
			}
		}()
	}

	wg.Wait()

	output := buf.String()
	lines := strings.Split(strings.TrimSuffix(output, "\n"), "\n")
	if len(lines) != goroutines*iterations {
		t.Errorf("expected %d lines, got %d", goroutines*iterations, len(lines))
	}

	for _, line := range lines {
		if line == "" {
			continue
		}
		if strings.Count(line, "\n") > 0 {
			t.Errorf("line contains embedded newline: %q", line)
		}
	}
}

func TestTimestampCaching(t *testing.T) {
	var buf bytes.Buffer
	Configure(&buf)

	call := func() string {
		LogDial(
			mustAddrPort("192.168.1.1:54321"),
			mustAddrPort("1.2.3.4:443"),
			"tcp4", "",
			makePname(""), makeMac("00:00:00:00:00:00"),
			0, 0, 0,
			false, false,
			"1.2.3.4:443",
			false,
			"", "", "",
			"", "", "",
		)
		s := buf.String()
		buf.Reset()
		return s
	}

	firstLine := call()
	secondLine := call()

	extractTs := func(s string) string {
		start := strings.Index(s, `time="`)
		if start < 0 {
			return ""
		}
		start += len(`time="`)
		end := strings.Index(s[start:], `"`)
		if end < 0 {
			return ""
		}
		return s[start : start+end]
	}

	ts1 := extractTs(firstLine)
	ts2 := extractTs(secondLine)

	if ts1 == "" || ts2 == "" {
		t.Fatal("failed to extract timestamps")
	}
	if ts1 != ts2 {
		t.Logf("timestamps differ (expected same within 1s): %q vs %q", ts1, ts2)
	}
	if len(ts1) == 0 {
		t.Error("empty timestamp")
	}
}

func TestUtf8Encoding(t *testing.T) {
	var buf bytes.Buffer
	Configure(&buf)

	LogDnsResponse(
		mustAddrPort("192.168.1.1:54321"),
		mustAddrPort("8.8.8.8:53"),
		false,
		mustAddrPort("8.8.8.8:53"),
		"", // not a static answer
		"udp4", "my-out", "min_moving_avg", "my-dialer",
		"中文.example.com", 1,
		makePname("curl"), makeMac("aa:bb:cc:dd:ee:ff"),
		1234, 2, 0,
		true,
	)

	output := buf.String()
	t.Logf("UTF-8 DNS response output:\n%s", output)

	if !strings.Contains(output, `qname="中文.example.com"`) {
		t.Errorf("UTF-8 qname not found or incorrectly formatted in output")
	}

	buf.Reset()

	LogDial(
		mustAddrPort("192.168.1.1:54321"),
		mustAddrPort("1.2.3.4:443"),
		"tcp4", "中文站点.com",
		makePname("谷歌浏览器"), makeMac("aa:bb:cc:dd:ee:ff"),
		1234, 2, 0,
		false, false,
		"1.2.3.4:443",
		false,
		"my-out", "min_moving_avg", "my-dialer",
		"", "", "",
	)

	output = buf.String()
	t.Logf("UTF-8 dial output:\n%s", output)

	if !strings.Contains(output, `sniffed="中文站点.com"`) {
		t.Errorf("UTF-8 sniffed domain not found or incorrectly formatted")
	}
	if !strings.Contains(output, `pname="谷歌浏览器"`) {
		t.Errorf("UTF-8 pname not found or incorrectly formatted")
	}
}

func TestUtf8RoundTrip(t *testing.T) {
	inputs := []struct {
		val      string
		expected string
	}{
		{"hello", "key=hello"},
		{"hello world", `key="hello world"`},
		{"中文", `key="中文"`},
		{"日本語", `key="日本語"`},
	}

	for _, tc := range inputs {
		buf := appendStr(nil, "key", tc.val)
		got := string(buf)
		if got != " "+tc.expected {
			t.Errorf("appendStr(%q) = %q, want %q", tc.val, got, " "+tc.expected)
		}
	}
}

func TestNeedsQuote(t *testing.T) {
	tests := []struct {
		s    string
		want bool
	}{
		{"", true},
		{"abc", false},
		{"hello123", false},
		{"hello-world", false},
		{"example.com", false},
		{"hello world", true},
		{"key=value", true},
		{"中文", true},
		{"café", true},
	}
	for _, tc := range tests {
		got := needsQuote(tc.s)
		if got != tc.want {
			t.Errorf("needsQuote(%q) = %v, want %v", tc.s, got, tc.want)
		}
	}
}

func TestAppendMac(t *testing.T) {
	mac := [6]uint8{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}
	buf := appendMac(nil, mac)
	if string(buf) != "aa:bb:cc:dd:ee:ff" {
		t.Errorf("appendMac = %q, want %q", string(buf), "aa:bb:cc:dd:ee:ff")
	}
}

func TestAppendPname(t *testing.T) {
	// Normal name
	pname := makePname("curl")
	buf := appendPname(nil, pname)
	if string(buf) != "curl" {
		t.Errorf("appendPname = %q, want %q", string(buf), "curl")
	}

	// Name shorter than 16 bytes (null terminated)
	var pname2 [16]uint8
	copy(pname2[:], "python")
	buf2 := appendPname(nil, pname2)
	if string(buf2) != "python" {
		t.Errorf("appendPname = %q, want %q", string(buf2), "python")
	}
}

func TestAppendAddrPort(t *testing.T) {
	ap := mustAddrPort("1.2.3.4:443")
	buf := appendAddrPort(nil, ap)
	if string(buf) != "1.2.3.4:443" {
		t.Errorf("appendAddrPort = %q, want %q", string(buf), "1.2.3.4:443")
	}

	// IPv6
	ap6 := mustAddrPort("[::1]:53")
	buf6 := appendAddrPort(nil, ap6)
	if string(buf6) != "[::1]:53" {
		t.Errorf("appendAddrPort = %q, want %q", string(buf6), "[::1]:53")
	}
}

func TestAppendSource(t *testing.T) {
	src := mustAddrPort("192.168.1.1:54321")
	dst := mustAddrPort("8.8.8.8:53")

	// Different addresses
	buf := appendSource(nil, src, dst.Addr())
	if string(buf) != "192.168.1.1:54321" {
		t.Errorf("appendSource(different) = %q, want %q", string(buf), "192.168.1.1:54321")
	}

	// Same address (localhost)
	buf2 := appendSource(nil, src, src.Addr())
	if string(buf2) != "localhost:54321" {
		t.Errorf("appendSource(same) = %q, want %q", string(buf2), "localhost:54321")
	}
}

// Benchmarks

func BenchmarkFastLogDial(b *testing.B) {
	var buf bytes.Buffer
	Configure(&buf)
	b.ReportAllocs()
	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		LogDial(
			mustAddrPort("192.168.1.1:54321"),
			mustAddrPort("1.2.3.4:443"),
			"tcp4", "example.com",
			makePname("curl"), makeMac("aa:bb:cc:dd:ee:ff"),
			1234, 2, 0,
			false, false,
			"1.2.3.4:443",
			false,
			"my-out", "min_moving_avg", "my-dialer",
			"", "", "",
		)
	}
}

func BenchmarkLoggerLogDial(b *testing.B) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	log.SetLevel(log.InfoLevel)
	b.ReportAllocs()
	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		log.WithFields(log.Fields{
			"network":  "tcp4",
			"sniffed":  "example.com",
			"ip":       "1.2.3.4:443",
			"pid":      uint32(1234),
			"ifindex":  uint32(2),
			"dscp":     uint8(0),
			"pname":    "curl",
			"mac":      "aa:bb:cc:dd:ee:ff",
			"outbound": "my-out",
			"policy":   "min_moving_avg",
			"dialer":   "my-dialer",
		}).Info("[TCP4] 192.168.1.1:54321 <-> 1.2.3.4:443")
	}
}

func BenchmarkFastLogDnsResponse(b *testing.B) {
	var buf bytes.Buffer
	Configure(&buf)
	b.ReportAllocs()
	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		LogDnsResponse(
			mustAddrPort("192.168.1.1:54321"),
			mustAddrPort("8.8.8.8:53"),
			false,
			mustAddrPort("8.8.8.8:53"),
			"", // not a static answer
			"udp4", "my-out", "min_moving_avg", "my-dialer",
			"example.com", 1,
			makePname("curl"), makeMac("aa:bb:cc:dd:ee:ff"),
			1234, 2, 0,
			true,
		)
	}
}

func BenchmarkLoggerLogDnsResponse(b *testing.B) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	log.SetLevel(log.InfoLevel)
	b.ReportAllocs()
	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		log.WithFields(log.Fields{
			"network":  "udp4",
			"outbound": "my-out",
			"policy":   "min_moving_avg",
			"dialer":   "my-dialer",
			"qname":    "example.com",
			"qtype":    uint16(1),
			"pid":      uint32(1234),
			"ifindex":  uint32(2),
			"dscp":     uint8(0),
			"pname":    "curl",
			"mac":      "aa:bb:cc:dd:ee:ff",
		}).Info("[DNS] 192.168.1.1:54321 <-> 8.8.8.8:53")
	}
}

func TestLogSniffTimeoutFormat(t *testing.T) {
	var buf bytes.Buffer
	Configure(&buf)

	LogSniffTimeout(
		mustAddrPort("192.0.2.10:34567"),
		mustAddrPort("198.51.100.20:443"),
		SniffTimeoutPartialTLS,
		100, 512, 95,
		[]byte{0x16, 0x03, 0x01, 0x02, 0x00},
		300*time.Millisecond,
	)

	output := buf.String()
	t.Logf("LogSniffTimeout output:\n%s", output)
	checks := []string{
		`level=info`,
		`msg="Sniffing timeout"`,
		`src="192.0.2.10:34567"`,
		`dst="198.51.100.20:443"`,
		`bytes=100`,
		`elapsed_ms=300`,
		`cause="partial TLS record"`,
		`record_len=512`,
		`record_got=95`,
		`head="16 03 01 02 00"`,
	}
	for _, want := range checks {
		if !strings.Contains(output, want) {
			t.Fatalf("output missing %q:\n%s", want, output)
		}
	}

	// A peer that never sent a byte reports no record numbers and no head.
	buf.Reset()
	LogSniffTimeout(
		mustAddrPort("192.0.2.10:34567"),
		mustAddrPort("198.51.100.20:443"),
		SniffTimeoutNoFirstByte,
		0, 0, 0, nil, 100*time.Millisecond,
	)
	output = buf.String()
	if !strings.Contains(output, `cause="no first byte"`) {
		t.Fatalf("output missing the zero-byte cause:\n%s", output)
	}
	for _, unwanted := range []string{"record_len", "record_got", "head="} {
		if strings.Contains(output, unwanted) {
			t.Fatalf("zero-byte line carries %q:\n%s", unwanted, output)
		}
	}
}

// TestLogSniffTimeoutIsAllocationFree pins the reason this line goes through
// fastlog: it is a per-connection event, so it must not build a fields map or
// format strings per timeout.
func TestLogSniffTimeoutIsAllocationFree(t *testing.T) {
	var buf bytes.Buffer
	Configure(&buf)

	src := mustAddrPort("192.0.2.10:34567")
	dst := mustAddrPort("198.51.100.20:443")
	head := []byte{0x16, 0x03, 0x01, 0x02, 0x00}

	// Warm the buffer pool so the measurement sees the steady state.
	LogSniffTimeout(src, dst, SniffTimeoutPartialTLS, 100, 512, 95, head, 300*time.Millisecond)

	for attempt := 0; attempt < 3; attempt++ {
		allocs := testing.AllocsPerRun(500, func() {
			LogSniffTimeout(src, dst, SniffTimeoutPartialTLS, 100, 512, 95, head, 300*time.Millisecond)
			buf.Reset()
		})
		if allocs == 0 {
			return
		}
		// The cached timestamp is rebuilt once per second; retry so crossing a
		// second boundary inside the measurement is not reported as the event
		// allocating.
		if attempt == 2 {
			t.Fatalf("LogSniffTimeout allocated %v times per call, want 0", allocs)
		}
	}
}

func TestLogDnsUpgradeFormat(t *testing.T) {
	var buf bytes.Buffer
	Configure(&buf)

	LogDnsUpgrade(
		mustAddrPort("192.168.1.1:54321"),
		"knicks.jd.com.",
		1, // A
		1, // depth
		0, // NOERROR
		[]netip.Addr{
			netip.MustParseAddr("64.118.158.72"),
			netip.MustParseAddr("2606:4700:4700::1111"),
		},
		60, // ttl
		"udp://223.5.5.5:53",
		"udp://1.1.1.1:53",
	)

	output := buf.String()
	t.Logf("LogDnsUpgrade output:\n%s", output)

	checks := []string{
		`level=info`,
		`[DNS] 192.168.1.1:54321 <-> udp://1.1.1.1:53 (upgrade from udp://223.5.5.5:53)`,
		`qname=knicks.jd.com.`,
		`qtype=1`,
		`depth=1`,
		`rcode=NOERROR`,
		`ips="64.118.158.72,2606:4700:4700::1111"`,
		`ttl=60`,
	}
	for _, check := range checks {
		if !strings.Contains(output, check) {
			t.Errorf("output missing %q", check)
		}
	}
	if strings.Contains(output, "ip_truncated") {
		t.Errorf("ip_truncated must be absent when the list is complete:\n%s", output)
	}

	// Codes 12-15 are unassigned in the 4-bit header field and must render numerically.
	buf.Reset()
	LogDnsUpgrade(
		mustAddrPort("192.168.1.1:54321"),
		"unassigned.example.com.",
		1,
		1,
		12,
		nil,
		0,
		"udp://223.5.5.5:53",
		"udp://1.1.1.1:53",
	)
	if got := buf.String(); !strings.Contains(got, "rcode=12\n") {
		t.Errorf("expected unassigned rcode=12 to render numerically, got:\n%s", got)
	}
}

func TestLogDnsUpgradeTruncation(t *testing.T) {
	var buf bytes.Buffer
	Configure(&buf)

	full := make([]netip.Addr, 0, 10)
	for i := range 10 {
		full = append(full, netip.AddrFrom4([4]byte{10, 0, 0, byte(i)}))
	}
	// The logger caps the list itself and flags the cut with ip_truncated.
	LogDnsUpgrade(
		mustAddrPort("192.168.1.1:54321"),
		"many.example.com.",
		28, // AAAA-flagged qtype value is irrelevant here
		3,  // depth
		2,  // SERVFAIL
		full,
		0, // ttl
		"udp://223.5.5.5:53",
		"udp://8.8.8.8:53",
	)

	output := buf.String()
	t.Logf("LogDnsUpgrade output:\n%s", output)

	if strings.Count(output, "10.0.0.") != 8 {
		t.Errorf("expected exactly 8 listed addresses:\n%s", output)
	}
	if !strings.Contains(output, "ip_truncated=true") {
		t.Errorf("output missing ip_truncated=true:\n%s", output)
	}
	if !strings.Contains(output, `rcode=SERVFAIL`) {
		t.Errorf("output missing rcode=SERVFAIL:\n%s", output)
	}
	if !strings.Contains(output, "depth=3") {
		t.Errorf("output missing depth=3:\n%s", output)
	}
}

// TestLogDnsResponseStaticAnswer pins that a static answer logs its entry, not a
// dial target: the target used to come from the recycled dial argument, so the
// line named a random earlier upstream and the explain panel believed it.
func TestLogDnsResponseStaticAnswer(t *testing.T) {
	log.SetLevel(log.InfoLevel) // another test may have lowered the level
	var buf bytes.Buffer
	Configure(&buf)

	LogDnsResponse(
		mustAddrPort("192.168.1.1:54321"),
		mustAddrPort("192.168.1.1:53"),
		false,
		netip.AddrPort{}, // nothing is dialed
		"nas",            // static entry
		"tcp4", "direct", "fixed", "direct",
		"nas.lan", 1,
		makePname(""), makeMac("aa:bb:cc:dd:ee:ff"),
		0, 2, 0,
		true,
	)

	output := buf.String()
	if !strings.Contains(output, `<-> static://nas (192.168.1.1:53)`) {
		t.Fatalf("static answer did not name its entry:\n%s", output)
	}
	if strings.Contains(output, "0.0.0.0") || strings.Contains(output, "<-> :0") {
		t.Fatalf("static answer printed a dial target:\n%s", output)
	}
}
