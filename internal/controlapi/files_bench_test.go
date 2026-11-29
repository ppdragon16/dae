// SPDX-License-Identifier: AGPL-3.0-only

package controlapi

import (
	"bufio"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func makeLog(tb testing.TB, dir string, lines int) string {
	path := filepath.Join(dir, "dae.log")
	f, err := os.Create(path)
	if err != nil {
		tb.Fatal(err)
	}
	defer f.Close()
	w := bufio.NewWriter(f)
	line := `time="Nov 29 12:00:00" level=info msg="[TCP4] 2408:8207:1941:4b0:89dd:8370:86b2:8d4:56129 <-> rr5---sn-2o30ac-54.googlevideo.com:443" network=tcp6 outbound=mix policy="min_moving_avg" dialer="evo_my_any_v6" pid=0 ifindex=2` + "\n"
	for i := 0; i < lines; i++ {
		_, _ = w.WriteString(line)
	}
	_ = w.Flush()
	return path
}

func BenchmarkLogEventsPage(b *testing.B) {
	dir := b.TempDir()
	logPath := makeLog(b, dir, 7000) // ~2.2 MB, 真实日志轮转后的量级
	files := NewFilesImpl(filepath.Join(dir, "config.dae"), logPath, nil)
	filter := LogFilter{Query: "dialer", Page: 1, PerPage: 500}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		total, err := files.LogEventsCount(filter)
		if err != nil {
			b.Fatal(err)
		}
		if err := files.LogEventsPage(io.Discard, filter, total); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkLogReadFromSizedTick(b *testing.B) {
	dir := b.TempDir()
	logPath := makeLog(b, dir, 7000)
	files := NewFilesImpl(filepath.Join(dir, "config.dae"), logPath, nil)
	size, err := files.LogFileSize()
	if err != nil {
		b.Fatal(err)
	}
	offset := size - 200
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		// 调用方按实际新增字节数申请 (修复后的写法)
		if _, err := files.LogReadFrom(offset, size-offset); err != nil {
			b.Fatal(err)
		}
	}
}
