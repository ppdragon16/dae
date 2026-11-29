package metricshistory

import (
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/daeuniverse/dae/common"
)

// 造一个真实形状的历史文件: 273 列, 120 个采样
func makeHistory(tb testing.TB, dir string) {
	const cols = 273
	const rows = 120
	var b strings.Builder
	b.WriteString(formatHeader + "\n")
	b.WriteString(schemaMarker)
	b.WriteString(strconv.Itoa(cols))
	b.WriteString("\n")
	for i := 0; i < cols; i++ {
		b.WriteString(`dae_metric_`)
		b.WriteString(strconv.Itoa(i))
		b.WriteString(`{outbound="mix",subtag="evo",dialer="d1",network="tcp4"}`)
		b.WriteString("\n")
	}
	b.WriteString(samplesMarker + "\n")
	base := time.Now().Add(-time.Hour).Unix()
	for r := 0; r < rows; r++ {
		b.WriteString(strconv.FormatInt(base+int64(r*30), 10))
		for c := 0; c < cols; c++ {
			b.WriteString(" ")
			b.WriteString(strconv.Itoa(r * c))
		}
		b.WriteString("\n")
	}
	if err := os.WriteFile(filepath.Join(dir, strconv.FormatInt(base, 10)+fileSuffix), []byte(b.String()), 0640); err != nil {
		tb.Fatal(err)
	}
}

func BenchmarkStreamHistory(b *testing.B) {
	common.InitMetrics()
	dir := b.TempDir()
	makeHistory(b, dir)
	r := New(dir, time.Minute, 64, nil)
	names := map[string]struct{}{"dae_metric_1": {}, "dae_metric_2": {}}
	from := time.Now().Add(-2 * time.Hour)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := r.Stream(io.Discard, from, names); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkStreamHistoryAllColumns(b *testing.B) {
	common.InitMetrics()
	dir := b.TempDir()
	makeHistory(b, dir)
	r := New(dir, time.Minute, 64, nil)
	from := time.Now().Add(-2 * time.Hour)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := r.Stream(io.Discard, from, nil); err != nil {
			b.Fatal(err)
		}
	}
}
