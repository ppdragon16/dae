package common

import (
	"math"
	"os"
	"strconv"
	"strings"
	"testing"
)

func TestParseStatmRSSKb(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		pageSize int
		want     int64
		wantErr  bool
	}{
		{
			name:     "standard 4K pages",
			input:    "324152 15092 7293 3451 0 29781 0\n",
			pageSize: 4096,
			want:     60368,
		},
		{
			name:     "16K pages",
			input:    "1000 250 100 50 0 100 0\n",
			pageSize: 16384,
			want:     4000,
		},
		{
			name:     "64K pages",
			input:    "1000 100 50 20 0 100 0\n",
			pageSize: 65536,
			want:     6400,
		},
		{
			name:     "leading and extra whitespace",
			input:    "  \t1234\t  512 0 0 0 0 0",
			pageSize: 4096,
			want:     2048,
		},
		{
			name:     "zero resident pages",
			input:    "100 0 0 0 0 0 0\n",
			pageSize: 4096,
			want:     0,
		},
		{
			name:     "sub-kilobyte page size fallback",
			input:    "100 10 0 0 0 0 0\n",
			pageSize: 512,
			want:     5,
		},
		{
			name:     "empty input",
			input:    "",
			pageSize: 4096,
			wantErr:  true,
		},
		{
			name:     "only whitespace",
			input:    "   \t\n",
			pageSize: 4096,
			wantErr:  true,
		},
		{
			name:     "one field only",
			input:    "324152\n",
			pageSize: 4096,
			wantErr:  true,
		},
		{
			name:     "one field with trailing space",
			input:    "324152  ",
			pageSize: 4096,
			wantErr:  true,
		},
		{
			name:     "non-digit field 2",
			input:    "324152 abc 0\n",
			pageSize: 4096,
			wantErr:  true,
		},
		{
			name:     "trailing garbage on field 2",
			input:    "324152 15092x 0\n",
			pageSize: 4096,
			wantErr:  true,
		},
		{
			name:     "negative field 2",
			input:    "324152 -10 0\n",
			pageSize: 4096,
			wantErr:  true,
		},
		{
			name:     "pages overflow int64",
			input:    "100 99999999999999999999 0\n",
			pageSize: 4096,
			wantErr:  true,
		},
		{
			name:     "KiB multiply overflow",
			input:    "100 " + strconv.FormatInt(math.MaxInt64/2, 10) + " 0\n",
			pageSize: 4096,
			wantErr:  true,
		},
		{
			name:     "invalid page size zero",
			input:    "100 10 0\n",
			pageSize: 0,
			wantErr:  true,
		},
		{
			name:     "invalid page size negative",
			input:    "100 10 0\n",
			pageSize: -4096,
			wantErr:  true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseStatmRSSKb([]byte(tc.input), tc.pageSize)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("parseStatmRSSKb(%q, %d) = %d, want error", tc.input, tc.pageSize, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseStatmRSSKb(%q, %d) unexpected error: %v", tc.input, tc.pageSize, err)
			}
			if got != tc.want {
				t.Fatalf("parseStatmRSSKb(%q, %d) = %d, want %d", tc.input, tc.pageSize, got, tc.want)
			}
		})
	}
}

func TestParseStatmRSSKbAllocs(t *testing.T) {
	sample := []byte("324152 15092 7293 3451 0 29781 0\n")
	allocs := testing.AllocsPerRun(100, func() {
		if _, err := parseStatmRSSKb(sample, 4096); err != nil {
			t.Fatal(err)
		}
	})
	if allocs != 0 {
		t.Fatalf("parseStatmRSSKb allocs = %.2f, want 0", allocs)
	}
}

func TestReadRSSKb(t *testing.T) {
	rss, err := ReadRSSKb()
	if err != nil {
		t.Fatalf("ReadRSSKb: %v", err)
	}
	if rss <= 0 {
		t.Fatalf("ReadRSSKb() = %d, want > 0", rss)
	}

	// Cross-check against /proc/self/status VmRSS.
	statusBytes, err := os.ReadFile("/proc/self/status")
	if err != nil {
		t.Fatalf("ReadFile(/proc/self/status): %v", err)
	}
	var statusRSS int64
	found := false
	for line := range strings.SplitSeq(string(statusBytes), "\n") {
		if !strings.HasPrefix(line, "VmRSS:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 {
			statusRSS, err = strconv.ParseInt(fields[1], 10, 64)
			if err != nil {
				t.Fatalf("ParseInt(VmRSS): %v", err)
			}
			found = true
			break
		}
	}
	if !found {
		t.Fatal("VmRSS not found in /proc/self/status")
	}

	diff := rss - statusRSS
	if diff < 0 {
		diff = -diff
	}
	maxDiff := statusRSS / 10
	if maxDiff < 16384 {
		maxDiff = 16384
	}
	if diff > maxDiff {
		t.Fatalf("ReadRSSKb() = %d kB differs too much from VmRSS = %d kB (diff=%d)", rss, statusRSS, diff)
	}

	allocs := testing.AllocsPerRun(100, func() {
		if _, err := ReadRSSKb(); err != nil {
			t.Fatal(err)
		}
	})
	t.Logf("ReadRSSKb() = %d kB (VmRSS = %d kB), allocs/op = %.2f", rss, statusRSS, allocs)
	if allocs > 2 {
		t.Fatalf("ReadRSSKb allocs = %.2f, want <= 2", allocs)
	}
}
