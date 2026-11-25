package common

import (
	"strings"
	"testing"
)

func TestParsePortRange(t *testing.T) {
	cases := []struct {
		name    string
		in      string
		wantErr string
	}{
		{"single port", "80", ""},
		{"lower bound", "0", ""},
		{"upper bound", "65535", ""},
		{"same endpoints", "80-80", ""},
		{"ascending", "80-443", ""},
		{"full range", "0-65535", ""},
		{"reversed", "8080-80", "bad port range"},
		{"reversed small", "2-1", "bad port range"},
		{"reversed bounds", "65535-0", "bad port range"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := ParsePortRange(c.in)
			if c.wantErr == "" {
				if err != nil {
					t.Fatalf("ParsePortRange(%q) unexpected error: %v", c.in, err)
				}
			} else if err == nil || !strings.Contains(err.Error(), c.wantErr) {
				t.Fatalf("ParsePortRange(%q) err=%v, want %q", c.in, err, c.wantErr)
			}
		})
	}
}
