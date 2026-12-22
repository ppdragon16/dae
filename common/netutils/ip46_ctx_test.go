package netutils

import (
	"context"
	"errors"
	"testing"
)

func TestParseOrResolveIp46ContextCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	// Literal IP still succeeds without hitting DNS.
	ip46, err := ParseOrResolveIp46Context(ctx, "1.1.1.1")
	if err != nil || !ip46.Ip4.IsValid() {
		t.Fatalf("ParseOrResolveIp46Context literal IPv4 = (%+v, %v), want valid IPv4", ip46, err)
	}

	// Hostname resolution must respect the canceled context instead of hanging.
	_, err = ParseOrResolveIp46Context(ctx, "canceled.invalid")
	if err == nil {
		t.Fatal("ParseOrResolveIp46Context with canceled ctx succeeded, want error")
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("ParseOrResolveIp46Context error = %v, want context.Canceled", err)
	}
}
