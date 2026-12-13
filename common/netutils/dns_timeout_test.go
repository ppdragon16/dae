package netutils

import (
	"io"
	"net"
	"testing"
	"time"
)

// TestResolveStreamWithTimeout verifies that the caller-supplied timeout bounds
// the exchange: a peer that reads the query but never answers must not pin the
// call past the deadline.
func TestResolveStreamWithTimeout(t *testing.T) {
	server, client := net.Pipe()
	defer client.Close()
	defer server.Close()

	go func() {
		// Consume the length prefix and payload, then stay silent.
		_, _ = io.Copy(io.Discard, server)
	}()

	data := []byte{0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	start := time.Now()
	_, err := ResolveStreamWithTimeout(client, data, false, make([]byte, 512), 50*time.Millisecond)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected timeout error")
	}
	if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
		if !isTimeoutErr(err) {
			t.Fatalf("expected timeout error, got %v", err)
		}
	}
	if elapsed > time.Second {
		t.Fatalf("exchange took %v, timeout was 50ms", elapsed)
	}
}

func isTimeoutErr(err error) bool {
	type timeout interface{ Timeout() bool }
	for err != nil {
		if te, ok := err.(timeout); ok && te.Timeout() {
			return true
		}
		unwrapper, ok := err.(interface{ Unwrap() error })
		if !ok {
			return false
		}
		err = unwrapper.Unwrap()
	}
	return false
}
