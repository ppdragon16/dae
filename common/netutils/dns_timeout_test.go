package netutils

import (
	"bytes"
	"encoding/binary"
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

// TestResolveStreamNilRespBufAllocatesExact verifies that passing respBuf==nil
// allocates a response slice sized exactly to the 2-byte length prefix so
// callers (e.g. dnsCache DirectSave) do not pin 1500B slack capacity.
func TestResolveStreamNilRespBufAllocatesExact(t *testing.T) {
	server, client := net.Pipe()
	defer client.Close()
	defer server.Close()

	wantResp := bytes.Repeat([]byte{0x42}, 96)
	go func() {
		var lenBuf [2]byte
		if _, err := io.ReadFull(server, lenBuf[:]); err != nil {
			return
		}
		qLen := binary.BigEndian.Uint16(lenBuf[:])
		if _, err := io.CopyN(io.Discard, server, int64(qLen)); err != nil {
			return
		}
		binary.BigEndian.PutUint16(lenBuf[:], uint16(len(wantResp)))
		_, _ = server.Write(lenBuf[:])
		_, _ = server.Write(wantResp)
	}()

	query := []byte{0x12, 0x34, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	resp, err := ResolveStreamWithTimeout(client, query, false, nil, time.Second)
	if err != nil {
		t.Fatalf("ResolveStreamWithTimeout(nil): %v", err)
	}
	if !bytes.Equal(resp, wantResp) {
		t.Fatalf("resp mismatch: got %d bytes, want %d bytes", len(resp), len(wantResp))
	}
	if cap(resp) != len(wantResp) {
		t.Fatalf("cap(resp) = %d, want exact %d", cap(resp), len(wantResp))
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
