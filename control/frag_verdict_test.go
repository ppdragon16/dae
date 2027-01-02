// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"bytes"
	"encoding/binary"
	"os"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
)

func TestFragVerdictMapSpec(t *testing.T) {
	spec, err := loadBpf()
	if err != nil {
		t.Fatalf("loadBpf: %v", err)
	}
	m, ok := spec.Maps["frag_verdict_map"]
	if !ok {
		t.Fatal("frag_verdict_map missing from compiled BPF spec")
	}
	if m.Type != ebpf.LRUHash {
		t.Fatalf("frag_verdict_map Type = %v, want %v", m.Type, ebpf.LRUHash)
	}
	if m.KeySize != 40 {
		t.Fatalf("frag_verdict_map KeySize = %d, want 40", m.KeySize)
	}
	if m.ValueSize != 16 {
		t.Fatalf("frag_verdict_map ValueSize = %d, want 16", m.ValueSize)
	}
	if m.MaxEntries != 4096 {
		t.Fatalf("frag_verdict_map MaxEntries = %d, want 4096", m.MaxEntries)
	}
	if m.Flags != 0 {
		t.Fatalf("frag_verdict_map Flags = %#x, want 0 (LRU_HASH forbids BPF_F_NO_PREALLOC)", m.Flags)
	}
}

func TestLiveFragVerdictMap(t *testing.T) {
	if os.Geteuid() != 0 {
		skipOrRequireLiveBpf(t, "requires root privileges to create eBPF maps")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		if isEpermErr(err) {
			skipOrRequireLiveBpf(t, "cannot raise memlock rlimit: %v", err)
		}
		t.Fatalf("RemoveMemlock: %v", err)
	}

	spec, err := loadBpf()
	if err != nil {
		t.Fatalf("loadBpf: %v", err)
	}
	m, err := ebpf.NewMap(spec.Maps["frag_verdict_map"])
	if err != nil {
		if isEpermErr(err) {
			skipOrRequireLiveBpf(t, "cannot create frag_verdict_map: %v", err)
		}
		t.Fatalf("NewMap(frag_verdict_map): %v", err)
	}
	defer m.Close()

	key := make([]byte, 40)
	key[10], key[11], key[15] = 0xff, 0xff, 1
	key[26], key[27], key[31] = 0xff, 0xff, 2
	binary.NativeEndian.PutUint32(key[32:36], 0x42)
	key[36] = 17 // IPPROTO_UDP

	val := make([]byte, 16)
	binary.NativeEndian.PutUint32(val[0:4], 2) // TC_ACT_SHOT
	binary.NativeEndian.PutUint64(val[8:16], 1)

	if err := m.Put(key, val); err != nil {
		t.Fatalf("Put: %v", err)
	}
	var got []byte
	if err := m.Lookup(key, &got); err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	if !bytes.Equal(got, val) {
		t.Fatalf("Lookup = %x, want %x", got, val)
	}
	if err := m.Delete(key); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if err := m.Lookup(key, &got); err == nil {
		t.Fatal("expected lookup error after Delete")
	}
}
