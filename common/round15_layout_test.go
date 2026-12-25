package common

import (
	"testing"
	"unsafe"
)

func TestTimeWheelShardCacheLineLayout(t *testing.T) {
	var s timeWheelShard[uint64, int]
	if got := unsafe.Offsetof(s.mu); got != 64 {
		t.Fatalf("timeWheelShard.mu offset = %d, want 64", got)
	}
	if sz := unsafe.Sizeof(s); sz%64 != 0 {
		t.Fatalf("timeWheelShard size = %d, want multiple of 64", sz)
	}
}
