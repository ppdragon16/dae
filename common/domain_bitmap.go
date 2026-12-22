package common

import (
	"sync"
)

// domainBitmapPool is a per-P lock-free pool of 128-byte domain match bitmaps,
// keeping high-frequency DNS/routing matching off outbound/pool's global mutex.
var domainBitmapPool = sync.Pool{
	New: func() any {
		return new([32]uint32)
	},
}

func ObtainDomainBitmap() []uint32 {
	return domainBitmapPool.Get().(*[32]uint32)[:]
}

// ObtainDomainBitmapFor returns a domain match bitmap with at least minBits
// bits. Sizes up to 1024 bits come from the per-P pool; larger rule sets
// allocate an unpooled slice (which RecycleDomainBitmap skips via cap != 32).
func ObtainDomainBitmapFor(minBits int) []uint32 {
	if minBits <= 32*32 {
		return ObtainDomainBitmap()
	}
	return make([]uint32, (minBits+31)/32)
}

func RecycleDomainBitmap(bitmap []uint32) {
	if cap(bitmap) != 32 {
		return
	}
	arr := (*[32]uint32)(bitmap[:32])
	domainBitmapPool.Put(arr)
}
