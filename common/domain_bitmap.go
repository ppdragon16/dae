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

func RecycleDomainBitmap(bitmap []uint32) {
	if cap(bitmap) != 32 {
		return
	}
	arr := (*[32]uint32)(bitmap[:32])
	domainBitmapPool.Put(arr)
}
