package common

import (
	"sync"
)

type paddedMutex struct {
	sync.Mutex
	_ [56]byte
}

type ShardedKeyLocker[K comparable] struct {
	shards   []paddedMutex
	mask     uint32
	hashFunc func(key K, mask uint32) uint32
}

func NewShardedKeyLocker[K comparable](size uint32, hashFunc func(key K, mask uint32) uint32) *ShardedKeyLocker[K] {
	return &ShardedKeyLocker[K]{
		shards:   make([]paddedMutex, size),
		mask:     size - 1,
		hashFunc: hashFunc,
	}
}

func (s *ShardedKeyLocker[K]) Lock(key K) *sync.Mutex {
	idx := s.hashFunc(key, s.mask)
	mu := &s.shards[idx].Mutex
	mu.Lock()
	return mu
}
