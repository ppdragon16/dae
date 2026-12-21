/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"sync"
	"time"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/component/sniffing"
)

const (
	PacketSnifferTtl = 3 * time.Second
)

type PacketSniffer struct {
	*sniffing.Sniffer
	deadlineTimer *time.Timer
	Mu            sync.Mutex
}

const packetSnifferPoolShards = 64

type packetSnifferShard struct {
	mu sync.RWMutex
	m  map[PacketSnifferKey]*PacketSniffer
	_  [32]byte
}

// PacketSnifferPool manages per-flow UDP packet sniffers in a cache-line-padded
// sharded typed map to avoid sync.Map key boxing on the UDP hot path.
type PacketSnifferPool struct {
	shards           [packetSnifferPoolShards]packetSnifferShard
	snifferKeyLocker *common.ShardedKeyLocker[PacketSnifferKey]
}
type PacketSnifferOptions struct {
	Ttl time.Duration
}

type PacketSnifferKey = AddrPortPair

var DefaultPacketSnifferSessionMgr = NewPacketSnifferPool()

func NewPacketSnifferPool() *PacketSnifferPool {
	return &PacketSnifferPool{
		snifferKeyLocker: common.NewShardedKeyLocker(1024, AddrPortPairShard),
	}
}

func (p *PacketSnifferPool) shardFor(key PacketSnifferKey) *packetSnifferShard {
	return &p.shards[AddrPortPairShard(key, packetSnifferPoolShards-1)]
}

func (p *PacketSnifferPool) Remove(key PacketSnifferKey) (err error) {
	l := p.snifferKeyLocker.Lock(key)
	defer l.Unlock()
	s := p.shardFor(key)
	s.mu.Lock()
	sniffer, ok := s.m[key]
	if ok {
		delete(s.m, key)
	}
	s.mu.Unlock()
	if ok {
		sniffer.deadlineTimer.Stop()
		sniffer.Mu.Lock()
		sniffer.Close()
		sniffer.Mu.Unlock()
	}
	return nil
}

// removeLocked removes qs from the pool if it is still registered under key,
// stops its TTL timer, and closes it. The caller must hold qs.Mu.
func (p *PacketSnifferPool) removeLocked(key PacketSnifferKey, qs *PacketSniffer) {
	s := p.shardFor(key)
	s.mu.Lock()
	deleted := false
	if cur, ok := s.m[key]; ok && cur == qs {
		delete(s.m, key)
		deleted = true
	}
	s.mu.Unlock()
	if !deleted {
		return
	}
	qs.deadlineTimer.Stop()
	qs.Close()
}

func (p *PacketSnifferPool) Get(key PacketSnifferKey) *PacketSniffer {
	s := p.shardFor(key)
	s.mu.RLock()
	qs := s.m[key]
	s.mu.RUnlock()
	return qs
}

// GetOrCreate returns the sniffer registered for key, creating it (and arming
// its TTL timer) on first use. Concurrency contract: callers that sniff or
// close a returned sniffer must hold PacketSniffer.Mu — sniffPkt takes it for
// the whole sniff, and the timer's expire takes it before closing — so a
// sniffer can never be closed underneath an in-flight sniff.
func (p *PacketSnifferPool) GetOrCreate(key PacketSnifferKey, createOption *PacketSnifferOptions) (qs *PacketSniffer, isNew bool) {
	s := p.shardFor(key)
	s.mu.RLock()
	qs = s.m[key]
	s.mu.RUnlock()
	if qs != nil {
		return qs, false
	}

	l := p.snifferKeyLocker.Lock(key)
	defer l.Unlock()

	s.mu.RLock()
	qs = s.m[key]
	s.mu.RUnlock()
	if qs != nil {
		return qs, false
	}
	// Create a PacketSniffer.
	if createOption == nil {
		createOption = &PacketSnifferOptions{}
	}
	if createOption.Ttl == 0 {
		createOption.Ttl = PacketSnifferTtl
	}

	qs = &PacketSniffer{
		Sniffer:       sniffing.NewPacketSniffer(nil),
		Mu:            sync.Mutex{},
		deadlineTimer: nil,
	}
	qs.deadlineTimer = time.AfterFunc(createOption.Ttl, func() {
		p.expire(key, qs)
	})
	s.mu.Lock()
	if s.m == nil {
		s.m = make(map[PacketSnifferKey]*PacketSniffer)
	}
	s.m[key] = qs
	s.mu.Unlock()
	return qs, true
}

// Register stores an already-initialized sniffer (whose first datagram still
// needs more packets) into the pool and arms its TTL timer.
func (p *PacketSnifferPool) Register(key PacketSnifferKey, sniffer *sniffing.Sniffer, createOption *PacketSnifferOptions) {
	if createOption == nil {
		createOption = &PacketSnifferOptions{}
	}
	if createOption.Ttl == 0 {
		createOption.Ttl = PacketSnifferTtl
	}
	qs := &PacketSniffer{
		Sniffer: sniffer,
	}
	l := p.snifferKeyLocker.Lock(key)
	defer l.Unlock()
	qs.deadlineTimer = time.AfterFunc(createOption.Ttl, func() {
		p.expire(key, qs)
	})
	s := p.shardFor(key)
	s.mu.Lock()
	if s.m == nil {
		s.m = make(map[PacketSnifferKey]*PacketSniffer)
	}
	old := s.m[key]
	s.m[key] = qs
	s.mu.Unlock()
	if old != nil {
		if old.deadlineTimer != nil {
			old.deadlineTimer.Stop()
		}
		old.Mu.Lock()
		old.Close()
		old.Mu.Unlock()
	}
}

// expire is the TTL timer callback: it removes key from the pool and closes
// the sniffer if it is still the registered one. Close runs under qs.Mu — the
// same mutex that guards an in-flight sniff — because quicKeys owns pooled
// buffers whose Close returns them to the shared pool: an unsynchronized
// close racing a sniff could close the same *Keys twice (double-put), leaving
// two pool entries aliasing one buffer for unrelated future consumers.
func (p *PacketSnifferPool) expire(key PacketSnifferKey, qs *PacketSniffer) {
	l := p.snifferKeyLocker.Lock(key)
	defer l.Unlock()
	s := p.shardFor(key)
	s.mu.Lock()
	deleted := false
	if cur, ok := s.m[key]; ok && cur == qs {
		delete(s.m, key)
		deleted = true
	}
	s.mu.Unlock()
	if !deleted {
		return
	}
	qs.Mu.Lock()
	qs.Close()
	qs.Mu.Unlock()
}
