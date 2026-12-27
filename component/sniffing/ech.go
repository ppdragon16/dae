/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package sniffing

import (
	"encoding/binary"
	"maps"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ECH (Encrypted Client Hello) hides the real SNI: the ClientHello carries a
// decoy public name, and the inner ClientHello is HPKE-encrypted with a key the
// sniffer does not have. The extension alone is not enough to tell a real ECH
// from a GREASE extension - Chrome sends the latter with the real SNI - so the
// discriminator is the outer name itself: a real ECH outer SNI is a public_name
// advertised by the server's ech SvcParam, while GREASE keeps the real name.
//
// Those public names are learned from the HTTPS/SVCB answers the DNS pipeline
// forwards (control calls RegisterECHConfigList), which always arrive before
// the client can use them.
const (
	echPublicNameTTL  = time.Hour
	echMaxPublicNames = 1024
)

type echRegistry struct {
	mu    sync.RWMutex
	names map[string]time.Time
	snap  atomic.Pointer[map[string]time.Time]
}

var echPublicNames = &echRegistry{names: make(map[string]time.Time)}

func (r *echRegistry) publishSnapLocked() {
	if len(r.names) == 0 {
		r.snap.Store(nil)
		return
	}
	cp := maps.Clone(r.names)
	r.snap.Store(&cp)
}

// RegisterECHConfigList parses one ech SvcParam value (an ECHConfigList in wire
// format, RFC 9460 section 7.5) and remembers every public_name it advertises.
// It does not retain the input: the caller's buffer may be recycled.
func RegisterECHConfigList(raw []byte) {
	for _, name := range echConfigListPublicNames(raw) {
		registerECHPublicName(name)
	}
}

func registerECHPublicName(name string) {
	name = normalizeECHName(name)
	if name == "" {
		return
	}
	now := time.Now()
	// Fast path: skip write lock if already registered with > half TTL remaining.
	if snap := echPublicNames.snap.Load(); snap != nil {
		if exp, ok := (*snap)[name]; ok && exp.Sub(now) > echPublicNameTTL/2 {
			return
		}
	}

	echPublicNames.mu.Lock()
	if len(echPublicNames.names) >= echMaxPublicNames {
		for n, expiry := range echPublicNames.names {
			if now.After(expiry) {
				delete(echPublicNames.names, n)
			}
		}
		if len(echPublicNames.names) >= echMaxPublicNames {
			// Bound resident memory and keep amortized insertion O(1) even
			// under a flood of unique names within one TTL window.
			target := echMaxPublicNames * 3 / 4
			for n := range echPublicNames.names {
				delete(echPublicNames.names, n)
				if len(echPublicNames.names) <= target {
					break
				}
			}
		}
	}
	echPublicNames.names[name] = now.Add(echPublicNameTTL)
	echPublicNames.publishSnapLocked()
	echPublicNames.mu.Unlock()
}

// IsECHPublicName reports whether name was advertised as an ECH public_name.
// Such an outer SNI is a decoy, not the real destination.
func IsECHPublicName(name string) bool {
	snap := echPublicNames.snap.Load()
	if snap == nil {
		return false
	}
	name = normalizeECHName(name)
	if name == "" {
		return false
	}
	expiry, ok := (*snap)[name]
	if !ok {
		return false
	}
	now := time.Now()
	if now.After(expiry) {
		echPublicNames.mu.Lock()
		if exp, exists := echPublicNames.names[name]; exists && now.After(exp) {
			delete(echPublicNames.names, name)
			echPublicNames.publishSnapLocked()
		}
		echPublicNames.mu.Unlock()
		return false
	}
	return true
}

// resetECHPublicNames drops all learned names. Test-only.
func resetECHPublicNames() {
	echPublicNames.mu.Lock()
	echPublicNames.names = make(map[string]time.Time)
	echPublicNames.snap.Store(nil)
	echPublicNames.mu.Unlock()
}

func normalizeECHName(name string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
}

// echConfigListPublicNames returns the public_name of every ECHConfig in an
// ECHConfigList. Malformed input yields no names.
func echConfigListPublicNames(raw []byte) (names []string) {
	if len(raw) < 2 {
		return nil
	}
	listLen := int(binary.BigEndian.Uint16(raw[:2]))
	buf := raw[2:]
	if listLen < len(buf) {
		buf = buf[:listLen]
	}
	for len(buf) >= 4 {
		version := binary.BigEndian.Uint16(buf[:2])
		contentsLen := int(binary.BigEndian.Uint16(buf[2:4]))
		buf = buf[4:]
		if contentsLen > len(buf) {
			return names
		}
		contents := buf[:contentsLen]
		buf = buf[contentsLen:]
		// Only the version this implementation knows (0xfe0d) is parsed; future
		// versions are skipped rather than guessed at.
		if version != echConfigVersion {
			continue
		}
		if name, ok := echConfigContentsPublicName(contents); ok {
			names = append(names, name)
		}
	}
	return names
}

const echConfigVersion uint16 = 0xfe0d

// echConfigContentsPublicName walks one ECHConfigContents (RFC 9849) up to the
// public_name field:
//
//	config_id(1) kem_id(2) public_key(2+n) cipher_suites(2+m)
//	maximum_name_length(1) public_name(1+n) extensions(2+m)
func echConfigContentsPublicName(c []byte) (string, bool) {
	// Skip config_id(1) + kem_id(2), then read public_key(2+n).
	off := 3
	if off+2 > len(c) {
		return "", false
	}
	publicKeyLen := int(binary.BigEndian.Uint16(c[off:]))
	off += 2 + publicKeyLen
	if off+2 > len(c) {
		return "", false
	}
	cipherSuitesLen := int(binary.BigEndian.Uint16(c[off:]))
	off += 2 + cipherSuitesLen + 1 // + maximum_name_length(1)
	if off+1 > len(c) {
		return "", false
	}
	nameLen := int(c[off])
	off++
	if nameLen == 0 || off+nameLen > len(c) {
		return "", false
	}
	return string(c[off : off+nameLen]), true
}
