/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package quicutils

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"io"

	"github.com/daeuniverse/outbound/pool"
	utls "github.com/refraction-networking/utls"
)

const (
	MaxVarintLen64 = 8

	MaxPacketNumberLength = 4
	SampleSize            = 16
)

var (
	InitialClientLabel = "client in"
)

type Keys struct {
	version             Version
	dcid                []byte
	clientInitialSecret []byte
	key                 []byte
	iv                  []byte
	headerProtectionKey []byte
	aead                cipher.AEAD
	block               cipher.Block
	nonce               []byte
	nonceBuf            [12]byte
	dcidBuf             [20]byte
}

// Close scrubs the derived key material. The secret/key/header-protection
// buffers are HKDFExpandLabel outputs, which hkdf.Expand deliberately
// allocates with make (callers keep them; pooling them would leak the buffer).
// They were never obtained from the buffer pool, so putting them back would be
// a put without a matching get: it biases the per-class accounting (the 16B
// and 32B class residuals go negative at two puts per one) and seeds the ring
// with donated heap arrays. Leave them to the GC instead.
func (k *Keys) Close() error {
	clear(k.clientInitialSecret)
	clear(k.key)
	clear(k.iv)
	clear(k.headerProtectionKey)
	clear(k.nonce)
	return nil
}

func NewKeys(clientDstConnectionId []byte, version Version, newAead func(key []byte) (cipher.AEAD, error)) (keys *Keys, err error) {
	// https://datatracker.ietf.org/doc/html/rfc9001#name-keys
	initialSecret := utls.HKDFExtract(crypto.SHA256, clientDstConnectionId, version.InitialSalt())
	clientInitialSecret := utls.HKDFExpandLabel(crypto.SHA256, initialSecret, InitialClientLabel, nil, 32)

	keys = &Keys{
		clientInitialSecret: clientInitialSecret,
		version:             version,
	}
	if len(clientDstConnectionId) <= len(keys.dcidBuf) {
		n := copy(keys.dcidBuf[:], clientDstConnectionId)
		keys.dcid = keys.dcidBuf[:n]
	} else {
		keys.dcid = append([]byte(nil), clientDstConnectionId...)
	}
	if err = keys.deriveKeys(newAead); err != nil {
		keys.Close()
		return nil, err
	}

	return keys, nil
}

func (k *Keys) deriveKeys(newAead func(key []byte) (cipher.AEAD, error)) (err error) {
	k.key = utls.HKDFExpandLabel(crypto.SHA256, k.clientInitialSecret, k.version.KeyLabel(), nil, 16)
	k.iv = utls.HKDFExpandLabel(crypto.SHA256, k.clientInitialSecret, k.version.IvLabel(), nil, 12)
	k.headerProtectionKey = utls.HKDFExpandLabel(crypto.SHA256, k.clientInitialSecret, k.version.HpLabel(), nil, 16)
	// Derive the cipher objects once, so repeated Initial packets of the same
	// connection reuse them instead of rebuilding AES/GCM per packet.
	if k.aead, err = newAead(k.key); err != nil {
		return err
	}
	if len(k.iv) <= len(k.nonceBuf) {
		k.nonce = k.nonceBuf[:len(k.iv)]
	} else {
		k.nonce = make([]byte, len(k.iv))
	}
	if k.block, err = aes.NewCipher(k.headerProtectionKey); err != nil {
		return err
	}
	return nil
}

// Matches reports whether k was derived for the given destination connection
// id and QUIC version.
func (k *Keys) Matches(destConnId []byte, version Version) bool {
	return k != nil && k.version == version && bytes.Equal(k.dcid, destConnId)
}

// HeaderProtection_ encrypt/decrypt firstByte and packetNumber in place.
func (k *Keys) HeaderProtection_(sample []byte, longHeader bool, firstByte *byte, potentialPacketNumber []byte) (packetNumber []byte, err error) {
	block := k.block
	// Get mask (AES block size is 16 bytes; avoid global buffer pool lock).
	var maskBuf [16]byte
	mask := maskBuf[:]
	if bs := block.BlockSize(); bs > len(maskBuf) {
		mask = make([]byte, bs)
	}
	block.Encrypt(mask, sample)
	// Encrypt/decrypt first byte.
	if longHeader {
		// Long header: 4 bits masked
		// High 4 bits are not protected.
		*firstByte ^= mask[0] & 0x0f
	} else {
		// Short header: 5 bits masked
		// High 3 bits are not protected.
		*firstByte ^= mask[0] & 0x1f
	}
	// The length of the Packet Number field is the value of this field plus one.
	packetNumberLength := int((*firstByte & 0b11) + 1)
	packetNumber = potentialPacketNumber[:packetNumberLength]

	// Encrypt/decrypt packet number.
	for i := range packetNumber {
		packetNumber[i] ^= mask[1+i]
	}
	return packetNumber, nil
}

func (k *Keys) PayloadDecrypt(ciphertext []byte, packetNumber []byte, header []byte) (plaintext []byte, err error) {
	// https://datatracker.ietf.org/doc/html/rfc9001#name-initial-secrets

	// Build the per-packet nonce (IV XOR packet number) in a scratch buffer
	// instead of mutating k.iv in place, so the cached keys stay reusable
	// across repeated Initial packets of the same connection.
	copy(k.nonce, k.iv)
	for i := range packetNumber {
		k.nonce[len(k.nonce)-len(packetNumber)+i] ^= packetNumber[i]
	}
	// GetBuffer returns a class-sized buffer, so Open never grows dst and the
	// result aliases buf. On auth failure (common for bogus QUIC-looking
	// packets) Open returns nil, so the original buf must be recycled here
	// before returning, or the pool loses one buffer per bad packet.
	buf := pool.GetBuffer(len(ciphertext) - k.aead.Overhead())
	plaintext, err = k.aead.Open(buf[:0], k.nonce, ciphertext, header)
	if err != nil {
		pool.PutBuffer(buf)
		return nil, err
	}
	return plaintext, nil
}

func DecryptQuic_(keys *Keys, header []byte, blockEnd int) (plaintext []byte, err error) {
	if blockEnd-len(header) < SampleSize {
		return nil, io.ErrUnexpectedEOF
	}
	// Sample 16B
	sample := header[len(header) : len(header)+SampleSize]

	// Decrypt header flag and packet number.
	var packetNumber []byte
	if packetNumber, err = keys.HeaderProtection_(sample, true, &header[0], header[len(header)-MaxPacketNumberLength:]); err != nil {
		return nil, err
	}
	header = header[:len(header)-MaxPacketNumberLength+len(packetNumber)] // Correct header
	payload := header[len(header):blockEnd]                               // Correct payload

	plaintext, err = keys.PayloadDecrypt(payload, packetNumber, header)
	if err != nil {
		return nil, err
	}

	return plaintext, nil
}
