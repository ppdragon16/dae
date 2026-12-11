/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package sniffing

import (
	"bytes"
	"unicode"

	"github.com/daeuniverse/dae/common"
)

var (
	httpHeaderHost = []byte("host")
	httpHeaderSep  = []byte{':'}
)

// sniffHTTPMaxBufferedSize bounds how far the sniffer keeps accumulating an
// unfinished header block before giving up. The absolute sniffing deadline
// already bounds the wait in time; this bounds it in space, mirroring how the
// TLS record format structurally bounds the TLS path. The check runs only
// where accumulation would continue — a buffer that already carries a
// parseable Host is searched no matter its size. (Port of kdae ca97821b and
// 9ea4fd28.)
const sniffHTTPMaxBufferedSize = 64 << 10

// needMoreOrCap asks for more data, unless the unfinished header block is
// already past the buffered-size cap and the sniff must give up instead.
func needMoreOrCap(data []byte) (string, error) {
	if len(data) > sniffHTTPMaxBufferedSize {
		return "", ErrNotFound
	}
	return "", ErrNeedMore
}

// isHttpMethodPrefix reports whether data is the start of a recognized HTTP
// method, a complete method without its space included.
func isHttpMethodPrefix(data []byte) bool {
	if len(data) == 0 {
		return false
	}
	for _, m := range common.HttpMethods() {
		if len(data) <= len(m) && bytes.HasPrefix(m, data) {
			return true
		}
	}
	return false
}

func sniffHTTPHostHeader(data []byte) (string, error) {
	// The first line is the request line ("METHOD SP target SP version"); it is
	// never a Host header, so jump past it to avoid a wasted scan per request.
	start := 0
	if i := bytes.IndexByte(data, '\n'); i >= 0 {
		start = i + 1
	} else {
		// The method check has already validated this is HTTP, so a buffer
		// without an LF is a request line split across reads, not a final
		// verdict: ask for more data instead of giving up on the Host.
		return needMoreOrCap(data)
	}
	headersComplete := false
	for start < len(data) {
		// Split on LF. HTTP lines end with CRLF, and a single-byte search for
		// '\n' is markedly cheaper than a two-byte search for "\r\n"; the
		// preceding CR (if present) is stripped from the header content.
		nl := bytes.IndexByte(data[start:], '\n')
		var line []byte
		if nl >= 0 {
			lineEnd := start + nl
			if lineEnd > start && data[lineEnd-1] == '\r' {
				line = data[start : lineEnd-1]
			} else {
				line = data[start:lineEnd]
			}
			start = lineEnd + 1
		} else {
			// The read boundary fell inside a header line (a split Host value
			// would otherwise be accepted truncated) and further headers,
			// Host included, may still arrive: incomplete headers are never a
			// final verdict.
			return needMoreOrCap(data)
		}

		// Empty line marks end-of-headers.
		if len(line) == 0 {
			headersComplete = true
			break
		}
		key, value, found := bytes.Cut(line, httpHeaderSep)
		if !found {
			// Bad key value.
			continue
		}
		if bytes.EqualFold(bytes.TrimSpace(key), httpHeaderHost) {
			// Trim horizontal whitespace only: the CR/LF and other control
			// bytes a hostile Host may carry must reach NormalizeDomain so
			// they are rejected instead of trimmed into a valid-looking name.
			host := string(bytes.Trim(value, " \t"))
			if host == "" {
				return "", ErrNotFound
			}
			return host, nil
		}
	}
	if !headersComplete {
		// Every received line was complete but the end-of-headers blank line
		// has not arrived: the client may still send a Host (or more headers)
		// in the next read. A legal request always terminates its header block,
		// so only malformed traffic waits for the sniffing deadline here.
		return needMoreOrCap(data)
	}
	return "", ErrNotFound
}

func (s *Sniffer) SniffHttp() (d string, err error) {
	return sniffHTTPBuffer(s.buf.Bytes(), s.stream)
}

// sniffHTTPBuffer is the buffer-based core of the HTTP sniffer, shared by the
// synchronous path and the watch-only accumulation (see sniffTlsBuffer).
func sniffHTTPBuffer(b []byte, stream bool) (d string, err error) {
	// First byte should be printable.
	if len(b) == 0 || !unicode.IsPrint(rune(b[0])) {
		return "", ErrNotApplicable
	}

	// Search method.
	search := b
	if len(search) > 12 {
		search = search[:12]
	}
	method, _, found := bytes.Cut(search, []byte(" "))
	if !found {
		// The space after the method can arrive in a later read. Only a stream
		// can supply it, and only while the bytes so far spell the start of a
		// method.
		if stream && isHttpMethodPrefix(search) {
			return "", ErrNeedMore
		}
		return "", ErrNotApplicable
	}
	if !common.IsValidHttpMethodBytes(method) {
		return "", ErrNotApplicable
	}

	// Now we assume it is an HTTP packet. We should not return NotApplicableError after here.

	return sniffHTTPHostHeader(b)
}
