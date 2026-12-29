/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

// Modified from https://github.com/v2fly/v2ray-core/blob/42b166760b2ba8d984e514b830fcd44e23728e43/infra/conf/geodata/memconservative

package geodata

import (
	"fmt"
	"os"
	"strings"

	log "github.com/daeuniverse/dae/pkg/logger"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

// entryMatchesCode scans a serialized GeoIP or GeoSite message for field 1
// (country_code) without unmarshaling any other fields.
func entryMatchesCode(entry []byte, code string, codeASCII bool) bool {
	b := entry
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return false
		}
		b = b[n:]
		if num == 1 && typ == protowire.BytesType {
			val, n := protowire.ConsumeBytes(b)
			if n < 0 {
				return false
			}
			if codeASCII {
				return equalFoldASCII(val, code)
			}
			return strings.EqualFold(string(val), code)
		}
		n = protowire.ConsumeFieldValue(num, typ, b)
		if n < 0 {
			return false
		}
		b = b[n:]
	}
	return false
}

// findEntryInList streams through a serialized GeoIPList or GeoSiteList and
// returns the raw bytes of the first entry whose country_code matches code,
// avoiding full-list protobuf AST allocation.
func findEntryInList(listBytes []byte, code string) ([]byte, bool, error) {
	codeASCII := isASCII(code)
	b := listBytes
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return nil, false, protowire.ParseError(n)
		}
		b = b[n:]
		if num == 1 && typ == protowire.BytesType {
			entry, n := protowire.ConsumeBytes(b)
			if n < 0 {
				return nil, false, protowire.ParseError(n)
			}
			b = b[n:]
			if entryMatchesCode(entry, code, codeASCII) {
				return entry, true, nil
			}
			continue
		}
		n = protowire.ConsumeFieldValue(num, typ, b)
		if n < 0 {
			return nil, false, protowire.ParseError(n)
		}
		b = b[n:]
	}
	return nil, false, nil
}

func decodeGeoEntry[T any, PT interface {
	*T
	proto.Message
}](filepath string, idx *Index, code, kind, notFoundPrefix string) (*T, error) {
	var raw []byte
	var err error
	if idx != nil {
		raw, err = DecodeWithIndex(filepath, idx, code)
	} else {
		raw, err = Decode(filepath, code)
	}
	switch err {
	case nil:
		var msg T
		if err := proto.Unmarshal(raw, PT(&msg)); err != nil {
			return nil, err
		}
		return &msg, nil

	case errCodeNotFound:
		return nil, fmt.Errorf("%s %v not found in %v", notFoundPrefix, code, filepath)

	case errFailedToReadBytes, errFailedToReadExpectedLenBytes,
		errInvalidGeodataFile, errInvalidGeodataVarintLength:
		if fi, statErr := os.Stat(filepath); statErr == nil && fi.Size() > maxGeoEntryLength {
			return nil, fmt.Errorf("%s file %v is too large (%d bytes)", kind, filepath, fi.Size())
		}
		log.Warnf("failed to decode %s file: %s, fallback to the original ReadFile method", kind, filepath)
		listBytes, err := os.ReadFile(filepath)
		if err != nil {
			return nil, err
		}
		entry, found, err := findEntryInList(listBytes, code)
		if err != nil {
			return nil, err
		}
		if found {
			var msg T
			if err := proto.Unmarshal(entry, PT(&msg)); err != nil {
				return nil, err
			}
			return &msg, nil
		}

	default:
		return nil, err
	}

	return nil, fmt.Errorf("code %v not found in %v", code, filepath)
}

func UnmarshalGeoIp(filepath, code string) (*GeoIP, error) {
	return decodeGeoEntry[GeoIP](filepath, nil, code, "geoip", "country code")
}

func UnmarshalGeoSite(filepath, code string) (*GeoSite, error) {
	return decodeGeoEntry[GeoSite](filepath, nil, code, "geosite", "code")
}

func UnmarshalGeoIpWithIndex(filepath string, idx *Index, code string) (*GeoIP, error) {
	return decodeGeoEntry[GeoIP](filepath, idx, code, "geoip", "country code")
}

func UnmarshalGeoSiteWithIndex(filepath string, idx *Index, code string) (*GeoSite, error) {
	return decodeGeoEntry[GeoSite](filepath, idx, code, "geosite", "code")
}
