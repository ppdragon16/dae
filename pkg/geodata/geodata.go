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

	log "github.com/sirupsen/logrus"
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

func UnmarshalGeoIp(filepath, code string) (*GeoIP, error) {
	geoipBytes, err := Decode(filepath, code)
	switch err {
	case nil:
		var geoip GeoIP
		if err := proto.Unmarshal(geoipBytes, &geoip); err != nil {
			return nil, err
		}
		return &geoip, nil

	case errCodeNotFound:
		return nil, fmt.Errorf("country code %v not found in %v", code, filepath)

	case errFailedToReadBytes, errFailedToReadExpectedLenBytes,
		errInvalidGeodataFile, errInvalidGeodataVarintLength:
		if fi, statErr := os.Stat(filepath); statErr == nil && fi.Size() > maxGeoEntryLength {
			return nil, fmt.Errorf("geoip file %v is too large (%d bytes)", filepath, fi.Size())
		}
		log.Warnln("failed to decode geoip file: ", filepath, ", fallback to the original ReadFile method")
		listBytes, err := os.ReadFile(filepath)
		if err != nil {
			return nil, err
		}
		entry, found, err := findEntryInList(listBytes, code)
		if err != nil {
			return nil, err
		}
		if found {
			var geoip GeoIP
			if err := proto.Unmarshal(entry, &geoip); err != nil {
				return nil, err
			}
			return &geoip, nil
		}

	default:
		return nil, err
	}

	return nil, fmt.Errorf("code %v not found in %v", code, filepath)
}

func UnmarshalGeoSite(filepath, code string) (*GeoSite, error) {
	geositeBytes, err := Decode(filepath, code)
	switch err {
	case nil:
		var geosite GeoSite
		if err := proto.Unmarshal(geositeBytes, &geosite); err != nil {
			return nil, err
		}
		return &geosite, nil

	case errCodeNotFound:
		return nil, fmt.Errorf("code %v not found in %v", code, filepath)

	case errFailedToReadBytes, errFailedToReadExpectedLenBytes,
		errInvalidGeodataFile, errInvalidGeodataVarintLength:
		if fi, statErr := os.Stat(filepath); statErr == nil && fi.Size() > maxGeoEntryLength {
			return nil, fmt.Errorf("geosite file %v is too large (%d bytes)", filepath, fi.Size())
		}
		log.Warnln("failed to decode geoip file: ", filepath, ", fallback to the original ReadFile method")
		listBytes, err := os.ReadFile(filepath)
		if err != nil {
			return nil, err
		}
		entry, found, err := findEntryInList(listBytes, code)
		if err != nil {
			return nil, err
		}
		if found {
			var geosite GeoSite
			if err := proto.Unmarshal(entry, &geosite); err != nil {
				return nil, err
			}
			return &geosite, nil
		}

	default:
		return nil, err
	}

	return nil, fmt.Errorf("code %v not found in %v", code, filepath)
}
