/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package dns

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/daeuniverse/dae/common/dnswire"
	"github.com/daeuniverse/dae/component/routing"
	"github.com/daeuniverse/dae/pkg/config_parser"
)

func uint16LookupParserFactory[V ~int | ~uint16](
	table map[string]V,
	kind string,
	callback func(f *config_parser.Function, values []uint16, overrideOutbound *routing.Outbound) (err error),
) routing.FunctionParser {
	return routing.EmptyKeyPlainParserFactory(func(f *config_parser.Function, paramValueGroup []string, overrideOutbound *routing.Outbound) (err error) {
		values := make([]uint16, 0, len(paramValueGroup))
		for _, v := range paramValueGroup {
			if n, ok := table[strings.ToUpper(v)]; ok {
				values = append(values, uint16(n))
				continue
			}
			if val, err := strconv.ParseUint(v, 0, 16); err == nil {
				values = append(values, uint16(val))
				continue
			}
			return fmt.Errorf("unknown %s: %v", kind, v)
		}
		return callback(f, values, overrideOutbound)
	})
}

// RCodeParserFactory parses the rcode operands: DNS response codes by name
// (`rcode(NXDOMAIN)`, case-insensitive) or by number (`rcode(3)`). Like qtype,
// operands are bare values; a named parameter would be read as one more
// operand and build a different rule from a typo.
func RCodeParserFactory(callback func(f *config_parser.Function, rcodes []uint16, overrideOutbound *routing.Outbound) (err error)) routing.FunctionParser {
	return uint16LookupParserFactory(dnswire.StringToRcode, "DNS response code", callback)
}

// TypeParserFactory parses the qtype operands. The DNS request types are bare
// values (`qtype(1, AAAA)`), so the factory reuses the routing package's
// empty-key contract: a named parameter would otherwise be read as one more
// operand and build a different rule from a typo.
func TypeParserFactory(callback func(f *config_parser.Function, types []uint16, overrideOutbound *routing.Outbound) (err error)) routing.FunctionParser {
	return uint16LookupParserFactory(dnswire.StringToType, "DNS request type", callback)
}
