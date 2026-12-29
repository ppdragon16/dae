/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package logger

import (
	"bytes"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

const (
	ansiReset     = "\x1b[0m"
	ansiGreen     = "\x1b[32m"
	ansiYellow    = "\x1b[33m"
	ansiRed       = "\x1b[31m"
	ansiBlue      = "\x1b[34m"
	ansiCyan      = "\x1b[36m"
	ansiBrightBlk = "\x1b[90m"
)

func float64bits(f float64) uint64 { return math.Float64bits(f) }

func (l *Logger) emitMsg(level Level, fields []Field, msg string) {
	cfg := l.fmtCfg.Load()
	var ts []byte
	if !cfg.disableTimestamp {
		ts = l.CachedTimestamp()
	}
	base := bufPool.Get().(*[512]byte)
	buf := formatRecord(base[:0], cfg, ts, level, fields, msg, nil, false)
	l.WriteRaw(buf)
	bufPool.Put(base)
}

func (l *Logger) emitMsgBytes(level Level, fields []Field, msg []byte) {
	cfg := l.fmtCfg.Load()
	var ts []byte
	if !cfg.disableTimestamp {
		ts = l.CachedTimestamp()
	}
	base := bufPool.Get().(*[512]byte)
	buf := formatRecord(base[:0], cfg, ts, level, fields, "", msg, true)
	l.WriteRaw(buf)
	bufPool.Put(base)
}

func formatRecord(
	dst []byte,
	cfg *formatConfig,
	ts []byte,
	level Level,
	fields []Field,
	msgStr string,
	msgBytes []byte,
	useBytes bool,
) []byte {
	var stackFields [inlineFieldsCap]Field
	ordered := fields
	if !cfg.disableSorting && len(fields) > 1 {
		if len(fields) <= inlineFieldsCap {
			copy(stackFields[:], fields)
			ordered = stackFields[:len(fields)]
		} else {
			ordered = make([]Field, len(fields))
			copy(ordered, fields)
		}
		if cfg.forceFormatting || cfg.isTTY {
			sortFieldsTTY(ordered)
		} else {
			sortFieldsPlain(ordered)
		}
	}

	if cfg.forceFormatting || cfg.isTTY {
		colored := (cfg.forceColors || cfg.isTTY) && !cfg.disableColors
		dst = formatTTY(dst, cfg, ts, level, ordered, msgStr, msgBytes, useBytes, colored)
	} else {
		dst = formatPlain(dst, cfg, ts, level, ordered, msgStr, msgBytes, useBytes)
	}
	dst = append(dst, '\n')
	return dst
}

func plainOutKey(k string) string {
	switch k {
	case "time":
		return "fields.time"
	case "level":
		return "fields.level"
	case "msg":
		return "fields.msg"
	default:
		return k
	}
}

func sortFieldsPlain(fields []Field) {
	for i := 1; i < len(fields); i++ {
		cur := fields[i]
		curKey := plainOutKey(cur.Key)
		j := i - 1
		for j >= 0 && plainOutKey(fields[j].Key) > curKey {
			fields[j+1] = fields[j]
			j--
		}
		fields[j+1] = cur
	}
}

func sortFieldsTTY(fields []Field) {
	for i := 1; i < len(fields); i++ {
		cur := fields[i]
		j := i - 1
		for j >= 0 && fields[j].Key > cur.Key {
			fields[j+1] = fields[j]
			j--
		}
		fields[j+1] = cur
	}
}

func formatPlain(
	dst []byte,
	cfg *formatConfig,
	ts []byte,
	level Level,
	fields []Field,
	msgStr string,
	msgBytes []byte,
	useBytes bool,
) []byte {
	hasMsg := (useBytes && len(msgBytes) > 0) || (!useBytes && msgStr != "")
	if !cfg.disableTimestamp {
		dst = append(dst, "time="...)
		dst = appendQuotedBytes(dst, ts, cfg.quoteEmptyFields)
		dst = append(dst, ' ')
	}
	dst = append(dst, "level="...)
	dst = append(dst, level.String()...)
	if hasMsg || len(fields) > 0 {
		dst = append(dst, ' ')
	}
	if hasMsg {
		dst = append(dst, "msg="...)
		if useBytes {
			dst = appendQuotedBytes(dst, msgBytes, cfg.quoteEmptyFields)
		} else {
			dst = appendQuotedStr(dst, msgStr, cfg.quoteEmptyFields)
		}
		if len(fields) > 0 {
			dst = append(dst, ' ')
		}
	}
	for i := range fields {
		dst = append(dst, plainOutKey(fields[i].Key)...)
		dst = append(dst, '=')
		dst = appendFieldPlain(dst, fields[i], cfg.quoteEmptyFields)
		if i < len(fields)-1 {
			dst = append(dst, ' ')
		}
	}
	return dst
}

func levelTTYText(level Level) string {
	switch level {
	case TraceLevel:
		return "TRACE"
	case DebugLevel:
		return "DEBUG"
	case InfoLevel:
		return " INFO"
	case WarnLevel:
		return " WARN"
	case ErrorLevel:
		return "ERROR"
	case FatalLevel:
		return "FATAL"
	case PanicLevel:
		return "PANIC"
	default:
		return " UNKN"
	}
}

func levelTTYColor(level Level) string {
	switch level {
	case InfoLevel:
		return ansiGreen
	case WarnLevel:
		return ansiYellow
	case ErrorLevel, FatalLevel, PanicLevel:
		return ansiRed
	default:
		return ansiBlue
	}
}

func formatTTY(
	dst []byte,
	cfg *formatConfig,
	ts []byte,
	level Level,
	fields []Field,
	msgStr string,
	msgBytes []byte,
	useBytes bool,
	colored bool,
) []byte {
	color := levelTTYColor(level)
	levelText := levelTTYText(level)

	var prefixStr string
	var prefixBytes []byte
	hasPrefixField := false
	for i := range fields {
		if fields[i].Key == "prefix" {
			hasPrefixField = true
			if fields[i].kind == kindString && fields[i].str != "" {
				prefixStr = fields[i].str
			}
			break
		}
	}

	if !hasPrefixField {
		if useBytes {
			if p, rest := extractPrefixBytes(msgBytes); len(p) > 0 {
				prefixBytes = p
				msgBytes = rest
			}
		} else {
			if p, rest := extractPrefix(msgStr); p != "" {
				prefixStr = p
				msgStr = rest
			}
		}
	}

	if !cfg.disableTimestamp {
		if colored {
			dst = append(dst, ansiBrightBlk...)
		}
		dst = append(dst, '[')
		dst = append(dst, ts...)
		dst = append(dst, ']')
		if colored {
			dst = append(dst, ansiReset...)
		}
		dst = append(dst, ' ')
	}
	if colored {
		dst = append(dst, color...)
	}
	dst = append(dst, levelText...)
	if colored {
		dst = append(dst, ansiReset...)
	}
	if prefixStr != "" || len(prefixBytes) > 0 {
		if colored {
			dst = append(dst, ansiCyan...)
		}
		dst = append(dst, ' ')
		if prefixStr != "" {
			dst = append(dst, prefixStr...)
		} else {
			dst = append(dst, prefixBytes...)
		}
		dst = append(dst, ':')
		if colored {
			dst = append(dst, ansiReset...)
		}
	}
	dst = append(dst, ' ')
	if useBytes {
		dst = append(dst, msgBytes...)
	} else {
		dst = append(dst, msgStr...)
	}

	for i := range fields {
		if fields[i].Key == "prefix" {
			continue
		}
		dst = append(dst, ' ')
		if colored {
			dst = append(dst, color...)
			dst = append(dst, fields[i].Key...)
			dst = append(dst, ansiReset...)
		} else {
			dst = append(dst, fields[i].Key...)
		}
		dst = append(dst, '=')
		dst = appendFieldTTY(dst, fields[i])
	}
	return dst
}

func extractPrefix(msg string) (prefix, rest string) {
	if !strings.HasPrefix(msg, "[") {
		return "", msg
	}
	end := strings.IndexByte(msg, ']')
	if end <= 1 {
		return "", msg
	}
	return msg[1:end], strings.TrimSpace(msg[end+1:])
}

func extractPrefixBytes(msg []byte) (prefix, rest []byte) {
	if len(msg) == 0 || msg[0] != '[' {
		return nil, msg
	}
	end := bytes.IndexByte(msg, ']')
	if end <= 1 {
		return nil, msg
	}
	return msg[1:end], bytes.TrimSpace(msg[end+1:])
}

func needsQuoting(text string, quoteEmpty bool) bool {
	if quoteEmpty && len(text) == 0 {
		return true
	}
	for i := 0; i < len(text); i++ {
		ch := text[i]
		if !((ch >= 'a' && ch <= 'z') ||
			(ch >= 'A' && ch <= 'Z') ||
			(ch >= '0' && ch <= '9') ||
			ch == '-' || ch == '.') {
			return true
		}
	}
	return false
}

func needsQuotingBytes(text []byte, quoteEmpty bool) bool {
	if quoteEmpty && len(text) == 0 {
		return true
	}
	for _, ch := range text {
		if !((ch >= 'a' && ch <= 'z') ||
			(ch >= 'A' && ch <= 'Z') ||
			(ch >= '0' && ch <= '9') ||
			ch == '-' || ch == '.') {
			return true
		}
	}
	return false
}

func appendQuotedStr(dst []byte, s string, quoteEmpty bool) []byte {
	if needsQuoting(s, quoteEmpty) {
		return strconv.AppendQuote(dst, s)
	}
	return append(dst, s...)
}

func appendQuotedBytes(dst, b []byte, quoteEmpty bool) []byte {
	if needsQuotingBytes(b, quoteEmpty) {
		return strconv.AppendQuote(dst, string(b))
	}
	return append(dst, b...)
}

func appendFieldPlain(dst []byte, f Field, quoteEmpty bool) []byte {
	switch f.kind {
	case kindString:
		return appendQuotedStr(dst, f.str, quoteEmpty)
	case kindInt64:
		return strconv.AppendInt(dst, int64(f.num), 10)
	case kindUint64:
		return strconv.AppendUint(dst, f.num, 10)
	case kindFloat64:
		var tmp [32]byte
		return appendQuotedBytes(dst, strconv.AppendFloat(tmp[:0], math.Float64frombits(f.num), 'g', -1, 64), quoteEmpty)
	case kindBool:
		return strconv.AppendBool(dst, f.num != 0)
	case kindDuration:
		return appendQuotedStr(dst, time.Duration(f.num).String(), quoteEmpty)
	case kindError:
		if f.anyV == nil {
			return appendQuotedStr(dst, "<nil>", quoteEmpty)
		}
		err, ok := f.anyV.(error)
		if !ok || err == nil {
			return appendQuotedStr(dst, "<nil>", quoteEmpty)
		}
		return appendQuotedStr(dst, err.Error(), quoteEmpty)
	default:
		if f.anyV == nil {
			return appendQuotedStr(dst, "<nil>", quoteEmpty)
		}
		return appendQuotedStr(dst, fmt.Sprint(f.anyV), quoteEmpty)
	}
}

func appendFieldTTY(dst []byte, f Field) []byte {
	switch f.kind {
	case kindString:
		return append(dst, f.str...)
	case kindInt64:
		return strconv.AppendInt(dst, int64(f.num), 10)
	case kindUint64:
		return strconv.AppendUint(dst, f.num, 10)
	case kindFloat64:
		return strconv.AppendFloat(dst, math.Float64frombits(f.num), 'g', -1, 64)
	case kindBool:
		return strconv.AppendBool(dst, f.num != 0)
	case kindDuration:
		return append(dst, time.Duration(f.num).String()...)
	case kindError:
		if f.anyV == nil {
			return append(dst, "<nil>"...)
		}
		err, ok := f.anyV.(error)
		if !ok || err == nil {
			return append(dst, "<nil>"...)
		}
		return append(dst, err.Error()...)
	default:
		if f.anyV == nil {
			return append(dst, "<nil>"...)
		}
		return fmt.Appendf(dst, "%+v", f.anyV)
	}
}
