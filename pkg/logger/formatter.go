/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package logger

import (
	"bytes"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sirupsen/logrus"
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

// TextFormatter formats logrus entries in the same layout as
// logrus-prefixed-formatter (and matching pkg/logger/fastlog for non-TTY output)
// without pulling in external color/TTY dependencies.
type TextFormatter struct {
	DisableTimestamp bool
	TimestampFormat  string
	DisableColors    bool
	ForceColors      bool
	ForceFormatting  bool
	DisableSorting   bool
	QuoteEmptyFields bool

	once       sync.Once
	isTerminal bool
}

func (f *TextFormatter) init(entry *logrus.Entry) {
	if entry.Logger != nil {
		f.isTerminal = isTerminal(entry.Logger.Out)
	}
}

func (f *TextFormatter) Format(entry *logrus.Entry) ([]byte, error) {
	f.once.Do(func() { f.init(entry) })

	keys := make([]string, 0, len(entry.Data))
	for k := range entry.Data {
		keys = append(keys, k)
	}
	if !f.DisableSorting {
		slices.Sort(keys)
	}

	b := entry.Buffer
	if b == nil {
		b = &bytes.Buffer{}
	}

	tsFormat := f.TimestampFormat
	if tsFormat == "" {
		tsFormat = time.RFC3339
	}

	if f.ForceFormatting || f.isTerminal {
		colored := (f.ForceColors || f.isTerminal) && !f.DisableColors
		f.formatTTY(b, entry, keys, tsFormat, colored)
	} else {
		f.formatPlain(b, entry, keys, tsFormat)
	}
	b.WriteByte('\n')
	return b.Bytes(), nil
}

func (f *TextFormatter) formatPlain(b *bytes.Buffer, entry *logrus.Entry, keys []string, tsFormat string) {
	if !f.DisableTimestamp {
		f.appendKV(b, "time", entry.Time.Format(tsFormat), true)
	}
	f.appendKV(b, "level", entry.Level.String(), entry.Message != "" || len(keys) > 0)
	if entry.Message != "" {
		f.appendKV(b, "msg", entry.Message, len(keys) > 0)
	}
	type kv struct {
		outKey string
		orig   string
	}
	if len(keys) == 0 {
		return
	}
	pairs := make([]kv, len(keys))
	hasClash := false
	for i, k := range keys {
		outKey := k
		switch k {
		case "time", "level", "msg":
			outKey = "fields." + k
			hasClash = true
		}
		pairs[i] = kv{outKey: outKey, orig: k}
	}
	if hasClash && !f.DisableSorting {
		slices.SortFunc(pairs, func(a, b kv) int {
			return strings.Compare(a.outKey, b.outKey)
		})
	}
	for i, p := range pairs {
		f.appendKV(b, p.outKey, entry.Data[p.orig], i < len(pairs)-1)
	}
}

func (f *TextFormatter) formatTTY(b *bytes.Buffer, entry *logrus.Entry, keys []string, tsFormat string, colored bool) {
	var levelColor string
	switch entry.Level {
	case logrus.InfoLevel:
		levelColor = ansiGreen
	case logrus.WarnLevel:
		levelColor = ansiYellow
	case logrus.ErrorLevel, logrus.FatalLevel, logrus.PanicLevel:
		levelColor = ansiRed
	default:
		levelColor = ansiBlue
	}

	levelText := entry.Level.String()
	if entry.Level == logrus.WarnLevel {
		levelText = "warn"
	}
	levelText = fmt.Sprintf("%5s", strings.ToUpper(levelText))

	message := entry.Message
	prefix := ""
	if v, ok := entry.Data["prefix"]; ok {
		if ps, ok := v.(string); ok && ps != "" {
			prefix = " " + ps + ":"
		}
	} else if p, trimmed := extractPrefix(entry.Message); p != "" {
		prefix = " " + p + ":"
		message = trimmed
	}

	if !f.DisableTimestamp {
		ts := "[" + entry.Time.Format(tsFormat) + "]"
		if colored {
			b.WriteString(ansiBrightBlk)
			b.WriteString(ts)
			b.WriteString(ansiReset)
		} else {
			b.WriteString(ts)
		}
		b.WriteByte(' ')
	}
	if colored {
		b.WriteString(levelColor)
		b.WriteString(levelText)
		b.WriteString(ansiReset)
	} else {
		b.WriteString(levelText)
	}
	if prefix != "" {
		if colored {
			b.WriteString(ansiCyan)
			b.WriteString(prefix)
			b.WriteString(ansiReset)
		} else {
			b.WriteString(prefix)
		}
	}
	b.WriteByte(' ')
	b.WriteString(message)

	for _, k := range keys {
		if k == "prefix" {
			continue
		}
		b.WriteByte(' ')
		if colored {
			b.WriteString(levelColor)
			b.WriteString(k)
			b.WriteString(ansiReset)
		} else {
			b.WriteString(k)
		}
		fmt.Fprintf(b, "=%+v", entry.Data[k])
	}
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

func (f *TextFormatter) needsQuoting(text string) bool {
	if f.QuoteEmptyFields && len(text) == 0 {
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

func (f *TextFormatter) appendKV(b *bytes.Buffer, key string, value any, appendSpace bool) {
	b.WriteString(key)
	b.WriteByte('=')
	var s string
	switch v := value.(type) {
	case string:
		s = v
	case error:
		s = v.Error()
	default:
		s = fmt.Sprint(v)
	}
	if f.needsQuoting(s) {
		b.Write(strconv.AppendQuote(b.AvailableBuffer(), s))
	} else {
		b.WriteString(s)
	}
	if appendSpace {
		b.WriteByte(' ')
	}
}
