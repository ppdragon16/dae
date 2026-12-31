/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package logger

import (
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gopkg.in/natefinch/lumberjack.v2"
)

// Level matches logrus severity ordering (lower value is more severe).
type Level uint32

const (
	PanicLevel Level = iota
	FatalLevel
	ErrorLevel
	WarnLevel
	InfoLevel
	DebugLevel
	TraceLevel
)

func (l Level) String() string {
	switch l {
	case PanicLevel:
		return "panic"
	case FatalLevel:
		return "fatal"
	case ErrorLevel:
		return "error"
	case WarnLevel:
		return "warning"
	case InfoLevel:
		return "info"
	case DebugLevel:
		return "debug"
	case TraceLevel:
		return "trace"
	default:
		return "unknown"
	}
}

// ParseLevel parses a case-insensitive log level name.
func ParseLevel(lvl string) (Level, error) {
	switch strings.ToLower(lvl) {
	case "panic":
		return PanicLevel, nil
	case "fatal":
		return FatalLevel, nil
	case "error":
		return ErrorLevel, nil
	case "warn", "warning":
		return WarnLevel, nil
	case "info":
		return InfoLevel, nil
	case "debug":
		return DebugLevel, nil
	case "trace":
		return TraceLevel, nil
	default:
		return InfoLevel, fmt.Errorf("not a valid level: %q", lvl)
	}
}

// ErrorKey is the field key used by WithError.
const ErrorKey = "error"

// Fields is kept for drop-in compatibility with map-based structured logging calls.
type Fields map[string]any

type fieldKind uint8

const (
	kindAny fieldKind = iota
	kindString
	kindInt64
	kindUint64
	kindFloat64
	kindBool
	kindDuration
	kindError
)

// Field is a typed structured log field that avoids heap allocations and boxing.
type Field struct {
	Key  string
	kind fieldKind
	str  string
	num  uint64
	anyV any
}

func Str(k, v string) Field {
	return Field{Key: k, kind: kindString, str: v}
}

func Int(k string, v int) Field {
	return Field{Key: k, kind: kindInt64, num: uint64(v)}
}

func Int64(k string, v int64) Field {
	return Field{Key: k, kind: kindInt64, num: uint64(v)}
}

func Uint(k string, v uint64) Field {
	return Field{Key: k, kind: kindUint64, num: v}
}

func Float64(k string, v float64) Field {
	return Field{Key: k, kind: kindFloat64, num: float64bits(v)}
}

func Bool(k string, v bool) Field {
	var n uint64
	if v {
		n = 1
	}
	return Field{Key: k, kind: kindBool, num: n}
}

func Dur(k string, v time.Duration) Field {
	return Field{Key: k, kind: kindDuration, num: uint64(v)}
}

func Err(err error) Field {
	return Field{Key: ErrorKey, kind: kindError, anyV: err}
}

func Any(k string, v any) Field {
	if v == nil {
		return Field{Key: k, kind: kindAny}
	}
	switch x := v.(type) {
	case string:
		return Str(k, x)
	case int:
		return Int(k, x)
	case int64:
		return Int64(k, x)
	case int32:
		return Int64(k, int64(x))
	case int16:
		return Int64(k, int64(x))
	case int8:
		return Int64(k, int64(x))
	case uint:
		return Uint(k, uint64(x))
	case uint64:
		return Uint(k, x)
	case uint32:
		return Uint(k, uint64(x))
	case uint16:
		return Uint(k, uint64(x))
	case uint8:
		return Uint(k, uint64(x))
	case uintptr:
		return Uint(k, uint64(x))
	case float64:
		return Float64(k, x)
	case float32:
		return Float64(k, float64(x))
	case bool:
		return Bool(k, x)
	case time.Duration:
		return Dur(k, x)
	case error:
		return Field{Key: k, kind: kindError, anyV: x}
	default:
		return Field{Key: k, kind: kindAny, anyV: v}
	}
}

const inlineFieldsCap = 8

// Entry is a value-type log entry carrying up to 8 inline fields on the stack.
// Chaining WithStr/WithInt/WithError/WithField keeps all state off the heap.
type Entry struct {
	logger *Logger
	inline [inlineFieldsCap]Field
	n      int
	extra  []Field
}

func (e Entry) addField(f Field) Entry {
	for i := 0; i < e.n; i++ {
		if e.inline[i].Key == f.Key {
			e.inline[i] = f
			return e
		}
	}
	for i := 0; i < len(e.extra); i++ {
		if e.extra[i].Key == f.Key {
			next := make([]Field, len(e.extra))
			copy(next, e.extra)
			next[i] = f
			e.extra = next
			return e
		}
	}
	if e.n < inlineFieldsCap {
		e.inline[e.n] = f
		e.n++
		return e
	}
	next := make([]Field, len(e.extra)+1)
	copy(next, e.extra)
	next[len(e.extra)] = f
	e.extra = next
	return e
}

func (e Entry) WithField(key string, value any) Entry {
	return e.addField(Any(key, value))
}

func (e Entry) WithFields(fields Fields) Entry {
	if len(fields) == 0 {
		return e
	}
	if e.n+len(fields) > inlineFieldsCap {
		needExtra := e.n + len(fields) - inlineFieldsCap
		if needExtra < len(e.extra)+len(fields) {
			needExtra = len(e.extra) + len(fields)
		}
		if len(e.extra) > 0 {
			next := make([]Field, len(e.extra), len(e.extra)+needExtra)
			copy(next, e.extra)
			e.extra = next
		} else {
			e.extra = make([]Field, 0, needExtra)
		}
		for k, v := range fields {
			f := Any(k, v)
			updated := false
			for i := 0; i < e.n; i++ {
				if e.inline[i].Key == f.Key {
					e.inline[i] = f
					updated = true
					break
				}
			}
			if updated {
				continue
			}
			for i := 0; i < len(e.extra); i++ {
				if e.extra[i].Key == f.Key {
					e.extra[i] = f
					updated = true
					break
				}
			}
			if updated {
				continue
			}
			if e.n < inlineFieldsCap {
				e.inline[e.n] = f
				e.n++
			} else {
				e.extra = append(e.extra, f)
			}
		}
		return e
	}
	for k, v := range fields {
		e = e.addField(Any(k, v))
	}
	return e
}

func (e Entry) WithError(err error) Entry {
	return e.addField(Err(err))
}

func (e Entry) WithStr(key, val string) Entry {
	return e.addField(Str(key, val))
}

func (e Entry) WithInt(key string, val int) Entry {
	return e.addField(Int(key, val))
}

func (e Entry) WithUint(key string, val uint64) Entry {
	return e.addField(Uint(key, val))
}

func (e Entry) WithBool(key string, val bool) Entry {
	return e.addField(Bool(key, val))
}

func (e Entry) WithDur(key string, val time.Duration) Entry {
	return e.addField(Dur(key, val))
}

func (e Entry) logTarget() *Logger {
	if e.logger != nil {
		return e.logger
	}
	return stdLogger
}

func (e Entry) fieldsInto(dst []Field) []Field {
	dst = append(dst, e.inline[:e.n]...)
	if len(e.extra) > 0 {
		dst = append(dst, e.extra...)
	}
	return dst
}

func (e Entry) emitWithFields(level Level, msg string) {
	l := e.logTarget()
	if !l.IsLevelEnabled(level) {
		return
	}
	if len(e.extra) == 0 {
		l.emitMsg(level, e.inline[:e.n], msg)
		return
	}
	all := make([]Field, 0, e.n+len(e.extra))
	all = e.fieldsInto(all)
	l.emitMsg(level, all, msg)
}

func (e Entry) emitBytesWithFields(level Level, msg []byte) {
	l := e.logTarget()
	if !l.IsLevelEnabled(level) {
		return
	}
	if len(e.extra) == 0 {
		l.emitMsgBytes(level, e.inline[:e.n], msg)
		return
	}
	all := make([]Field, 0, e.n+len(e.extra))
	all = e.fieldsInto(all)
	l.emitMsgBytes(level, all, msg)
}

func (e Entry) emitArgs(level Level, addSpaces bool, args []any) {
	l := e.logTarget()
	if !l.IsLevelEnabled(level) {
		return
	}
	if len(args) == 1 {
		if s, ok := args[0].(string); ok {
			e.emitWithFields(level, s)
			return
		}
	}
	base := bufPool.Get().(*[512]byte)
	msg := formatArgs(base[:0], addSpaces, args)
	e.emitBytesWithFields(level, msg)
	bufPool.Put(base)
}

func (e Entry) emitFmt(level Level, format string, args []any) {
	l := e.logTarget()
	if !l.IsLevelEnabled(level) {
		return
	}
	base := bufPool.Get().(*[512]byte)
	msg := fmt.Appendf(base[:0], format, args...)
	e.emitBytesWithFields(level, msg)
	bufPool.Put(base)
}

func (e Entry) Log(level Level, msg string, fields ...Field) {
	l := e.logTarget()
	if !l.IsLevelEnabled(level) {
		return
	}
	if len(fields) == 0 && len(e.extra) == 0 {
		l.emitMsg(level, e.inline[:e.n], msg)
		return
	}
	if e.n+len(fields) <= inlineFieldsCap && len(e.extra) == 0 {
		var tmp [inlineFieldsCap]Field
		n := copy(tmp[:], e.inline[:e.n])
		for _, f := range fields {
			replaced := false
			for i := 0; i < n; i++ {
				if tmp[i].Key == f.Key {
					tmp[i] = f
					replaced = true
					break
				}
			}
			if !replaced {
				tmp[n] = f
				n++
			}
		}
		l.emitMsg(level, tmp[:n], msg)
		return
	}
	all := make([]Field, 0, e.n+len(e.extra)+len(fields))
	all = e.fieldsInto(all)
	for _, f := range fields {
		replaced := false
		for i := range all {
			if all[i].Key == f.Key {
				all[i] = f
				replaced = true
				break
			}
		}
		if !replaced {
			all = append(all, f)
		}
	}
	l.emitMsg(level, all, msg)
}

func (e Entry) Trace(args ...any)     { e.emitArgs(TraceLevel, false, args) }
func (e Entry) Debug(args ...any)     { e.emitArgs(DebugLevel, false, args) }
func (e Entry) Info(args ...any)      { e.emitArgs(InfoLevel, false, args) }
func (e Entry) Warn(args ...any)      { e.emitArgs(WarnLevel, false, args) }
func (e Entry) Warning(args ...any)   { e.emitArgs(WarnLevel, false, args) }
func (e Entry) Error(args ...any)     { e.emitArgs(ErrorLevel, false, args) }
func (e Entry) Traceln(args ...any)   { e.emitArgs(TraceLevel, true, args) }
func (e Entry) Debugln(args ...any)   { e.emitArgs(DebugLevel, true, args) }
func (e Entry) Infoln(args ...any)    { e.emitArgs(InfoLevel, true, args) }
func (e Entry) Warnln(args ...any)    { e.emitArgs(WarnLevel, true, args) }
func (e Entry) Warningln(args ...any) { e.emitArgs(WarnLevel, true, args) }
func (e Entry) Errorln(args ...any)   { e.emitArgs(ErrorLevel, true, args) }

func (e Entry) Tracef(format string, args ...any)   { e.emitFmt(TraceLevel, format, args) }
func (e Entry) Debugf(format string, args ...any)   { e.emitFmt(DebugLevel, format, args) }
func (e Entry) Infof(format string, args ...any)    { e.emitFmt(InfoLevel, format, args) }
func (e Entry) Warnf(format string, args ...any)    { e.emitFmt(WarnLevel, format, args) }
func (e Entry) Warningf(format string, args ...any) { e.emitFmt(WarnLevel, format, args) }
func (e Entry) Errorf(format string, args ...any)   { e.emitFmt(ErrorLevel, format, args) }

func (e Entry) Fatal(args ...any) {
	e.emitArgs(FatalLevel, false, args)
	e.logTarget().exit(1)
}
func (e Entry) Fatalln(args ...any) {
	e.emitArgs(FatalLevel, true, args)
	e.logTarget().exit(1)
}
func (e Entry) Fatalf(format string, args ...any) {
	e.emitFmt(FatalLevel, format, args)
	e.logTarget().exit(1)
}

func (e Entry) Panic(args ...any) {
	base := bufPool.Get().(*[512]byte)
	msg := formatArgs(base[:0], false, args)
	e.emitBytesWithFields(PanicLevel, msg)
	s := string(msg)
	bufPool.Put(base)
	panic(s)
}
func (e Entry) Panicln(args ...any) {
	base := bufPool.Get().(*[512]byte)
	msg := formatArgs(base[:0], true, args)
	e.emitBytesWithFields(PanicLevel, msg)
	s := string(msg)
	bufPool.Put(base)
	panic(s)
}
func (e Entry) Panicf(format string, args ...any) {
	base := bufPool.Get().(*[512]byte)
	msg := fmt.Appendf(base[:0], format, args...)
	e.emitBytesWithFields(PanicLevel, msg)
	s := string(msg)
	bufPool.Put(base)
	panic(s)
}

type tsEntry struct {
	unix   int64
	format string
	n      uint8
	buf    [64]byte
}

type formatConfig struct {
	isTTY            bool
	disableTimestamp bool
	disableColors    bool
	forceColors      bool
	forceFormatting  bool
	disableSorting   bool
	quoteEmptyFields bool
}

// Logger is a thread-safe, zero-allocation structured logger shared by both
// general daemon logging and pkg/logger/fastlog.
type Logger struct {
	level          atomic.Uint32
	fastLogEnabled atomic.Bool
	fmtCfg         atomic.Pointer[formatConfig]

	tsFormat atomic.Pointer[string]
	tsCache  atomic.Pointer[tsEntry]
	tsMu     sync.Mutex

	mu             sync.Mutex
	out            io.Writer
	writeErrAtNano int64
	exitFunc       func(int)
}

const writeErrReportInterval = 60 * time.Second

var (
	stderrOut io.Writer = os.Stderr
	bufPool             = sync.Pool{
		New: func() any {
			return new([512]byte)
		},
	}
)

var (
	stdLogger   = New()
	logFilePath atomic.Pointer[string]
)

func New() *Logger {
	l := &Logger{
		out:      os.Stderr,
		exitFunc: os.Exit,
	}
	l.level.Store(uint32(InfoLevel))
	defFmt := time.RFC3339
	l.tsFormat.Store(&defFmt)
	l.fmtCfg.Store(&formatConfig{
		isTTY: isTerminal(os.Stderr),
	})
	return l
}

func StandardLogger() *Logger {
	return stdLogger
}

func SetLogger(logLevel string, disableTimestamp bool, logFileOpt *lumberjack.Logger) {
	level, err := ParseLevel(logLevel)
	if err != nil {
		level = InfoLevel
	}

	stdLogger.SetLevel(level)
	// Configure formatting BEFORE enabling fastlog so no concurrent event
	// observes the default RFC3339 timestamp format during startup.
	stdLogger.SetDisableTimestamp(disableTimestamp)
	stdLogger.SetTimestampFormat("Jan 02 15:04:05")
	// A nil logFileOpt (the reload path) means "keep the current output
	// untouched": it is already validated by the initial run, re-wrapping it
	// here would stack one validator per reload, and re-deriving the log
	// path is both unnecessary and nil-unsafe.
	if logFileOpt != nil {
		out := &ByteValidator{W: logFileOpt}
		stdLogger.SetOutput(out)
		stdLogger.SetFastLogEnabled(true)
		p := logFileOpt.Filename
		logFilePath.Store(&p)
	}
}

// LogFilePath returns the current log file path, or "" when not file-backed.
func LogFilePath() string {
	if p := logFilePath.Load(); p != nil {
		return *p
	}
	return ""
}

func (l *Logger) SetLevel(level Level) {
	l.level.Store(uint32(level))
}

func (l *Logger) GetLevel() Level {
	return Level(l.level.Load())
}

func (l *Logger) IsLevelEnabled(level Level) bool {
	return l.level.Load() >= uint32(level)
}

func (l *Logger) SetFastLogEnabled(enabled bool) {
	l.fastLogEnabled.Store(enabled)
}

func (l *Logger) FastLogEnabled() bool {
	return l.fastLogEnabled.Load()
}

func (l *Logger) SetOutput(w io.Writer) {
	tty := isTerminal(w)
	l.mu.Lock()
	l.out = w
	l.writeErrAtNano = 0
	cfg := *l.fmtCfg.Load()
	cfg.isTTY = tty
	l.fmtCfg.Store(&cfg)
	l.mu.Unlock()
}

func (l *Logger) GetOutput() io.Writer {
	l.mu.Lock()
	w := l.out
	l.mu.Unlock()
	return w
}

func (l *Logger) SetDisableTimestamp(disable bool) {
	l.mu.Lock()
	cfg := *l.fmtCfg.Load()
	cfg.disableTimestamp = disable
	l.fmtCfg.Store(&cfg)
	l.mu.Unlock()
}

func (l *Logger) SetTimestampFormat(format string) {
	if format == "" {
		format = time.RFC3339
	}
	l.tsMu.Lock()
	l.tsFormat.Store(&format)
	l.tsCache.Store(nil)
	l.tsMu.Unlock()
}

func (l *Logger) exit(code int) {
	l.mu.Lock()
	fn := l.exitFunc
	l.mu.Unlock()
	if fn != nil {
		fn(code)
		return
	}
	os.Exit(code)
}

// CachedTimestamp returns a cached formatted timestamp slice for the current
// Unix second. time.Time.AppendFormat runs at most once per second.
// The returned slice has cap == len so callers cannot overwrite the shared cache.
func (l *Logger) CachedTimestamp() []byte {
	now := time.Now()
	unix := now.Unix()
	fmtPtr := l.tsFormat.Load()
	if e := l.tsCache.Load(); e != nil && e.unix == unix && e.format == *fmtPtr {
		return e.buf[:e.n:e.n]
	}

	l.tsMu.Lock()
	defer l.tsMu.Unlock()
	fmtPtr = l.tsFormat.Load()
	if e := l.tsCache.Load(); e != nil && e.unix == unix && e.format == *fmtPtr {
		return e.buf[:e.n:e.n]
	}
	e := &tsEntry{unix: unix, format: *fmtPtr}
	formatted := now.AppendFormat(e.buf[:0], *fmtPtr)
	if len(formatted) > len(e.buf) {
		return formatted
	}
	e.n = uint8(len(formatted))
	l.tsCache.Store(e)
	return e.buf[:e.n:e.n]
}

// WriteRaw writes a preformatted log line directly to the logger's output
// under the shared write mutex.
func (l *Logger) WriteRaw(p []byte) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.out == nil {
		return
	}
	if _, err := l.out.Write(p); err != nil {
		l.reportWriteErrLocked(err)
		return
	}
	if l.writeErrAtNano != 0 {
		l.writeErrAtNano = 0
	}
}

func (l *Logger) reportWriteErrLocked(err error) {
	if l.out == os.Stderr || l.out == stderrOut || stderrOut == nil {
		return
	}
	now := time.Now().UnixNano()
	if l.writeErrAtNano == 0 || now-l.writeErrAtNano >= int64(writeErrReportInterval) {
		l.writeErrAtNano = now
		_, _ = fmt.Fprintf(stderrOut, "Failed to write to log: %v\n", err)
	}
}

func (l *Logger) WithField(key string, value any) Entry {
	return (Entry{logger: l}).WithField(key, value)
}

func (l *Logger) WithFields(fields Fields) Entry {
	return (Entry{logger: l}).WithFields(fields)
}

func (l *Logger) WithError(err error) Entry {
	return (Entry{logger: l}).WithError(err)
}

func (l *Logger) WithStr(key, val string) Entry {
	return (Entry{logger: l}).WithStr(key, val)
}

func (l *Logger) WithInt(key string, val int) Entry {
	return (Entry{logger: l}).WithInt(key, val)
}

func (l *Logger) WithUint(key string, val uint64) Entry {
	return (Entry{logger: l}).WithUint(key, val)
}

func (l *Logger) WithBool(key string, val bool) Entry {
	return (Entry{logger: l}).WithBool(key, val)
}

func (l *Logger) WithDur(key string, val time.Duration) Entry {
	return (Entry{logger: l}).WithDur(key, val)
}

// Log emits msg with fields on the zero-copy fast path without deduplicating
// keys; callers should pass unique field keys.
func (l *Logger) Log(level Level, msg string, fields ...Field) {
	if !l.IsLevelEnabled(level) {
		return
	}
	l.emitMsg(level, fields, msg)
}

func (l *Logger) DebugEnabled() bool {
	return l.IsLevelEnabled(DebugLevel)
}

func (l *Logger) WarnEnabled() bool {
	return l.IsLevelEnabled(WarnLevel)
}

func (l *Logger) DebugKV(msg string, kvs ...string) {
	l.emitKV(DebugLevel, msg, kvs)
}

func (l *Logger) WarnKV(msg string, kvs ...string) {
	l.emitKV(WarnLevel, msg, kvs)
}

func (l *Logger) ErrorKV(msg string, kvs ...string) {
	l.emitKV(ErrorLevel, msg, kvs)
}

func appendUniqueKV(fields []Field, k, v string) []Field {
	for i := range fields {
		if fields[i].Key == k {
			fields[i].kind = kindString
			fields[i].str = v
			return fields
		}
	}
	return append(fields, Str(k, v))
}

func (l *Logger) emitKV(level Level, msg string, kvs []string) {
	if !l.IsLevelEnabled(level) {
		return
	}
	if len(kvs) == 0 {
		l.emitMsg(level, nil, msg)
		return
	}
	pairs := (len(kvs) + 1) / 2
	var stack [inlineFieldsCap]Field
	var fields []Field
	if pairs <= inlineFieldsCap {
		fields = stack[:0]
	} else {
		fields = make([]Field, 0, pairs)
	}
	for i := 0; i+1 < len(kvs); i += 2 {
		fields = appendUniqueKV(fields, kvs[i], kvs[i+1])
	}
	if len(kvs)%2 == 1 {
		fields = appendUniqueKV(fields, kvs[len(kvs)-1], "!MISSING")
	}
	l.emitMsg(level, fields, msg)
}

func (l *Logger) emitArgs(level Level, addSpaces bool, args []any) {
	if !l.IsLevelEnabled(level) {
		return
	}
	if len(args) == 1 {
		if s, ok := args[0].(string); ok {
			l.emitMsg(level, nil, s)
			return
		}
	}
	base := bufPool.Get().(*[512]byte)
	msg := formatArgs(base[:0], addSpaces, args)
	l.emitMsgBytes(level, nil, msg)
	bufPool.Put(base)
}

func (l *Logger) emitFmt(level Level, format string, args []any) {
	if !l.IsLevelEnabled(level) {
		return
	}
	base := bufPool.Get().(*[512]byte)
	msg := fmt.Appendf(base[:0], format, args...)
	l.emitMsgBytes(level, nil, msg)
	bufPool.Put(base)
}

func (l *Logger) Trace(args ...any)     { l.emitArgs(TraceLevel, false, args) }
func (l *Logger) Debug(args ...any)     { l.emitArgs(DebugLevel, false, args) }
func (l *Logger) Info(args ...any)      { l.emitArgs(InfoLevel, false, args) }
func (l *Logger) Warn(args ...any)      { l.emitArgs(WarnLevel, false, args) }
func (l *Logger) Warning(args ...any)   { l.emitArgs(WarnLevel, false, args) }
func (l *Logger) Error(args ...any)     { l.emitArgs(ErrorLevel, false, args) }
func (l *Logger) Traceln(args ...any)   { l.emitArgs(TraceLevel, true, args) }
func (l *Logger) Debugln(args ...any)   { l.emitArgs(DebugLevel, true, args) }
func (l *Logger) Infoln(args ...any)    { l.emitArgs(InfoLevel, true, args) }
func (l *Logger) Warnln(args ...any)    { l.emitArgs(WarnLevel, true, args) }
func (l *Logger) Warningln(args ...any) { l.emitArgs(WarnLevel, true, args) }
func (l *Logger) Errorln(args ...any)   { l.emitArgs(ErrorLevel, true, args) }

func (l *Logger) Tracef(format string, args ...any)   { l.emitFmt(TraceLevel, format, args) }
func (l *Logger) Debugf(format string, args ...any)   { l.emitFmt(DebugLevel, format, args) }
func (l *Logger) Infof(format string, args ...any)    { l.emitFmt(InfoLevel, format, args) }
func (l *Logger) Warnf(format string, args ...any)    { l.emitFmt(WarnLevel, format, args) }
func (l *Logger) Warningf(format string, args ...any) { l.emitFmt(WarnLevel, format, args) }
func (l *Logger) Errorf(format string, args ...any)   { l.emitFmt(ErrorLevel, format, args) }

func (l *Logger) Fatal(args ...any) {
	l.emitArgs(FatalLevel, false, args)
	l.exit(1)
}
func (l *Logger) Fatalln(args ...any) {
	l.emitArgs(FatalLevel, true, args)
	l.exit(1)
}
func (l *Logger) Fatalf(format string, args ...any) {
	l.emitFmt(FatalLevel, format, args)
	l.exit(1)
}

func (l *Logger) Panic(args ...any) {
	base := bufPool.Get().(*[512]byte)
	msg := formatArgs(base[:0], false, args)
	l.emitMsgBytes(PanicLevel, nil, msg)
	s := string(msg)
	bufPool.Put(base)
	panic(s)
}
func (l *Logger) Panicln(args ...any) {
	base := bufPool.Get().(*[512]byte)
	msg := formatArgs(base[:0], true, args)
	l.emitMsgBytes(PanicLevel, nil, msg)
	s := string(msg)
	bufPool.Put(base)
	panic(s)
}
func (l *Logger) Panicf(format string, args ...any) {
	base := bufPool.Get().(*[512]byte)
	msg := fmt.Appendf(base[:0], format, args...)
	l.emitMsgBytes(PanicLevel, nil, msg)
	s := string(msg)
	bufPool.Put(base)
	panic(s)
}

// Package-level helpers delegating to stdLogger.

func SetLevel(level Level)              { stdLogger.SetLevel(level) }
func GetLevel() Level                   { return stdLogger.GetLevel() }
func IsLevelEnabled(level Level) bool   { return stdLogger.IsLevelEnabled(level) }
func SetOutput(w io.Writer)             { stdLogger.SetOutput(w) }
func GetOutput() io.Writer              { return stdLogger.GetOutput() }
func SetDisableTimestamp(disable bool)  { stdLogger.SetDisableTimestamp(disable) }
func SetTimestampFormat(format string)  { stdLogger.SetTimestampFormat(format) }
func WithField(k string, v any) Entry   { return stdLogger.WithField(k, v) }
func WithFields(fields Fields) Entry    { return stdLogger.WithFields(fields) }
func WithError(err error) Entry         { return stdLogger.WithError(err) }
func WithStr(k, v string) Entry         { return stdLogger.WithStr(k, v) }
func WithInt(k string, v int) Entry     { return stdLogger.WithInt(k, v) }
func WithUint(k string, v uint64) Entry { return stdLogger.WithUint(k, v) }
func WithBool(k string, v bool) Entry   { return stdLogger.WithBool(k, v) }
func WithDur(k string, v time.Duration) Entry {
	return stdLogger.WithDur(k, v)
}

func Log(level Level, msg string, fields ...Field) { stdLogger.Log(level, msg, fields...) }

func Trace(args ...any)     { stdLogger.emitArgs(TraceLevel, false, args) }
func Debug(args ...any)     { stdLogger.emitArgs(DebugLevel, false, args) }
func Info(args ...any)      { stdLogger.emitArgs(InfoLevel, false, args) }
func Warn(args ...any)      { stdLogger.emitArgs(WarnLevel, false, args) }
func Warning(args ...any)   { stdLogger.emitArgs(WarnLevel, false, args) }
func Error(args ...any)     { stdLogger.emitArgs(ErrorLevel, false, args) }
func Fatal(args ...any)     { stdLogger.Fatal(args...) }
func Panic(args ...any)     { stdLogger.Panic(args...) }
func Traceln(args ...any)   { stdLogger.emitArgs(TraceLevel, true, args) }
func Debugln(args ...any)   { stdLogger.emitArgs(DebugLevel, true, args) }
func Infoln(args ...any)    { stdLogger.emitArgs(InfoLevel, true, args) }
func Warnln(args ...any)    { stdLogger.emitArgs(WarnLevel, true, args) }
func Warningln(args ...any) { stdLogger.emitArgs(WarnLevel, true, args) }
func Errorln(args ...any)   { stdLogger.emitArgs(ErrorLevel, true, args) }
func Fatalln(args ...any)   { stdLogger.Fatalln(args...) }
func Panicln(args ...any)   { stdLogger.Panicln(args...) }

func Tracef(format string, args ...any)   { stdLogger.emitFmt(TraceLevel, format, args) }
func Debugf(format string, args ...any)   { stdLogger.emitFmt(DebugLevel, format, args) }
func Infof(format string, args ...any)    { stdLogger.emitFmt(InfoLevel, format, args) }
func Warnf(format string, args ...any)    { stdLogger.emitFmt(WarnLevel, format, args) }
func Warningf(format string, args ...any) { stdLogger.emitFmt(WarnLevel, format, args) }
func Errorf(format string, args ...any)   { stdLogger.emitFmt(ErrorLevel, format, args) }
func Fatalf(format string, args ...any)   { stdLogger.Fatalf(format, args...) }
func Panicf(format string, args ...any)   { stdLogger.Panicf(format, args...) }

// formatArgs formats args into dst with zero allocations for common scalar types.
// When addSpaces is false, adjacent non-string arguments are separated by a
// single space to match fmt.Sprint/logrus semantics.
func formatArgs(dst []byte, addSpaces bool, args []any) []byte {
	prevIsString := false
	for i, a := range args {
		_, curIsString := a.(string)
		if i > 0 && (addSpaces || (!prevIsString && !curIsString)) {
			dst = append(dst, ' ')
		}
		prevIsString = curIsString
		switch v := a.(type) {
		case string:
			dst = append(dst, v...)
		case error:
			if v == nil {
				dst = append(dst, "<nil>"...)
			} else {
				dst = append(dst, v.Error()...)
			}
		case int:
			dst = strconv.AppendInt(dst, int64(v), 10)
		case int64:
			dst = strconv.AppendInt(dst, v, 10)
		case int32:
			dst = strconv.AppendInt(dst, int64(v), 10)
		case uint:
			dst = strconv.AppendUint(dst, uint64(v), 10)
		case uint64:
			dst = strconv.AppendUint(dst, v, 10)
		case uint32:
			dst = strconv.AppendUint(dst, uint64(v), 10)
		case bool:
			dst = strconv.AppendBool(dst, v)
		case time.Duration:
			dst = append(dst, v.String()...)
		default:
			dst = fmt.Append(dst, v)
		}
	}
	return dst
}
