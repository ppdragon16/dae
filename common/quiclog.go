package common

import (
	"sync/atomic"

	"github.com/daeuniverse/quic-go"
	log "github.com/sirupsen/logrus"
)

// quicLogAdapter adapts logrus to quic-go's quic.Logger interface.
// It uses log.StandardLogger(), which is what dae's logger.SetLogger()
// configures (level, formatter, output to /var/log/dae/dae.log).
// Unless SetLogLevel was explicitly called, log level dynamically tracks
// logrus' active level so config loading and hot-updates take effect.
type quicLogAdapter struct {
	entry         *log.Entry
	overrideLevel atomic.Int32 // 0 = follow logrus; >0 = explicit quic.LogLevel+1
}

// NewQuicLogger creates a quic.Logger backed by logrus' standard logger.
func NewQuicLogger() quic.Logger {
	return &quicLogAdapter{
		entry: log.NewEntry(log.StandardLogger()),
	}
}

func (l *quicLogAdapter) effectiveLevel() quic.LogLevel {
	if v := l.overrideLevel.Load(); v > 0 {
		return quic.LogLevel(v - 1)
	}
	switch l.entry.Logger.GetLevel() {
	case log.TraceLevel, log.DebugLevel:
		return quic.LogLevelDebug
	case log.InfoLevel:
		return quic.LogLevelInfo
	case log.WarnLevel, log.ErrorLevel, log.FatalLevel, log.PanicLevel:
		return quic.LogLevelError
	default:
		return quic.LogLevelNothing
	}
}

func (l *quicLogAdapter) SetLogLevel(level quic.LogLevel) {
	l.overrideLevel.Store(int32(level) + 1)
}

func (l *quicLogAdapter) SetLogTimeFormat(format string) {
	// logrus handles timestamp formatting via its own Formatter; no-op.
}

func (l *quicLogAdapter) WithPrefix(prefix string) quic.Logger {
	child := &quicLogAdapter{
		entry: l.entry.WithField("quic", prefix),
	}
	child.overrideLevel.Store(l.overrideLevel.Load())
	return child
}

func (l *quicLogAdapter) Debug() bool {
	return l.effectiveLevel() >= quic.LogLevelDebug
}

func (l *quicLogAdapter) Errorf(format string, args ...any) {
	if l.effectiveLevel() >= quic.LogLevelError {
		l.entry.Errorf("[QUIC] "+format, args...)
	}
}

func (l *quicLogAdapter) Infof(format string, args ...any) {
	if l.effectiveLevel() >= quic.LogLevelInfo {
		l.entry.Infof("[QUIC] "+format, args...)
	}
}

func (l *quicLogAdapter) Debugf(format string, args ...any) {
	if l.effectiveLevel() >= quic.LogLevelDebug {
		l.entry.Debugf("[QUIC] "+format, args...)
	}
}
