package common

import (
	"sync/atomic"

	log "github.com/daeuniverse/dae/pkg/logger"
	"github.com/daeuniverse/quic-go"
)

// quicLogAdapter adapts dae's pkg/logger to quic-go's quic.Logger interface.
// It uses log.StandardLogger(), which is what dae's logger.SetLogger()
// configures (level, formatting, output to /var/log/dae/dae.log).
// Unless SetLogLevel was explicitly called, log level dynamically tracks
// the logger's active level so config loading and hot-updates take effect.
type quicLogAdapter struct {
	logger        *log.Logger
	prefix        string
	overrideLevel atomic.Int32 // 0 = follow logger; >0 = explicit quic.LogLevel+1
}

// NewQuicLogger creates a quic.Logger backed by dae's standard logger.
func NewQuicLogger() quic.Logger {
	return &quicLogAdapter{
		logger: log.StandardLogger(),
	}
}

func (l *quicLogAdapter) effectiveLevel() quic.LogLevel {
	if v := l.overrideLevel.Load(); v > 0 {
		return quic.LogLevel(v - 1)
	}
	switch l.logger.GetLevel() {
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
	// pkg/logger handles timestamp formatting itself; no-op.
}

func (l *quicLogAdapter) WithPrefix(prefix string) quic.Logger {
	child := &quicLogAdapter{
		logger: l.logger,
		prefix: prefix,
	}
	child.overrideLevel.Store(l.overrideLevel.Load())
	return child
}

func (l *quicLogAdapter) Debug() bool {
	return l.effectiveLevel() >= quic.LogLevelDebug
}

func (l *quicLogAdapter) Errorf(format string, args ...any) {
	if l.effectiveLevel() >= quic.LogLevelError {
		if l.prefix != "" {
			l.logger.WithStr("quic", l.prefix).Errorf("[QUIC] "+format, args...)
		} else {
			l.logger.Errorf("[QUIC] "+format, args...)
		}
	}
}

func (l *quicLogAdapter) Infof(format string, args ...any) {
	if l.effectiveLevel() >= quic.LogLevelInfo {
		if l.prefix != "" {
			l.logger.WithStr("quic", l.prefix).Infof("[QUIC] "+format, args...)
		} else {
			l.logger.Infof("[QUIC] "+format, args...)
		}
	}
}

func (l *quicLogAdapter) Debugf(format string, args ...any) {
	if l.effectiveLevel() >= quic.LogLevelDebug {
		if l.prefix != "" {
			l.logger.WithStr("quic", l.prefix).Debugf("[QUIC] "+format, args...)
		} else {
			l.logger.Debugf("[QUIC] "+format, args...)
		}
	}
}
