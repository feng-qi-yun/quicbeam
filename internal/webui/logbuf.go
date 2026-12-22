package webui

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync"
)

// LogEntry is a single structured log line captured for the Web UI live log viewer.
type LogEntry struct {
	TimeMs int64  `json:"time_ms"`
	Level  string `json:"level"`
	Msg    string `json:"msg"`
	Attrs  string `json:"attrs,omitempty"`
}

// LogBuffer keeps a bounded ring of recent log entries and notifies listeners.
type LogBuffer struct {
	mu      sync.RWMutex
	entries []LogEntry
	max     int
	onLog   func(LogEntry)
}

func NewLogBuffer(max int, onLog func(LogEntry)) *LogBuffer {
	if max <= 0 {
		max = 200
	}
	return &LogBuffer{
		entries: make([]LogEntry, 0, max),
		max:     max,
		onLog:   onLog,
	}
}

func (b *LogBuffer) Add(e LogEntry) {
	b.mu.Lock()
	if len(b.entries) >= b.max {
		copy(b.entries, b.entries[1:])
		b.entries[len(b.entries)-1] = e
	} else {
		b.entries = append(b.entries, e)
	}
	cb := b.onLog
	b.mu.Unlock()
	if cb != nil {
		cb(e)
	}
}

func (b *LogBuffer) Recent() []LogEntry {
	b.mu.RLock()
	out := make([]LogEntry, len(b.entries))
	copy(out, b.entries)
	b.mu.RUnlock()
	return out
}

// ParseLogLevel converts a human-readable level string (debug/info/warn/error) into slog.Level.
func ParseLogLevel(s string) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "debug":
		return slog.LevelDebug, nil
	case "", "info":
		return slog.LevelInfo, nil
	case "warn", "warning":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return slog.LevelInfo, fmt.Errorf("invalid log level %q (must be debug, info, warn, or error)", s)
	}
}

// FormatLogLevel returns the canonical lowercase level name for a slog.Level.
func FormatLogLevel(l slog.Level) string {
	switch {
	case l <= slog.LevelDebug:
		return "debug"
	case l < slog.LevelWarn:
		return "info"
	case l < slog.LevelError:
		return "warn"
	default:
		return "error"
	}
}

// TeeHandler forwards slog records to both a downstream handler and a LogBuffer.
type TeeHandler struct {
	next   slog.Handler
	buf    *LogBuffer
	level  slog.Leveler
	attrs  []slog.Attr
	groups []string
}

func NewTeeHandler(next slog.Handler, buf *LogBuffer, level slog.Leveler) *TeeHandler {
	return &TeeHandler{next: next, buf: buf, level: level}
}

func (h *TeeHandler) Enabled(ctx context.Context, level slog.Level) bool {
	if h.level != nil {
		return level >= h.level.Level()
	}
	if h.next != nil {
		return h.next.Enabled(ctx, level)
	}
	return level >= slog.LevelInfo
}

func (h *TeeHandler) Handle(ctx context.Context, r slog.Record) error {
	var parts []string
	prefix := ""
	if len(h.groups) > 0 {
		prefix = strings.Join(h.groups, ".") + "."
	}
	for _, a := range h.attrs {
		parts = append(parts, fmt.Sprintf("%s%s=%v", prefix, a.Key, a.Value.Any()))
	}
	r.Attrs(func(a slog.Attr) bool {
		parts = append(parts, fmt.Sprintf("%s%s=%v", prefix, a.Key, a.Value.Any()))
		return true
	})

	h.buf.Add(LogEntry{
		TimeMs: r.Time.UnixMilli(),
		Level:  r.Level.String(),
		Msg:    r.Message,
		Attrs:  strings.Join(parts, " "),
	})

	if h.next != nil {
		return h.next.Handle(ctx, r)
	}
	return nil
}

func (h *TeeHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	combined := make([]slog.Attr, 0, len(h.attrs)+len(attrs))
	combined = append(combined, h.attrs...)
	combined = append(combined, attrs...)
	var next slog.Handler
	if h.next != nil {
		next = h.next.WithAttrs(attrs)
	}
	return &TeeHandler{next: next, buf: h.buf, level: h.level, attrs: combined, groups: h.groups}
}

func (h *TeeHandler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	groups := make([]string, 0, len(h.groups)+1)
	groups = append(groups, h.groups...)
	groups = append(groups, name)
	var next slog.Handler
	if h.next != nil {
		next = h.next.WithGroup(name)
	}
	return &TeeHandler{next: next, buf: h.buf, level: h.level, attrs: h.attrs, groups: groups}
}
