package mobile

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
)

// handler превращает записи slog в вызовы Logger приложения.
//
// Своя реализация вместо slog.NewTextHandler нужна потому, что приложению
// удобнее получать уровень отдельно от текста: на Android он ложится в
// приоритет Logcat, на iOS в тип записи os_log.
type handler struct {
	logger Logger
	attrs  []slog.Attr
	groups []string
}

func newHandler(l Logger) slog.Handler { return &handler{logger: l} }

func (h *handler) Enabled(context.Context, slog.Level) bool {
	// Отсутствие журнала не должно стоить форматирования записей.
	return h.logger != nil
}

func (h *handler) Handle(_ context.Context, r slog.Record) error {
	if h.logger == nil {
		return nil
	}

	var b strings.Builder
	b.WriteString(r.Message)

	write := func(a slog.Attr) {
		b.WriteString(" ")
		if prefix := strings.Join(h.groups, "."); prefix != "" {
			b.WriteString(prefix)
			b.WriteString(".")
		}
		b.WriteString(a.Key)
		b.WriteString("=")
		fmt.Fprintf(&b, "%v", a.Value.Any())
	}

	for _, a := range h.attrs {
		write(a)
	}
	r.Attrs(func(a slog.Attr) bool {
		write(a)
		return true
	})

	h.logger.Log(levelName(r.Level), b.String())
	return nil
}

func (h *handler) WithAttrs(attrs []slog.Attr) slog.Handler {
	next := *h
	next.attrs = append(append([]slog.Attr{}, h.attrs...), attrs...)
	return &next
}

func (h *handler) WithGroup(name string) slog.Handler {
	next := *h
	next.groups = append(append([]string{}, h.groups...), name)
	return &next
}

// levelName приводит уровень к строке, понятной обеим мобильным платформам.
func levelName(l slog.Level) string {
	switch {
	case l >= slog.LevelError:
		return "error"
	case l >= slog.LevelWarn:
		return "warn"
	case l >= slog.LevelInfo:
		return "info"
	default:
		return "debug"
	}
}
