// Package version сообщает, из чего собран бинарник.
//
// Сведения берутся из данных, которые компилятор Go встраивает сам:
// версию модуля при установке через go install, ревизию системы контроля
// версий при сборке из исходников. Флаги сборки для этого не нужны, а
// значит нельзя и забыть их указать.
package version

import (
	"fmt"
	"runtime"
	"runtime/debug"
	"strings"
)

// Info описывает сборку.
type Info struct {
	// Version - версия модуля, например v0.2.0. Пусто при сборке
	// из рабочего каталога.
	Version string
	// Revision - ревизия git, если сборка шла из репозитория.
	Revision string
	// Modified означает, что в рабочем каталоге были несохранённые правки.
	Modified bool
	// Time - момент коммита, из которого собрано.
	Time string
	// Go - версия компилятора.
	Go string
}

// Read собирает сведения о текущем бинарнике.
func Read() Info {
	info := Info{Go: runtime.Version()}

	build, ok := debug.ReadBuildInfo()
	if !ok {
		return info
	}

	// Для сборки из рабочего каталога Go пишет сюда "(devel)":
	// такое значение полезнее показывать пустым.
	if v := build.Main.Version; v != "" && v != "(devel)" {
		info.Version = v
	}

	for _, setting := range build.Settings {
		switch setting.Key {
		case "vcs.revision":
			info.Revision = setting.Value
		case "vcs.time":
			info.Time = setting.Value
		case "vcs.modified":
			info.Modified = setting.Value == "true"
		}
	}
	return info
}

// String возвращает строку для флага -version.
func (i Info) String() string {
	var parts []string

	switch {
	case i.Version != "":
		parts = append(parts, i.Version)
	case i.Revision != "":
		short := i.Revision
		if len(short) > 12 {
			short = short[:12]
		}
		parts = append(parts, short)
	default:
		parts = append(parts, "сборка из исходников")
	}

	if i.Modified {
		// Важно для отладки: поведение такой сборки не соответствует
		// ни одному коммиту, и сравнивать её с чужой бессмысленно.
		parts = append(parts, "с несохранёнными правками")
	}
	if i.Time != "" {
		parts = append(parts, i.Time)
	}
	parts = append(parts, i.Go, runtime.GOOS+"/"+runtime.GOARCH)

	return strings.Join(parts, " ")
}

// Print печатает версию с именем программы.
func Print(program string) {
	fmt.Printf("%s %s\n", program, Read())
}
