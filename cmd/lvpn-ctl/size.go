package main

import (
	"fmt"
	"strconv"
	"strings"
)

// Множители размеров. Приняты двоичные (1 КБ = 1024 Б): трафик считается
// в них и в системных утилитах, и в панелях провайдеров.
var sizeUnits = []struct {
	suffix string
	factor uint64
}{
	{"TB", 1 << 40},
	{"GB", 1 << 30},
	{"MB", 1 << 20},
	{"KB", 1 << 10},
	{"T", 1 << 40},
	{"G", 1 << 30},
	{"M", 1 << 20},
	{"K", 1 << 10},
	{"B", 1},
}

// parseSize разбирает размер вида "100GB", "512M" или "1073741824".
func parseSize(s string) (uint64, error) {
	text := strings.TrimSpace(strings.ToUpper(s))
	if text == "" {
		return 0, fmt.Errorf("пустой размер")
	}

	for _, unit := range sizeUnits {
		if !strings.HasSuffix(text, unit.suffix) {
			continue
		}
		number := strings.TrimSpace(strings.TrimSuffix(text, unit.suffix))
		if number == "" {
			return 0, fmt.Errorf("размер %q: не указано число", s)
		}

		value, err := strconv.ParseFloat(number, 64)
		if err != nil {
			return 0, fmt.Errorf("размер %q: %v", s, err)
		}
		if value < 0 {
			return 0, fmt.Errorf("размер %q: отрицательное значение", s)
		}
		return uint64(value * float64(unit.factor)), nil
	}

	value, err := strconv.ParseUint(text, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("размер %q: ожидается число или значение с суффиксом (100GB, 512M)", s)
	}
	return value, nil
}

// formatSize печатает размер в удобных единицах.
func formatSize(bytes uint64) string {
	switch {
	case bytes >= 1<<40:
		return fmt.Sprintf("%.2f ТБ", float64(bytes)/(1<<40))
	case bytes >= 1<<30:
		return fmt.Sprintf("%.2f ГБ", float64(bytes)/(1<<30))
	case bytes >= 1<<20:
		return fmt.Sprintf("%.1f МБ", float64(bytes)/(1<<20))
	case bytes >= 1<<10:
		return fmt.Sprintf("%.1f КБ", float64(bytes)/(1<<10))
	default:
		return fmt.Sprintf("%d Б", bytes)
	}
}

// formatQuota показывает расход на фоне лимита.
func formatQuota(used, quota uint64) string {
	if quota == 0 {
		if used == 0 {
			return "безлимит"
		}
		return formatSize(used) + " / безлимит"
	}

	percent := float64(used) / float64(quota) * 100
	return fmt.Sprintf("%s / %s (%.0f%%)", formatSize(used), formatSize(quota), percent)
}
