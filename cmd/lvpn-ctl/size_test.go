package main

import "testing"

func TestParseSize(t *testing.T) {
	tests := map[string]uint64{
		"1024":       1024,
		"1KB":        1 << 10,
		"1K":         1 << 10,
		"100MB":      100 << 20,
		"1GB":        1 << 30,
		"100GB":      100 << 30,
		"2TB":        2 << 40,
		"512B":       512,
		"0":          0,
		"1.5GB":      1610612736,
		" 100 gb ":   100 << 30,
		"100Gb":      100 << 30,
		"1073741824": 1 << 30,
	}

	for input, want := range tests {
		t.Run(input, func(t *testing.T) {
			got, err := parseSize(input)
			if err != nil {
				t.Fatalf("разбор %q: %v", input, err)
			}
			if got != want {
				t.Fatalf("parseSize(%q) = %d, ожидалось %d", input, got, want)
			}
		})
	}
}

func TestParseSizeRejectsGarbage(t *testing.T) {
	for _, input := range []string{"", "много", "GB", "-5GB", "10ПБ", "1 000"} {
		t.Run(input, func(t *testing.T) {
			if got, err := parseSize(input); err == nil {
				t.Fatalf("вход %q принят как %d", input, got)
			}
		})
	}
}

func TestFormatQuota(t *testing.T) {
	tests := map[string]struct {
		used, quota uint64
		want        string
	}{
		"безлимит без расхода": {0, 0, "безлимит"},
		"безлимит с расходом":  {1 << 30, 0, "1.00 ГБ / безлимит"},
		"половина лимита":      {50 << 30, 100 << 30, "50.00 ГБ / 100.00 ГБ (50%)"},
		"лимит выбран":         {100 << 30, 100 << 30, "100.00 ГБ / 100.00 ГБ (100%)"},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			if got := formatQuota(tc.used, tc.quota); got != tc.want {
				t.Fatalf("formatQuota(%d, %d) = %q, ожидалось %q", tc.used, tc.quota, got, tc.want)
			}
		})
	}
}

func TestFormatSizeUnits(t *testing.T) {
	tests := map[uint64]string{
		512:     "512 Б",
		2 << 10: "2.0 КБ",
		5 << 20: "5.0 МБ",
		3 << 30: "3.00 ГБ",
		2 << 40: "2.00 ТБ",
	}

	for bytes, want := range tests {
		if got := formatSize(bytes); got != want {
			t.Fatalf("formatSize(%d) = %q, ожидалось %q", bytes, got, want)
		}
	}
}
