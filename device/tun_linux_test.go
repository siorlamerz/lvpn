package device

import "testing"

func TestTUNDeviceSatisfiesInterface(t *testing.T) {
	// Проверка на этапе компиляции: обе реализации взаимозаменяемы для ядра.
	var _ Device = (*tunDevice)(nil)
}
