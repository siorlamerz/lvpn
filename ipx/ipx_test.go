package ipx

import (
	"net/netip"
	"testing"
)

// v4Packet собирает минимальный корректный заголовок IPv4.
func v4Packet(src, dst netip.Addr) []byte {
	pkt := make([]byte, v4HeaderLen)
	pkt[0] = 4<<4 | 5
	s, d := src.As4(), dst.As4()
	copy(pkt[12:16], s[:])
	copy(pkt[16:20], d[:])
	return pkt
}

func v6Packet(src, dst netip.Addr) []byte {
	pkt := make([]byte, v6HeaderLen)
	pkt[0] = 6 << 4
	s, d := src.As16(), dst.As16()
	copy(pkt[8:24], s[:])
	copy(pkt[24:40], d[:])
	return pkt
}

func TestParseIPv4(t *testing.T) {
	src := netip.MustParseAddr("10.9.0.2")
	dst := netip.MustParseAddr("8.8.8.8")
	pkt := v4Packet(src, dst)

	if got := Version(pkt); got != 4 {
		t.Fatalf("версия %d", got)
	}
	if got, ok := Src(pkt); !ok || got != src {
		t.Fatalf("отправитель %s (ok=%v)", got, ok)
	}
	if got, ok := Dst(pkt); !ok || got != dst {
		t.Fatalf("получатель %s (ok=%v)", got, ok)
	}
}

func TestParseIPv6(t *testing.T) {
	src := netip.MustParseAddr("fd00::1")
	dst := netip.MustParseAddr("2001:4860:4860::8888")
	pkt := v6Packet(src, dst)

	if got := Version(pkt); got != 6 {
		t.Fatalf("версия %d", got)
	}
	if got, ok := Src(pkt); !ok || got != src {
		t.Fatalf("отправитель %s (ok=%v)", got, ok)
	}
	if got, ok := Dst(pkt); !ok || got != dst {
		t.Fatalf("получатель %s (ok=%v)", got, ok)
	}
}

func TestRejectsMalformedPackets(t *testing.T) {
	// Обрезанные и мусорные пакеты приходят из TUN при MTU-ошибках и
	// не должны приводить к панике при разборе заголовка.
	cases := map[string][]byte{
		"пустой":             {},
		"обрезанный IPv4":    append([]byte{4 << 4}, make([]byte, 10)...),
		"обрезанный IPv6":    append([]byte{6 << 4}, make([]byte, 20)...),
		"неизвестная версия": append([]byte{9 << 4}, make([]byte, 40)...),
	}

	for name, pkt := range cases {
		t.Run(name, func(t *testing.T) {
			if got := Version(pkt); got != 0 {
				t.Fatalf("версия %d, ожидался 0", got)
			}
			if _, ok := Src(pkt); ok {
				t.Fatal("отправитель разобран из некорректного пакета")
			}
			if _, ok := Dst(pkt); ok {
				t.Fatal("получатель разобран из некорректного пакета")
			}
		})
	}
}
