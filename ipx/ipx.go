// Package ipx достаёт адреса из заголовков IP-пакетов, приходящих из TUN.
package ipx

import "net/netip"

// Минимальные длины заголовков, при которых адреса уже на месте.
const (
	v4HeaderLen = 20
	v6HeaderLen = 40
)

// Version возвращает версию IP-пакета (4 или 6), либо 0, если это не IP.
func Version(pkt []byte) int {
	if len(pkt) < 1 {
		return 0
	}
	switch pkt[0] >> 4 {
	case 4:
		if len(pkt) >= v4HeaderLen {
			return 4
		}
	case 6:
		if len(pkt) >= v6HeaderLen {
			return 6
		}
	}
	return 0
}

// Src возвращает адрес отправителя.
func Src(pkt []byte) (netip.Addr, bool) {
	switch Version(pkt) {
	case 4:
		return netip.AddrFrom4([4]byte(pkt[12:16])), true
	case 6:
		return netip.AddrFrom16([16]byte(pkt[8:24])), true
	}
	return netip.Addr{}, false
}

// Dst возвращает адрес получателя.
func Dst(pkt []byte) (netip.Addr, bool) {
	switch Version(pkt) {
	case 4:
		return netip.AddrFrom4([4]byte(pkt[16:20])), true
	case 6:
		return netip.AddrFrom16([16]byte(pkt[24:40])), true
	}
	return netip.Addr{}, false
}
