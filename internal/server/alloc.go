package server

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"sync"
)

// allocator раздаёт виртуальные адреса из подсети туннеля.
// Адреса, закреплённые за пирами в конфиге, изымаются из пула сразу,
// чтобы динамическая выдача не увела их у законного владельца.
type allocator struct {
	mu       sync.Mutex
	subnet   netip.Prefix
	first    uint32 // первый выдаваемый адрес
	last     uint32 // последний выдаваемый адрес
	cursor   uint32 // с какого адреса продолжать перебор
	reserved map[uint32]struct{}
	inUse    map[uint32]struct{}
}

func newAllocator(subnet netip.Prefix, reserved []netip.Addr) (*allocator, error) {
	if !subnet.Addr().Is4() {
		return nil, fmt.Errorf("server: пул адресов поддерживает только IPv4")
	}
	if subnet.Bits() > 30 {
		return nil, fmt.Errorf("server: подсеть %s слишком мала для выдачи адресов", subnet)
	}

	network := toU32(subnet.Addr())
	broadcast := network | (^uint32(0) >> subnet.Bits())

	a := &allocator{
		subnet:   subnet,
		first:    network + 1, // адрес сети не выдаём
		last:     broadcast - 1,
		reserved: make(map[uint32]struct{}),
		inUse:    make(map[uint32]struct{}),
	}
	a.cursor = a.first

	for _, addr := range reserved {
		if addr.IsValid() {
			a.reserved[toU32(addr)] = struct{}{}
		}
	}
	return a, nil
}

// alloc выдаёт первый свободный адрес. Перебор идёт по кругу от курсора,
// поэтому освободившиеся адреса переиспользуются не сразу — так меньше
// шансов, что новый клиент получит адрес, по которому ещё летят пакеты.
func (a *allocator) alloc() (netip.Addr, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()

	total := a.last - a.first + 1
	for i := uint32(0); i < total; i++ {
		candidate := a.first + (a.cursor-a.first+i)%total
		if a.available(candidate) {
			a.inUse[candidate] = struct{}{}
			a.cursor = a.first + (candidate-a.first+1)%total
			return fromU32(candidate), true
		}
	}
	return netip.Addr{}, false
}

// claim занимает конкретный адрес, закреплённый за пиром в конфиге.
func (a *allocator) claim(addr netip.Addr) bool {
	a.mu.Lock()
	defer a.mu.Unlock()

	v := toU32(addr)
	if _, busy := a.inUse[v]; busy {
		return false
	}
	a.inUse[v] = struct{}{}
	return true
}

// release возвращает адрес в оборот после отключения пира.
func (a *allocator) release(addr netip.Addr) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.inUse, toU32(addr))
}

// setReserved заменяет набор закреплённых адресов целиком.
//
// Пересчёт вместо точечных правок выбран сознательно: список пиров меняется
// в трёх местах (конфиг, хранилище, команды администратора), и держать
// инкрементальный учёт согласованным во всех трёх сложнее, чем один раз
// собрать множество заново. Список короткий, цена пересчёта — ничто.
func (a *allocator) setReserved(addrs []netip.Addr) {
	reserved := make(map[uint32]struct{}, len(addrs))
	for _, addr := range addrs {
		if addr.IsValid() && addr.Is4() {
			reserved[toU32(addr)] = struct{}{}
		}
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	a.reserved = reserved
}

// checkFree сообщает, можно ли закрепить адрес за новым пиром.
func (a *allocator) checkFree(addr netip.Addr) error {
	if !a.subnet.Contains(addr) {
		return fmt.Errorf("адрес %s вне подсети %s", addr, a.subnet)
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	// Адрес мог быть выдан из пула тому, кто подключён прямо сейчас:
	// закрепить его за новым пиром — значит устроить конфликт адресов.
	if _, busy := a.inUse[toU32(addr)]; busy {
		return fmt.Errorf("адрес %s занят активным подключением", addr)
	}
	return nil
}

func (a *allocator) available(v uint32) bool {
	if _, taken := a.reserved[v]; taken {
		return false
	}
	_, busy := a.inUse[v]
	return !busy
}

func toU32(addr netip.Addr) uint32 {
	v4 := addr.As4()
	return binary.BigEndian.Uint32(v4[:])
}

func fromU32(v uint32) netip.Addr {
	var buf [4]byte
	binary.BigEndian.PutUint32(buf[:], v)
	return netip.AddrFrom4(buf)
}
