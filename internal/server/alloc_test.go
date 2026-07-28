package server

import (
	"net/netip"
	"testing"
)

func TestAllocatorSkipsNetworkAndBroadcast(t *testing.T) {
	subnet := netip.MustParsePrefix("10.9.0.0/29") // 8 адресов: .0 сеть, .7 бродкаст
	alloc, err := newAllocator(subnet, nil)
	if err != nil {
		t.Fatalf("создание пула: %v", err)
	}

	seen := map[netip.Addr]bool{}
	for {
		addr, ok := alloc.alloc()
		if !ok {
			break
		}
		if seen[addr] {
			t.Fatalf("адрес %s выдан дважды", addr)
		}
		seen[addr] = true
	}

	if len(seen) != 6 {
		t.Fatalf("выдано %d адресов, ожидалось 6", len(seen))
	}
	for _, excluded := range []string{"10.9.0.0", "10.9.0.7"} {
		if seen[netip.MustParseAddr(excluded)] {
			t.Fatalf("служебный адрес %s попал в выдачу", excluded)
		}
	}
}

func TestAllocatorHonoursReservations(t *testing.T) {
	subnet := netip.MustParsePrefix("10.9.0.0/29")
	reserved := netip.MustParseAddr("10.9.0.3")

	alloc, err := newAllocator(subnet, []netip.Addr{reserved})
	if err != nil {
		t.Fatalf("создание пула: %v", err)
	}

	for {
		addr, ok := alloc.alloc()
		if !ok {
			break
		}
		if addr == reserved {
			t.Fatalf("зарезервированный адрес %s выдан из пула", reserved)
		}
	}

	// Закреплённый адрес доступен только через claim.
	if !alloc.claim(reserved) {
		t.Fatal("не удалось занять зарезервированный адрес")
	}
	if alloc.claim(reserved) {
		t.Fatal("один адрес занят дважды")
	}
}

func TestAllocatorReleaseReturnsAddressToPool(t *testing.T) {
	subnet := netip.MustParsePrefix("10.9.0.0/30") // ровно два выдаваемых адреса
	alloc, err := newAllocator(subnet, nil)
	if err != nil {
		t.Fatalf("создание пула: %v", err)
	}

	first, ok := alloc.alloc()
	if !ok {
		t.Fatal("пул пуст с самого начала")
	}
	if _, ok := alloc.alloc(); !ok {
		t.Fatal("второй адрес не выдан")
	}
	if _, ok := alloc.alloc(); ok {
		t.Fatal("пул выдал третий адрес из /30")
	}

	alloc.release(first)
	if _, ok := alloc.alloc(); !ok {
		t.Fatal("освобождённый адрес не вернулся в пул")
	}
}

func TestAllocatorRejectsTinySubnet(t *testing.T) {
	if _, err := newAllocator(netip.MustParsePrefix("10.9.0.0/31"), nil); err == nil {
		t.Fatal("пул создан на подсети без свободных адресов")
	}
}
