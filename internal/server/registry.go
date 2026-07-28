package server

import (
	"fmt"
	"net/netip"
	"sort"
	"sync"
	"time"

	"github.com/statamirov/lvpn/noise"
)

// registry — список доступа из двух источников.
//
// Пиры из конфигурации считаются администраторами: конфиг правит тот, у кого
// есть доступ к серверу, и добавить туда запись — осознанное действие. Пиры
// из хранилища появляются по командам управления и всегда обычные, иначе
// администратор мог бы наплодить себе подобных, а разграничение потеряло бы
// смысл. Понизить пира из конфигурации до обычного можно явным role: "user".
type registry struct {
	mu      sync.RWMutex
	static  map[noise.PublicKey]PeerConfig
	dynamic map[noise.PublicKey]PeerConfig

	// usageDirty означает, что накопленный расход ещё не лёг в хранилище.
	usageDirty bool

	store      *peerStore
	alloc      *allocator
	subnet     netip.Prefix
	serverAddr netip.Addr
}

func newRegistry(cfg Config, alloc *allocator, store *peerStore) (*registry, error) {
	r := &registry{
		static:     make(map[noise.PublicKey]PeerConfig, len(cfg.Peers)),
		dynamic:    make(map[noise.PublicKey]PeerConfig),
		store:      store,
		alloc:      alloc,
		subnet:     cfg.Subnet,
		serverAddr: cfg.Address,
	}

	for _, p := range cfg.Peers {
		r.static[p.PublicKey] = withDefaultRole(p, RoleAdmin)
	}

	saved, err := store.load()
	if err != nil {
		return nil, err
	}
	for _, p := range saved {
		// Роль в хранилище не является источником истины: файл мог быть
		// отредактирован руками, а повышение до администратора должно
		// проходить только через конфигурацию.
		p.Role = RoleUser
		if _, clash := r.static[p.PublicKey]; clash {
			// Конфигурация главнее: дубль из хранилища просто игнорируем,
			// иначе администратор молча превратился бы в пользователя.
			continue
		}
		r.dynamic[p.PublicKey] = p
	}

	r.syncReservations()
	return r, nil
}

func withDefaultRole(p PeerConfig, fallback Role) PeerConfig {
	if !p.Role.Valid() {
		p.Role = fallback
	}
	return p
}

// lookup ищет пира по публичному ключу.
func (r *registry) lookup(key noise.PublicKey) (PeerConfig, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	if p, ok := r.static[key]; ok {
		return p, true
	}
	p, ok := r.dynamic[key]
	return p, ok
}

// list возвращает всех пиров, администраторы первыми, дальше по имени.
func (r *registry) list() []PeerConfig {
	r.mu.RLock()
	peers := make([]PeerConfig, 0, len(r.static)+len(r.dynamic))
	for _, p := range r.static {
		peers = append(peers, p)
	}
	for _, p := range r.dynamic {
		peers = append(peers, p)
	}
	r.mu.RUnlock()

	sort.Slice(peers, func(i, j int) bool {
		if (peers[i].Role == RoleAdmin) != (peers[j].Role == RoleAdmin) {
			return peers[i].Role == RoleAdmin
		}
		return peers[i].Name < peers[j].Name
	})
	return peers
}

// add заносит нового пира в хранилище и в работающий список доступа.
func (r *registry) add(p PeerConfig) (PeerConfig, error) {
	if p.PublicKey.IsZero() {
		return PeerConfig{}, fmt.Errorf("не задан публичный ключ")
	}
	p.Role = RoleUser

	if p.Address.IsValid() {
		if p.Address == r.serverAddr {
			return PeerConfig{}, fmt.Errorf("адрес %s принадлежит серверу", p.Address)
		}
		if err := r.alloc.checkFree(p.Address); err != nil {
			return PeerConfig{}, err
		}
	}

	r.mu.Lock()
	if _, exists := r.static[p.PublicKey]; exists {
		r.mu.Unlock()
		return PeerConfig{}, fmt.Errorf("ключ уже есть в конфигурации сервера")
	}
	if _, exists := r.dynamic[p.PublicKey]; exists {
		r.mu.Unlock()
		return PeerConfig{}, fmt.Errorf("пир с таким ключом уже добавлен")
	}
	for _, existing := range r.dynamic {
		if p.Address.IsValid() && existing.Address == p.Address {
			r.mu.Unlock()
			return PeerConfig{}, fmt.Errorf("адрес %s закреплён за пиром %q", p.Address, existing.Name)
		}
	}

	r.dynamic[p.PublicKey] = p
	snapshot := r.dynamicSnapshotLocked()
	r.mu.Unlock()

	if err := r.store.save(snapshot); err != nil {
		// Откатываем добавление: пир, не переживший перезапуск, — хуже,
		// чем честный отказ прямо сейчас.
		r.mu.Lock()
		delete(r.dynamic, p.PublicKey)
		r.mu.Unlock()
		return PeerConfig{}, err
	}

	r.syncReservations()
	return p, nil
}

// remove убирает пира из хранилища. Пиров из конфигурации не трогает:
// их источник — файл конфигурации, и править его должен человек.
func (r *registry) remove(key noise.PublicKey) (PeerConfig, error) {
	r.mu.Lock()
	if _, isStatic := r.static[key]; isStatic {
		r.mu.Unlock()
		return PeerConfig{}, fmt.Errorf("пир задан в конфигурации сервера, удалите его оттуда и пришлите SIGHUP")
	}
	removed, exists := r.dynamic[key]
	if !exists {
		r.mu.Unlock()
		return PeerConfig{}, fmt.Errorf("пир не найден")
	}

	delete(r.dynamic, key)
	snapshot := r.dynamicSnapshotLocked()
	r.mu.Unlock()

	if err := r.store.save(snapshot); err != nil {
		r.mu.Lock()
		r.dynamic[key] = removed
		r.mu.Unlock()
		return PeerConfig{}, err
	}

	r.syncReservations()
	return removed, nil
}

// replaceStatic обновляет пиров из конфигурации после перечитывания файла.
// Возвращает ключи, которые перестали быть разрешёнными или сменили роль:
// их подключения обязан разорвать вызывающий код.
func (r *registry) replaceStatic(peers []PeerConfig) []noise.PublicKey {
	updated := make(map[noise.PublicKey]PeerConfig, len(peers))
	for _, p := range peers {
		updated[p.PublicKey] = withDefaultRole(p, RoleAdmin)
	}

	r.mu.Lock()
	var stale []noise.PublicKey
	for key, old := range r.static {
		fresh, kept := updated[key]
		if !kept {
			// Пир мог остаться разрешённым через хранилище — тогда рвать
			// соединение не за что, но роль он теряет.
			if _, dynamic := r.dynamic[key]; !dynamic {
				stale = append(stale, key)
				continue
			}
		}
		if kept && (fresh.Role != old.Role || fresh.Address != old.Address) {
			// Смена адреса или роли на лету означает, что текущее
			// подключение живёт по устаревшим правилам.
			stale = append(stale, key)
		}
	}
	r.static = updated

	// Ключ, попавший и в конфигурацию, и в хранилище, теперь администратор:
	// дубль из хранилища больше не должен маскировать его роль.
	for key := range updated {
		delete(r.dynamic, key)
	}
	r.mu.Unlock()

	r.syncReservations()
	return stale
}

// denial — пир, потерявший право на доступ, и причина.
type denial struct {
	key    noise.PublicKey
	reason string
}

// denied возвращает пиров, которым больше нельзя подключаться:
// истёк срок либо исчерпана квота.
func (r *registry) denied(now time.Time) []denial {
	r.mu.RLock()
	defer r.mu.RUnlock()

	var out []denial
	for _, source := range []map[noise.PublicKey]PeerConfig{r.static, r.dynamic} {
		for key, p := range source {
			if reason := p.AccessDenied(now); reason != "" {
				out = append(out, denial{key: key, reason: reason})
			}
		}
	}
	return out
}

// PeerUpdate описывает изменение подписки. Указатели отличают «не трогать»
// от «выставить значение», а флаги очистки — от «снять ограничение».
type PeerUpdate struct {
	ExpiresAt   *time.Time
	ClearExpiry bool
	QuotaBytes  *uint64
	ResetUsage  bool
}

// Empty сообщает, что менять нечего.
func (u PeerUpdate) Empty() bool {
	return u.ExpiresAt == nil && !u.ClearExpiry && u.QuotaBytes == nil && !u.ResetUsage
}

// update продлевает подписку или меняет лимиты. Работает только с пирами
// из хранилища: параметры пиров конфигурации правят в самом конфиге.
func (r *registry) update(key noise.PublicKey, upd PeerUpdate) (PeerConfig, error) {
	if upd.Empty() {
		return PeerConfig{}, fmt.Errorf("не указано ни одно изменение")
	}

	r.mu.Lock()
	if _, isStatic := r.static[key]; isStatic {
		r.mu.Unlock()
		return PeerConfig{}, fmt.Errorf("пир задан в конфигурации сервера, правьте его там")
	}
	peer, exists := r.dynamic[key]
	if !exists {
		r.mu.Unlock()
		return PeerConfig{}, fmt.Errorf("пир не найден")
	}
	previous := peer

	switch {
	case upd.ClearExpiry:
		peer.ExpiresAt = nil
	case upd.ExpiresAt != nil:
		peer.ExpiresAt = upd.ExpiresAt
	}
	if upd.QuotaBytes != nil {
		peer.QuotaBytes = *upd.QuotaBytes
	}
	if upd.ResetUsage {
		peer.UsedBytes = 0
	}

	r.dynamic[key] = peer
	snapshot := r.dynamicSnapshotLocked()
	r.mu.Unlock()

	if err := r.store.save(snapshot); err != nil {
		r.mu.Lock()
		r.dynamic[key] = previous
		r.mu.Unlock()
		return PeerConfig{}, err
	}
	return peer, nil
}

// addUsage прибавляет израсходованный трафик и сообщает, не вышел ли пир
// за квоту. Сохранение на диск идёт отдельно, по таймеру: писать файл на
// каждый пакет было бы разорительно.
func (r *registry) addUsage(key noise.PublicKey, delta uint64) (exceeded bool) {
	if delta == 0 {
		return false
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	// Расход пиров из конфигурации считается только в памяти: их запись
	// живёт в файле, который правит человек, и переписывать его сервер
	// не станет. Квоты — механизм подписок, а подписки выдаются командами.
	if p, ok := r.static[key]; ok {
		p.UsedBytes += delta
		r.static[key] = p
		return p.QuotaExceeded()
	}

	p, ok := r.dynamic[key]
	if !ok {
		return false
	}
	p.UsedBytes += delta
	r.dynamic[key] = p
	r.usageDirty = true
	return p.QuotaExceeded()
}

// flushUsage сохраняет накопленный расход, если он менялся.
func (r *registry) flushUsage() error {
	r.mu.Lock()
	if !r.usageDirty {
		r.mu.Unlock()
		return nil
	}
	r.usageDirty = false
	snapshot := r.dynamicSnapshotLocked()
	r.mu.Unlock()

	return r.store.save(snapshot)
}

// syncReservations пересобирает набор закреплённых адресов из обоих источников.
func (r *registry) syncReservations() {
	r.mu.RLock()
	reserved := make([]netip.Addr, 0, len(r.static)+len(r.dynamic)+1)
	reserved = append(reserved, r.serverAddr)
	for _, p := range r.static {
		if p.Address.IsValid() {
			reserved = append(reserved, p.Address)
		}
	}
	for _, p := range r.dynamic {
		if p.Address.IsValid() {
			reserved = append(reserved, p.Address)
		}
	}
	r.mu.RUnlock()

	r.alloc.setReserved(reserved)
}

// dynamicSnapshotLocked собирает хранимых пиров. Вызывать под r.mu.
func (r *registry) dynamicSnapshotLocked() []PeerConfig {
	peers := make([]PeerConfig, 0, len(r.dynamic))
	for _, p := range r.dynamic {
		peers = append(peers, p)
	}
	sort.Slice(peers, func(i, j int) bool { return peers[i].Name < peers[j].Name })
	return peers
}
