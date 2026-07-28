package server

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"github.com/siorlamerz/lvpn/internal/adminapi"
	"github.com/siorlamerz/lvpn/noise"
)

// handleAdmin выполняет команду управления. Общая точка для локального
// сокета и для команд, пришедших по туннелю от администратора.
func (s *Server) handleAdmin(req adminapi.Request) adminapi.Response {
	switch req.Command {
	case adminapi.CmdPeerAdd:
		return s.adminPeerAdd(req)
	case adminapi.CmdPeerRemove:
		return s.adminPeerRemove(req)
	case adminapi.CmdPeerUpdate:
		return s.adminPeerUpdate(req)
	case adminapi.CmdPeerList:
		return adminapi.Response{OK: true, Peers: s.peerViews()}
	case adminapi.CmdStatus:
		return adminapi.Response{OK: true, Status: s.statusView()}
	default:
		return adminapi.Errorf("неизвестная команда %q", req.Command)
	}
}

func (s *Server) adminPeerAdd(req adminapi.Request) adminapi.Response {
	if req.Peer == nil {
		return adminapi.Errorf("не передано описание пира")
	}

	key, err := noise.ParsePublicKey(req.Peer.PublicKey)
	if err != nil {
		return adminapi.Errorf("%v", err)
	}

	peer := PeerConfig{Name: req.Peer.Name, PublicKey: key, QuotaBytes: req.Peer.QuotaBytes}

	if req.Peer.Address != "" {
		addr, err := netip.ParseAddr(req.Peer.Address)
		if err != nil {
			return adminapi.Errorf("адрес %q: %v", req.Peer.Address, err)
		}
		peer.Address = addr
	}
	if req.Peer.ExpiresAt != "" {
		expires, err := time.Parse(time.RFC3339, req.Peer.ExpiresAt)
		if err != nil {
			return adminapi.Errorf("срок %q: ожидается формат RFC 3339", req.Peer.ExpiresAt)
		}
		peer.ExpiresAt = &expires
	}

	added, err := s.peers.add(peer)
	if err != nil {
		return adminapi.Errorf("%v", err)
	}

	s.log.Info("пир добавлен",
		"peer", added.displayName(), "address", added.Address, "expires", req.Peer.ExpiresAt)
	return adminapi.Response{OK: true, Peers: []adminapi.PeerView{s.peerView(added, adminapi.SourceStore)}}
}

func (s *Server) adminPeerUpdate(req adminapi.Request) adminapi.Response {
	if req.Update == nil {
		return adminapi.Errorf("не передано описание изменений")
	}

	key, err := noise.ParsePublicKey(req.PublicKey)
	if err != nil {
		return adminapi.Errorf("%v", err)
	}

	upd := PeerUpdate{
		ClearExpiry: req.Update.ClearExpiry,
		QuotaBytes:  req.Update.QuotaBytes,
		ResetUsage:  req.Update.ResetUsage,
	}
	if req.Update.ExpiresAt != "" {
		expires, err := time.Parse(time.RFC3339, req.Update.ExpiresAt)
		if err != nil {
			return adminapi.Errorf("срок %q: ожидается формат RFC 3339", req.Update.ExpiresAt)
		}
		upd.ExpiresAt = &expires
	}

	// Перед учётом изменений сводим расход подключённой сессии: иначе
	// сброс счётчика тут же перекрылся бы неучтённым трафиком.
	if upd.ResetUsage {
		s.accountUsage()
	}

	updated, err := s.peers.update(key, upd)
	if err != nil {
		return adminapi.Errorf("%v", err)
	}

	// Подписку могли не продлить, а урезать: тогда доступ отзывается сразу.
	if reason := updated.AccessDenied(time.Now()); reason != "" {
		s.kick(key, reason)
	}

	s.log.Info("подписка обновлена",
		"peer", updated.displayName(),
		"expires", req.Update.ExpiresAt,
		"quota", updated.QuotaBytes,
		"used", updated.UsedBytes)
	return adminapi.Response{OK: true, Peers: []adminapi.PeerView{s.peerView(updated, adminapi.SourceStore)}}
}

func (s *Server) adminPeerRemove(req adminapi.Request) adminapi.Response {
	key, err := noise.ParsePublicKey(req.PublicKey)
	if err != nil {
		return adminapi.Errorf("%v", err)
	}

	removed, err := s.peers.remove(key)
	if err != nil {
		return adminapi.Errorf("%v", err)
	}

	// Доступ отозван - значит и текущее подключение больше не легитимно.
	s.kick(key, "доступ отозван")
	s.log.Info("пир удалён", "peer", removed.displayName())
	return adminapi.Response{OK: true}
}

func (s *Server) peerViews() []adminapi.PeerView {
	all := s.peers.list()

	s.peers.mu.RLock()
	static := make(map[noise.PublicKey]bool, len(s.peers.static))
	for key := range s.peers.static {
		static[key] = true
	}
	s.peers.mu.RUnlock()

	views := make([]adminapi.PeerView, 0, len(all))
	for _, p := range all {
		source := adminapi.SourceStore
		if static[p.PublicKey] {
			source = adminapi.SourceConfig
		}
		views = append(views, s.peerView(p, source))
	}
	return views
}

func (s *Server) peerView(p PeerConfig, source string) adminapi.PeerView {
	view := adminapi.PeerView{
		Name:       p.Name,
		PublicKey:  p.PublicKey.String(),
		Role:       string(p.Role),
		Source:     source,
		QuotaBytes: p.QuotaBytes,
		UsedBytes:  p.UsedBytes,
	}
	if p.Address.IsValid() {
		view.Address = p.Address.String()
	}
	if p.ExpiresAt != nil {
		view.ExpiresAt = p.ExpiresAt.Format(time.RFC3339)
	}

	s.mu.RLock()
	connected := s.byKey[p.PublicKey]
	s.mu.RUnlock()

	if connected != nil {
		view.Connected = true
		view.Address = connected.vip.String()
		view.RxBytes = connected.rxBytes.Load()
		view.TxBytes = connected.txBytes.Load()
	}
	return view
}

func (s *Server) statusView() *adminapi.StatusView {
	s.mu.RLock()
	connected := len(s.byKey)
	s.mu.RUnlock()

	return &adminapi.StatusView{
		Subnet:        s.cfg.Subnet.String(),
		Address:       s.cfg.Address.String(),
		PublicKey:     s.pub.String(),
		Peers:         len(s.peers.list()),
		Connected:     connected,
		Uptime:        time.Since(s.started).Truncate(time.Second).String(),
		Listen:        s.cfg.Listen,
		TLSServerName: s.cfg.TLSServerName,
	}
}

// serveAdminSocket обслуживает локальный сокет управления.
//
// Права на сокет и есть модель доступа: 0600 у пользователя, от которого
// работает сервер. Кто дотянулся до файла - тот и так может остановить
// демон и переписать конфигурацию, так что отдельной аутентификации здесь
// не требуется.
func (s *Server) serveAdminSocket(ctx context.Context, path string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("server: создание каталога %s: %w", dir, err)
	}
	// Сокет от прошлого запуска остаётся на диске и мешает слушать заново.
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("server: удаление старого сокета: %w", err)
	}

	listener, err := net.Listen("unix", path)
	if err != nil {
		return fmt.Errorf("server: сокет управления %s: %w", path, err)
	}
	defer func() {
		_ = listener.Close()
		_ = os.Remove(path)
	}()

	if err := os.Chmod(path, 0o600); err != nil {
		return fmt.Errorf("server: права на сокет управления: %w", err)
	}
	s.log.Info("сокет управления открыт", "path", path)

	go func() {
		<-ctx.Done()
		_ = listener.Close()
	}()

	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return context.Canceled
			}
			return fmt.Errorf("server: приём на сокете управления: %w", err)
		}
		go s.serveAdminConn(conn)
	}
}

// serveAdminConn обрабатывает команды одного подключения к сокету:
// по одному JSON-запросу на строку, ответ такой же строкой.
func (s *Server) serveAdminConn(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))

	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 0, 4096), 64<<10)

	for scanner.Scan() {
		var req adminapi.Request
		resp := adminapi.Response{}

		if err := adminapi.Decode(scanner.Bytes(), &req); err != nil {
			resp = adminapi.Errorf("%v", err)
		} else {
			resp = s.handleAdmin(req)
		}

		data, err := adminapi.Encode(resp)
		if err != nil {
			s.log.Warn("не удалось закодировать ответ управления", "error", err)
			return
		}
		if _, err := conn.Write(append(data, '\n')); err != nil {
			return
		}
		_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	}
}

// kick рвёт подключение пира, если оно есть.
func (s *Server) kick(key noise.PublicKey, reason string) {
	s.mu.RLock()
	p := s.byKey[key]
	s.mu.RUnlock()

	if p == nil {
		return
	}
	s.log.Info("отключаем пира", "peer", p.name, "reason", reason)
	p.conn.CloseWithError(quicNoError, reason)
}
