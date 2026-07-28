// Package adminapi описывает протокол управления списком доступа.
//
// Один и тот же набор команд обслуживают два канала: локальный unix-сокет
// и управляющий поток внутри туннеля, доступный пирам с ролью администратора.
// Формат общий намеренно — иначе два способа управления неизбежно разъехались
// бы по возможностям.
package adminapi

import (
	"encoding/json"
	"fmt"
)

// Команды протокола.
const (
	// CmdPeerAdd добавляет пира в хранилище.
	CmdPeerAdd = "peer.add"
	// CmdPeerRemove убирает пира из хранилища.
	CmdPeerRemove = "peer.remove"
	// CmdPeerUpdate продлевает подписку и меняет лимиты.
	CmdPeerUpdate = "peer.update"
	// CmdPeerList перечисляет всех известных пиров.
	CmdPeerList = "peer.list"
	// CmdStatus отдаёт сводку по серверу.
	CmdStatus = "status"
)

// Request — команда управления.
type Request struct {
	Command string `json:"command"`
	// Peer заполняется для peer.add.
	Peer *PeerSpec `json:"peer,omitempty"`
	// PublicKey заполняется для peer.remove и peer.update.
	PublicKey string `json:"public_key,omitempty"`
	// Update заполняется для peer.update.
	Update *UpdateSpec `json:"update,omitempty"`
}

// UpdateSpec — изменение подписки. Указатели отличают «не трогать» от
// «выставить значение», отдельные флаги — от «снять ограничение».
type UpdateSpec struct {
	// ExpiresAt в формате RFC 3339.
	ExpiresAt string `json:"expires_at,omitempty"`
	// ClearExpiry делает доступ бессрочным.
	ClearExpiry bool `json:"clear_expiry,omitempty"`
	// QuotaBytes — новый лимит трафика; ноль вместе с SetQuota снимает лимит.
	QuotaBytes *uint64 `json:"quota_bytes,omitempty"`
	// ResetUsage обнуляет израсходованный трафик — обычное действие
	// при продлении подписки на новый период.
	ResetUsage bool `json:"reset_usage,omitempty"`
}

// PeerSpec — описание добавляемого пира. Поля строковые: протокол должен
// оставаться читаемым и стабильным независимо от внутренних типов сервера.
type PeerSpec struct {
	Name      string `json:"name,omitempty"`
	PublicKey string `json:"public_key"`
	// Address закрепляет виртуальный адрес. Пусто — выдать из пула.
	Address string `json:"address,omitempty"`
	// ExpiresAt в формате RFC 3339. Пусто — бессрочно.
	ExpiresAt string `json:"expires_at,omitempty"`
	// QuotaBytes — лимит трафика в байтах. Ноль — безлимит.
	QuotaBytes uint64 `json:"quota_bytes,omitempty"`
}

// Response — ответ на команду.
type Response struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
	// Peers заполняется для peer.list и peer.add.
	Peers []PeerView `json:"peers,omitempty"`
	// Status заполняется для status.
	Status *StatusView `json:"status,omitempty"`
}

// PeerView — пир глазами управления.
type PeerView struct {
	Name      string `json:"name,omitempty"`
	PublicKey string `json:"public_key"`
	Address   string `json:"address,omitempty"`
	Role      string `json:"role"`
	ExpiresAt string `json:"expires_at,omitempty"`
	// QuotaBytes и UsedBytes — лимит трафика и расход. Ноль в квоте
	// означает безлимит.
	QuotaBytes uint64 `json:"quota_bytes,omitempty"`
	UsedBytes  uint64 `json:"used_bytes,omitempty"`
	// Source показывает, откуда пир взялся: "config" или "store".
	// Удалить командой можно только пиров из хранилища.
	Source string `json:"source"`

	Connected bool   `json:"connected"`
	RxBytes   uint64 `json:"rx_bytes,omitempty"`
	TxBytes   uint64 `json:"tx_bytes,omitempty"`
}

// StatusView — сводка по серверу.
type StatusView struct {
	Subnet    string `json:"subnet"`
	Address   string `json:"address"`
	PublicKey string `json:"public_key"`
	Peers     int    `json:"peers"`
	Connected int    `json:"connected"`
	Uptime    string `json:"uptime"`
	// Listen — то, что стоит в конфигурации сервера, например ":443".
	// Публичный адрес сервер не знает: снаружи он может быть за NAT
	// или за несколькими адресами сразу.
	Listen string `json:"listen"`
	// TLSServerName — имя в сертификате. Клиенту оно нужно как значение
	// sni, чтобы обе стороны выглядели согласованно.
	TLSServerName string `json:"tls_server_name,omitempty"`
}

// Источники пира.
const (
	SourceConfig = "config"
	SourceStore  = "store"
)

// Errorf собирает ответ с ошибкой.
func Errorf(format string, args ...any) Response {
	return Response{OK: false, Error: fmt.Sprintf(format, args...)}
}

// Encode сериализует значение протокола.
func Encode(v any) ([]byte, error) {
	data, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("adminapi: кодирование: %w", err)
	}
	return data, nil
}

// Decode разбирает значение протокола.
func Decode(data []byte, v any) error {
	if err := json.Unmarshal(data, v); err != nil {
		return fmt.Errorf("adminapi: разбор: %w", err)
	}
	return nil
}
