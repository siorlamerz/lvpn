// Package proto описывает соглашения между клиентом и сервером:
// параметры QUIC-сессии, кадрирование управляющего потока и сообщения,
// которые едут внутри рукопожатия Noise.
package proto

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"time"
)

// Version — версия протокола. Несовпадение отсекается на рукопожатии.
//
// Версия 2 добавила ротацию ключей сессии: клиент версии 1 не умеет
// обновлять ключи и был бы отключён сервером по истечении срока жизни
// поколения, поэтому его проще не пускать вовсе.
const Version = 2

// ALPN — идентификатор протокола в TLS-рукопожатии QUIC.
//
// Здесь стоит "h3" не потому, что мы говорим по HTTP/3, а потому, что
// Initial-пакеты QUIC защищены ключами из опубликованной в RFC 9001 соли:
// любой DPI их расшифровывает и читает ClientHello целиком. Собственный
// ALPN вроде "lvpn/1" был бы готовой сигнатурой для блокировки.
//
// Совместимость версий это не ломает: за неё отвечают поле Version в
// рукопожатии и пролог, подмешанный в состояние Noise.
const ALPN = "h3"

// Prologue подмешивается в состояние Noise: он привязывает рукопожатие
// к конкретной версии протокола, так что даунгрейд-подмена не пройдёт.
var Prologue = []byte("lvpn/1 noise-ik over quic")

// Коды, с которыми сервер закрывает QUIC-соединение. Клиент по ним
// понимает, стоит ли переподключаться и что писать в лог.
const (
	CodeNoError        uint64 = 0
	CodeProtocolError  uint64 = 1
	CodeAuthFailed     uint64 = 2 // ключ не в списке разрешённых
	CodeNoAddresses    uint64 = 3 // пул виртуальных адресов исчерпан
	CodeServerShutdown uint64 = 4
	CodeExpired        uint64 = 5 // срок доступа пира истёк
	CodeForbidden      uint64 = 6 // команда требует прав администратора
)

// HandshakeRequest едет в нагрузке первого сообщения Noise. К этому моменту
// клиент уже аутентифицирован криптографически, так что содержимое доверенное.
type HandshakeRequest struct {
	Version int    `json:"version"`
	Name    string `json:"name,omitempty"`
	// Timestamp отсекает повтор старого рукопожатия: сервер проверяет свежесть.
	Timestamp int64 `json:"ts"`
}

// HandshakeResponse едет в нагрузке ответа сервера и полностью описывает,
// как клиенту настроить свой конец туннеля.
type HandshakeResponse struct {
	Version int `json:"version"`
	// Address — выданный виртуальный адрес с маской подсети туннеля.
	Address netip.Prefix `json:"address"`
	// Server — виртуальный адрес сервера внутри туннеля.
	Server netip.Addr `json:"server"`
	// MTU, который клиент обязан выставить на своём TUN.
	MTU int `json:"mtu"`
	// KeepaliveSeconds — период пустых кадров для удержания NAT-биндинга.
	KeepaliveSeconds int `json:"keepalive"`
	// Routes — подсети, которые сервер просит завернуть в туннель.
	Routes []netip.Prefix `json:"routes,omitempty"`
	// DNS — рекомендуемые резолверы (клиент применяет их по своему усмотрению).
	DNS []netip.Addr `json:"dns,omitempty"`
}

// MaxClockSkew — допустимое расхождение часов при проверке свежести рукопожатия.
const MaxClockSkew = 2 * time.Minute

// Fresh проверяет, что рукопожатие не переигрывают из записи.
func (r HandshakeRequest) Fresh(now time.Time) bool {
	delta := now.Sub(time.Unix(r.Timestamp, 0))
	if delta < 0 {
		delta = -delta
	}
	return delta <= MaxClockSkew
}

// maxControlFrame ограничивает управляющие сообщения: рукопожатие занимает
// сотни байт, всё остальное — попытка заставить нас выделить лишнюю память.
const maxControlFrame = 16 << 10

// WriteFrame отправляет сообщение управляющего потока с 2-байтовым префиксом длины.
func WriteFrame(w io.Writer, payload []byte) error {
	if len(payload) > maxControlFrame {
		return fmt.Errorf("proto: сообщение %d байт превышает лимит %d", len(payload), maxControlFrame)
	}
	buf := make([]byte, 2+len(payload))
	binary.BigEndian.PutUint16(buf, uint16(len(payload)))
	copy(buf[2:], payload)

	if _, err := w.Write(buf); err != nil {
		return fmt.Errorf("proto: отправка кадра: %w", err)
	}
	return nil
}

// ReadFrame читает одно сообщение управляющего потока.
func ReadFrame(r io.Reader) ([]byte, error) {
	var header [2]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}

	size := binary.BigEndian.Uint16(header[:])
	if int(size) > maxControlFrame {
		return nil, fmt.Errorf("proto: заявлен кадр в %d байт", size)
	}

	payload := make([]byte, size)
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, fmt.Errorf("proto: чтение кадра: %w", err)
	}
	return payload, nil
}

// EncodeJSON — краткая обёртка для нагрузок рукопожатия.
func EncodeJSON(v any) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("proto: кодирование: %w", err)
	}
	return b, nil
}

// DecodeJSON — краткая обёртка для нагрузок рукопожатия.
func DecodeJSON(data []byte, v any) error {
	if err := json.Unmarshal(data, v); err != nil {
		return fmt.Errorf("proto: разбор: %w", err)
	}
	return nil
}
