package proto

import (
	"bytes"
	"io"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestFrameRoundTrip(t *testing.T) {
	var buf bytes.Buffer

	messages := [][]byte{
		{},
		[]byte("короткое"),
		bytes.Repeat([]byte{0xab}, 4096),
	}
	for _, msg := range messages {
		if err := WriteFrame(&buf, msg); err != nil {
			t.Fatalf("запись кадра: %v", err)
		}
	}

	for i, want := range messages {
		got, err := ReadFrame(&buf)
		if err != nil {
			t.Fatalf("чтение кадра %d: %v", i, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("кадр %d прочитан длиной %d, ожидалась %d", i, len(got), len(want))
		}
	}
}

func TestWriteFrameRejectsOversizedMessage(t *testing.T) {
	if err := WriteFrame(io.Discard, make([]byte, maxControlFrame+1)); err == nil {
		t.Fatal("слишком длинное сообщение принято")
	}
}

func TestReadFrameRejectsOversizedHeader(t *testing.T) {
	// Заявленная длина больше лимита: без проверки мы бы выделили буфер
	// по слову недоверенной стороны.
	header := []byte{0xff, 0xff}
	if _, err := ReadFrame(bytes.NewReader(header)); err == nil {
		t.Fatal("кадр с завышенной длиной принят")
	}
}

func TestReadFrameOnTruncatedInput(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteFrame(&buf, []byte("полное сообщение")); err != nil {
		t.Fatalf("запись: %v", err)
	}

	truncated := buf.Bytes()[:buf.Len()-3]
	if _, err := ReadFrame(bytes.NewReader(truncated)); err == nil {
		t.Fatal("обрезанный кадр принят")
	}
}

func TestHandshakeRequestFreshness(t *testing.T) {
	// Метка времени едет в JSON в секундах, поэтому для проверки точной
	// границы допуска отсчёт тоже ведём от целой секунды.
	now := time.Now().Truncate(time.Second)

	tests := map[string]struct {
		offset time.Duration
		fresh  bool
	}{
		"сейчас":             {0, true},
		"минуту назад":       {-time.Minute, true},
		"минуту вперёд":      {time.Minute, true},
		"час назад":          {-time.Hour, false},
		"сутки вперёд":       {24 * time.Hour, false},
		"на границе допуска": {-MaxClockSkew, true},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			req := HandshakeRequest{Timestamp: now.Add(tc.offset).Unix()}
			if got := req.Fresh(now); got != tc.fresh {
				t.Fatalf("Fresh() = %v, ожидалось %v", got, tc.fresh)
			}
		})
	}
}

func TestHandshakeResponseSurvivesJSON(t *testing.T) {
	want := HandshakeResponse{
		Version:          Version,
		Address:          netip.MustParsePrefix("10.9.0.7/24"),
		Server:           netip.MustParseAddr("10.9.0.1"),
		MTU:              1200,
		KeepaliveSeconds: 10,
		Routes:           []netip.Prefix{netip.MustParsePrefix("192.168.10.0/24")},
		DNS:              []netip.Addr{netip.MustParseAddr("1.1.1.1")},
	}

	encoded, err := EncodeJSON(want)
	if err != nil {
		t.Fatalf("кодирование: %v", err)
	}

	var got HandshakeResponse
	if err := DecodeJSON(encoded, &got); err != nil {
		t.Fatalf("разбор: %v", err)
	}

	if got.Address != want.Address || got.Server != want.Server || got.MTU != want.MTU {
		t.Fatalf("сетевые параметры не пережили JSON: %+v", got)
	}
	if len(got.Routes) != 1 || got.Routes[0] != want.Routes[0] {
		t.Fatalf("маршруты не пережили JSON: %v", got.Routes)
	}
	if len(got.DNS) != 1 || got.DNS[0] != want.DNS[0] {
		t.Fatalf("DNS не пережил JSON: %v", got.DNS)
	}
}

func TestDecodeJSONReportsBadPayload(t *testing.T) {
	var resp HandshakeResponse
	err := DecodeJSON([]byte("{это не json"), &resp)
	if err == nil {
		t.Fatal("мусорная нагрузка принята")
	}
	if !strings.Contains(err.Error(), "proto") {
		t.Fatalf("ошибка %q не помечена пакетом", err)
	}
}
