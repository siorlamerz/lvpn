package noise

import (
	"bytes"
	"testing"
)

var testPrologue = []byte("test prologue")

// handshakePair прогоняет полное рукопожатие и возвращает готовые сессии.
func handshakePair(t *testing.T) (clientSess, serverSess *Session) {
	t.Helper()

	clientPriv, clientPub, err := GenerateKey()
	if err != nil {
		t.Fatalf("генерация ключа клиента: %v", err)
	}
	serverPriv, serverPub, err := GenerateKey()
	if err != nil {
		t.Fatalf("генерация ключа сервера: %v", err)
	}

	initiator := NewInitiator(clientPriv, serverPub, testPrologue)
	responder, err := NewResponder(serverPriv, testPrologue)
	if err != nil {
		t.Fatalf("создание ответчика: %v", err)
	}

	msg1, err := initiator.WriteMessage1([]byte("привет"))
	if err != nil {
		t.Fatalf("первое сообщение: %v", err)
	}

	gotKey, payload, err := responder.ReadMessage1(msg1)
	if err != nil {
		t.Fatalf("разбор первого сообщения: %v", err)
	}
	if gotKey != clientPub {
		t.Fatalf("сервер увидел ключ %s, ожидался %s", gotKey, clientPub)
	}
	if string(payload) != "привет" {
		t.Fatalf("нагрузка клиента %q", payload)
	}

	msg2, serverEpoch, err := responder.WriteMessage2([]byte("ответ"))
	if err != nil {
		t.Fatalf("второе сообщение: %v", err)
	}

	respPayload, clientEpoch, err := initiator.ReadMessage2(msg2)
	if err != nil {
		t.Fatalf("разбор второго сообщения: %v", err)
	}
	if string(respPayload) != "ответ" {
		t.Fatalf("нагрузка сервера %q", respPayload)
	}

	// Обе стороны обязаны вывести одинаковый материал, включая цепочный
	// ключ: иначе разойдётся первая же ротация.
	if clientEpoch != serverEpoch {
		t.Fatal("стороны вывели разный ключевой материал")
	}

	clientSend, clientRecv := clientEpoch.DataKeys(true)
	serverSend, serverRecv := serverEpoch.DataKeys(false)
	if clientSend != serverRecv || clientRecv != serverSend {
		t.Fatal("направления ключей не сошлись")
	}

	clientSess, err = NewSession(clientSend, clientRecv, clientEpoch.Index)
	if err != nil {
		t.Fatalf("сессия клиента: %v", err)
	}
	serverSess, err = NewSession(serverSend, serverRecv, serverEpoch.Index)
	if err != nil {
		t.Fatalf("сессия сервера: %v", err)
	}
	return clientSess, serverSess
}

func TestHandshakeEstablishesSharedKeys(t *testing.T) {
	client, server := handshakePair(t)

	packet := []byte("тестовый IP-пакет")
	frame, err := client.Seal(nil, FrameData, packet)
	if err != nil {
		t.Fatalf("шифрование: %v", err)
	}
	kind, got, err := server.Open(nil, frame)
	if err != nil {
		t.Fatalf("расшифровка: %v", err)
	}
	if kind != FrameData || !bytes.Equal(got, packet) {
		t.Fatalf("получено (%d, %q)", kind, got)
	}

	// И в обратную сторону.
	frame, err = server.Seal(nil, FrameKeepalive, nil)
	if err != nil {
		t.Fatalf("шифрование сервером: %v", err)
	}
	kind, got, err = client.Open(nil, frame)
	if err != nil {
		t.Fatalf("расшифровка клиентом: %v", err)
	}
	if kind != FrameKeepalive || len(got) != 0 {
		t.Fatalf("получено (%d, %q)", kind, got)
	}
}

func TestHandshakeFailsWithWrongServerKey(t *testing.T) {
	clientPriv, _, _ := GenerateKey()
	serverPriv, _, _ := GenerateKey()
	_, impostorPub, _ := GenerateKey()

	// Клиент думает, что говорит с другим сервером.
	initiator := NewInitiator(clientPriv, impostorPub, testPrologue)
	responder, err := NewResponder(serverPriv, testPrologue)
	if err != nil {
		t.Fatalf("создание ответчика: %v", err)
	}

	msg1, err := initiator.WriteMessage1(nil)
	if err != nil {
		t.Fatalf("первое сообщение: %v", err)
	}
	if _, _, err := responder.ReadMessage1(msg1); err == nil {
		t.Fatal("рукопожатие сошлось с чужим ключом сервера")
	}
}

func TestHandshakeFailsOnTamperedMessage(t *testing.T) {
	clientPriv, _, _ := GenerateKey()
	serverPriv, serverPub, _ := GenerateKey()

	initiator := NewInitiator(clientPriv, serverPub, testPrologue)
	responder, err := NewResponder(serverPriv, testPrologue)
	if err != nil {
		t.Fatalf("создание ответчика: %v", err)
	}

	msg1, err := initiator.WriteMessage1([]byte("нагрузка"))
	if err != nil {
		t.Fatalf("первое сообщение: %v", err)
	}
	// Портим зашифрованный статический ключ клиента.
	msg1[KeySize+3] ^= 0xff

	if _, _, err := responder.ReadMessage1(msg1); err == nil {
		t.Fatal("испорченное сообщение прошло проверку")
	}
}

func TestHandshakeFailsOnPrologueMismatch(t *testing.T) {
	clientPriv, _, _ := GenerateKey()
	serverPriv, serverPub, _ := GenerateKey()

	initiator := NewInitiator(clientPriv, serverPub, []byte("версия A"))
	responder, err := NewResponder(serverPriv, []byte("версия Б"))
	if err != nil {
		t.Fatalf("создание ответчика: %v", err)
	}

	msg1, err := initiator.WriteMessage1(nil)
	if err != nil {
		t.Fatalf("первое сообщение: %v", err)
	}
	if _, _, err := responder.ReadMessage1(msg1); err == nil {
		t.Fatal("стороны с разными прологами сошлись")
	}
}

func TestKeyRoundTripThroughBase64(t *testing.T) {
	priv, pub, err := GenerateKey()
	if err != nil {
		t.Fatalf("генерация: %v", err)
	}

	gotPriv, err := ParsePrivateKey(priv.String())
	if err != nil {
		t.Fatalf("разбор приватного ключа: %v", err)
	}
	gotPub, err := ParsePublicKey(pub.String())
	if err != nil {
		t.Fatalf("разбор публичного ключа: %v", err)
	}
	if gotPriv != priv || gotPub != pub {
		t.Fatal("ключ не пережил кодирование в base64")
	}

	derived, err := gotPriv.Public()
	if err != nil {
		t.Fatalf("вывод публичного ключа: %v", err)
	}
	if derived != pub {
		t.Fatal("публичный ключ не выводится из приватного")
	}
}

func TestParsePublicKeyRejectsBadInput(t *testing.T) {
	for _, input := range []string{"", "не base64!", "c2hvcnQ="} {
		if _, err := ParsePublicKey(input); err == nil {
			t.Fatalf("вход %q принят как ключ", input)
		}
	}
}
