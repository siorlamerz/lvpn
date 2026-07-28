package noise

import (
	"bytes"
	"errors"
	"testing"
)

// ratchetPair прогоняет одну ротацию с обеих сторон и возвращает эпохи.
func ratchetPair(t *testing.T, chainKey [32]byte, index uint8) (clientEpoch, serverEpoch Epoch) {
	t.Helper()

	client, err := NewRekeyExchange()
	if err != nil {
		t.Fatalf("эфемерная пара клиента: %v", err)
	}
	server, err := NewRekeyExchange()
	if err != nil {
		t.Fatalf("эфемерная пара сервера: %v", err)
	}

	clientShared, err := client.Shared(server.Public)
	if err != nil {
		t.Fatalf("общий секрет клиента: %v", err)
	}
	serverShared, err := server.Shared(client.Public)
	if err != nil {
		t.Fatalf("общий секрет сервера: %v", err)
	}
	if clientShared != serverShared {
		t.Fatal("стороны вычислили разный общий секрет")
	}

	return Ratchet(chainKey, clientShared, index), Ratchet(chainKey, serverShared, index)
}

func TestRatchetProducesMatchingEpochs(t *testing.T) {
	var ck [32]byte
	copy(ck[:], "исходный цепочный ключ")

	clientEpoch, serverEpoch := ratchetPair(t, ck, 1)
	if clientEpoch != serverEpoch {
		t.Fatal("стороны вывели разный ключевой материал")
	}

	clientSend, clientRecv := clientEpoch.DataKeys(true)
	serverSend, serverRecv := serverEpoch.DataKeys(false)
	if clientSend != serverRecv || clientRecv != serverSend {
		t.Fatal("направления ключей не сошлись")
	}
}

func TestRatchetChangesKeysEveryGeneration(t *testing.T) {
	var ck [32]byte
	copy(ck[:], "исходный цепочный ключ")

	base := DeriveEpoch(ck, 0)
	seen := map[[32]byte]bool{}
	send, _ := base.DataKeys(true)
	seen[send] = true

	chainKey := base.Next
	for i := uint8(1); i <= 8; i++ {
		epoch, _ := ratchetPair(t, chainKey, i)
		send, _ := epoch.DataKeys(true)

		if seen[send] {
			t.Fatalf("поколение %d повторило уже использованный ключ", i)
		}
		seen[send] = true

		if epoch.Next == chainKey {
			t.Fatalf("поколение %d не сдвинуло цепочный ключ", i)
		}
		chainKey = epoch.Next
	}
}

func TestRatchetDivergesOnDifferentSecrets(t *testing.T) {
	var ck [32]byte
	copy(ck[:], "исходный цепочный ключ")

	var secretA, secretB [32]byte
	copy(secretA[:], "секрет A")
	copy(secretB[:], "секрет B")

	// Именно свежий общий секрет даёт прямую секретность: без него
	// ротация была бы предсказуемой цепочкой KDF от одного корня.
	if Ratchet(ck, secretA, 1) == Ratchet(ck, secretB, 1) {
		t.Fatal("разные общие секреты дали одинаковое поколение")
	}
}

func TestEpochIndexWrapsAround(t *testing.T) {
	var ck [32]byte
	epoch := DeriveEpoch(ck, MaxEpochs-1)

	if epoch.NextIndex() != 0 {
		t.Fatalf("после поколения %d идёт %d, ожидался 0", epoch.Index, epoch.NextIndex())
	}
	if got := DeriveEpoch(ck, MaxEpochs+3); got.Index != 3 {
		t.Fatalf("номер поколения %d не приведён к диапазону", got.Index)
	}
}

// keyringPair собирает две связки ключей, соединённые общим поколением.
func keyringPair(t *testing.T, epoch Epoch) (client, server *Keyring) {
	t.Helper()

	clientSend, clientRecv := epoch.DataKeys(true)
	clientSession, err := NewSession(clientSend, clientRecv, epoch.Index)
	if err != nil {
		t.Fatalf("сессия клиента: %v", err)
	}
	serverSend, serverRecv := epoch.DataKeys(false)
	serverSession, err := NewSession(serverSend, serverRecv, epoch.Index)
	if err != nil {
		t.Fatalf("сессия сервера: %v", err)
	}
	return NewKeyring(clientSession), NewKeyring(serverSession)
}

func TestKeyringAcceptsPreviousEpoch(t *testing.T) {
	var ck [32]byte
	copy(ck[:], "корень")

	epoch0 := DeriveEpoch(ck, 0)
	client, server := keyringPair(t, epoch0)

	// Кадр старого поколения, отправленный до переключения.
	stale, err := client.Seal(nil, FrameData, []byte("запоздавший"))
	if err != nil {
		t.Fatalf("шифрование: %v", err)
	}

	epoch1, _ := ratchetPair(t, epoch0.Next, 1)
	clientSend, clientRecv := epoch1.DataKeys(true)
	clientNext, err := NewSession(clientSend, clientRecv, epoch1.Index)
	if err != nil {
		t.Fatalf("новая сессия клиента: %v", err)
	}
	serverSend, serverRecv := epoch1.DataKeys(false)
	serverNext, err := NewSession(serverSend, serverRecv, epoch1.Index)
	if err != nil {
		t.Fatalf("новая сессия сервера: %v", err)
	}

	server.Accept(serverNext)
	client.Accept(clientNext)
	if err := client.UseForSending(epoch1.Index); err != nil {
		t.Fatalf("переключение отправки: %v", err)
	}

	fresh, err := client.Seal(nil, FrameData, []byte("свежий"))
	if err != nil {
		t.Fatalf("шифрование новым поколением: %v", err)
	}

	// Порядок обратный настоящему: сначала новый кадр, потом запоздавший.
	if _, got, err := server.Open(nil, fresh); err != nil || !bytes.Equal(got, []byte("свежий")) {
		t.Fatalf("новое поколение не принято: %v (%q)", err, got)
	}
	if _, got, err := server.Open(nil, stale); err != nil || !bytes.Equal(got, []byte("запоздавший")) {
		t.Fatalf("прошлое поколение не принято: %v (%q)", err, got)
	}
}

func TestKeyringRejectsUnknownEpoch(t *testing.T) {
	var ck [32]byte
	epoch0 := DeriveEpoch(ck, 0)
	client, server := keyringPair(t, epoch0)

	// Клиент ушёл вперёд, сервер о новом поколении не знает.
	epoch1, _ := ratchetPair(t, epoch0.Next, 1)
	send, recv := epoch1.DataKeys(true)
	next, err := NewSession(send, recv, epoch1.Index)
	if err != nil {
		t.Fatalf("новая сессия: %v", err)
	}
	client.Accept(next)
	if err := client.UseForSending(epoch1.Index); err != nil {
		t.Fatalf("переключение отправки: %v", err)
	}

	frame, err := client.Seal(nil, FrameData, []byte("рано"))
	if err != nil {
		t.Fatalf("шифрование: %v", err)
	}
	if _, _, err := server.Open(nil, frame); !errors.Is(err, ErrWrongEpoch) {
		t.Fatalf("кадр неизвестного поколения принят, ошибка: %v", err)
	}
}

func TestKeyringEvictsOldestEpoch(t *testing.T) {
	var ck [32]byte
	epoch := DeriveEpoch(ck, 0)
	client, _ := keyringPair(t, epoch)

	// Стареющие поколения обязаны вытесняться, иначе связка растёт
	// без предела на долгоживущем соединении.
	for i := uint8(1); i <= maxLiveEpochs+2; i++ {
		next, _ := ratchetPair(t, epoch.Next, i)
		send, recv := next.DataKeys(true)
		session, err := NewSession(send, recv, next.Index)
		if err != nil {
			t.Fatalf("сессия поколения %d: %v", i, err)
		}
		client.Accept(session)
		epoch = next
	}

	client.mu.RLock()
	live := len(client.sessions)
	client.mu.RUnlock()

	if live > maxLiveEpochs {
		t.Fatalf("в связке %d поколений, лимит %d", live, maxLiveEpochs)
	}
}

func TestUseForSendingRejectsMissingEpoch(t *testing.T) {
	var ck [32]byte
	client, _ := keyringPair(t, DeriveEpoch(ck, 0))

	if err := client.UseForSending(7); !errors.Is(err, ErrWrongEpoch) {
		t.Fatalf("переключение на неустановленное поколение прошло, ошибка: %v", err)
	}
	if got := client.SendingEpoch(); got != 0 {
		t.Fatalf("поколение отправки изменилось на %d", got)
	}
}
