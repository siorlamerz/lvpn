package noise

import "fmt"

// MaxEpochs — сколько поколений ключей различимо в заголовке кадра.
// Номер эпохи занимает четыре старших бита типа кадра и идёт по кругу;
// одновременно живыми бывают только два поколения, так что запаса хватает.
const MaxEpochs = 16

// Epoch — ключевой материал одного поколения.
//
// Ключи именуются от лица инициатора (I2R — от инициатора к ответчику),
// потому что вывод обязан быть одинаковым у обеих сторон; кто из них
// «отправитель», решается уже при создании сессии.
type Epoch struct {
	// Index — номер поколения, попадающий в заголовок кадра.
	Index uint8
	// Next — цепочный ключ для следующей ротации.
	Next [32]byte

	dataI2R, dataR2I [32]byte
	ctrlI2R, ctrlR2I [32]byte
}

// DeriveEpoch разводит цепочный ключ на ключи дата-плейна, ключи
// управляющего канала и цепочный ключ следующего поколения.
func DeriveEpoch(chainKey [32]byte, index uint8) Epoch {
	out := hkdf(chainKey, nil, 5)
	return Epoch{
		Index:   index % MaxEpochs,
		Next:    out[0],
		dataI2R: out[1],
		dataR2I: out[2],
		ctrlI2R: out[3],
		ctrlR2I: out[4],
	}
}

// Ratchet выводит следующее поколение, подмешав свежий общий секрет.
//
// Без подмешивания это была бы просто цепочка KDF: она спасает от
// исчерпания nonce, но не даёт прямой секретности — вскрыв текущий
// цепочный ключ, можно было бы досчитать все будущие. Свежий DH на
// эфемерных ключах разрывает эту связь: скомпрометированное поколение
// не раскрывает следующие.
func Ratchet(chainKey [32]byte, shared [32]byte, index uint8) Epoch {
	mixed := hkdf(chainKey, shared[:], 1)
	return DeriveEpoch(mixed[0], index)
}

// DataKeys возвращает ключи дата-плейна для своей стороны.
func (e Epoch) DataKeys(initiator bool) (send, recv [32]byte) {
	if initiator {
		return e.dataI2R, e.dataR2I
	}
	return e.dataR2I, e.dataI2R
}

// ControlKeys возвращает ключи управляющего канала для своей стороны.
func (e Epoch) ControlKeys(initiator bool) (send, recv [32]byte) {
	if initiator {
		return e.ctrlI2R, e.ctrlR2I
	}
	return e.ctrlR2I, e.ctrlI2R
}

// NextIndex возвращает номер следующего поколения.
func (e Epoch) NextIndex() uint8 { return (e.Index + 1) % MaxEpochs }

// RekeyExchange — половина обмена эфемерными ключами при ротации.
type RekeyExchange struct {
	priv PrivateKey
	// Public отправляется другой стороне открытым текстом:
	// сам по себе эфемерный публичный ключ секретом не является.
	Public PublicKey
}

// NewRekeyExchange создаёт свежую эфемерную пару для ротации.
func NewRekeyExchange() (*RekeyExchange, error) {
	priv, pub, err := GenerateKey()
	if err != nil {
		return nil, fmt.Errorf("noise: эфемерная пара для ротации: %w", err)
	}
	return &RekeyExchange{priv: priv, Public: pub}, nil
}

// Shared вычисляет общий секрет с эфемерным ключом другой стороны.
func (r *RekeyExchange) Shared(peer PublicKey) ([32]byte, error) {
	return dh(r.priv, peer)
}
