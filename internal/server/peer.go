package server

import (
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/siorlamerz/lvpn/noise"
	"github.com/siorlamerz/lvpn/proto"
)

// peer - подключённый клиент: адрес в туннеле, QUIC-соединение и ключи сессии.
type peer struct {
	name    string
	key     noise.PublicKey
	vip     netip.Addr
	conn    *quic.Conn
	stream  *quic.Stream
	keys    *noise.Keyring
	control *proto.ControlChannel

	// pinned означает, что адрес закреплён в конфиге и не возвращается в пул.
	pinned bool
	// role определяет, вправе ли пир управлять списком доступа по туннелю.
	role Role

	// chainKey и epoch трогает только горутина управляющего потока пира.
	chainKey [32]byte
	epoch    uint8

	lastSeen  atomic.Int64 // unix-наносекунды последнего принятого кадра
	lastRekey atomic.Int64 // unix-наносекунды последней смены ключей
	// oversized считает пакеты, не влезшие в датаграмму. Растёт, когда MTU
	// сервера выше того, что держит путь до этого пира.
	oversized atomic.Uint64
	rxBytes   atomic.Uint64
	txBytes   atomic.Uint64
	rxDrops   atomic.Uint64
	// reported - сколько байт уже учтено в квоте, чтобы прибавлять
	// только прирост, а не весь объём сессии заново.
	reported atomic.Uint64
}

// usageDelta возвращает прирост трафика с прошлого учёта.
func (p *peer) usageDelta() uint64 {
	total := p.rxBytes.Load() + p.txBytes.Load()
	previous := p.reported.Swap(total)
	if total < previous {
		return 0
	}
	return total - previous
}

// send шифрует пакет и отправляет его QUIC-датаграммой.
// scratch - буфер вызывающей горутины: дата-плейн так обходится без
// аллокации на каждый пакет, но требует, чтобы у каждой отправляющей
// горутины был свой буфер.
func (p *peer) send(scratch []byte, kind byte, packet []byte) error {
	frame, err := p.keys.Seal(scratch[:0], kind, packet)
	if err != nil {
		return err
	}
	if err := p.conn.SendDatagram(frame); err != nil {
		return err
	}
	p.txBytes.Add(uint64(len(packet)))
	return nil
}

func (p *peer) touch() {
	p.lastSeen.Store(time.Now().UnixNano())
}

// staleKeys сообщает, что пир слишком долго не обновлял ключи.
// Ротацию инициирует клиент, поэтому сервер только следит за сроком:
// молчание означает либо сломанного клиента, либо чужую попытку тянуть
// одно поколение ключей как можно дольше.
func (p *peer) staleKeys() bool {
	last := p.lastRekey.Load()
	if last == 0 {
		return false
	}
	return time.Since(time.Unix(0, last)) > noise.RejectAfterTime
}

func (p *peer) idle() time.Duration {
	last := p.lastSeen.Load()
	if last == 0 {
		return 0
	}
	return time.Since(time.Unix(0, last))
}
