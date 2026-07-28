package adminapi

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/statamirov/lvpn/noise"
	"github.com/statamirov/lvpn/proto"
	"github.com/statamirov/lvpn/transport"
)

const dialTimeout = 15 * time.Second

// Local отправляет команду через локальный unix-сокет сервера.
func Local(socketPath string, req Request) (Response, error) {
	conn, err := net.DialTimeout("unix", socketPath, 5*time.Second)
	if err != nil {
		return Response{}, fmt.Errorf("adminapi: подключение к %s: %w (сервер запущен?)", socketPath, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))

	data, err := Encode(req)
	if err != nil {
		return Response{}, err
	}
	if _, err := conn.Write(append(data, '\n')); err != nil {
		return Response{}, fmt.Errorf("adminapi: отправка команды: %w", err)
	}

	reader := bufio.NewReader(conn)
	line, err := reader.ReadBytes('\n')
	if err != nil {
		return Response{}, fmt.Errorf("adminapi: чтение ответа: %w", err)
	}

	var resp Response
	if err := Decode(line, &resp); err != nil {
		return Response{}, err
	}
	return resp, nil
}

// RemoteConfig — параметры подключения к серверу по туннелю.
type RemoteConfig struct {
	Server     string
	ServerKey  noise.PublicKey
	PrivateKey noise.PrivateKey
	SNI        string
}

// Remote отправляет команду по управляющему каналу внутри туннеля.
//
// Полноценный клиент здесь не нужен: администратору не требуются ни TUN,
// ни маршруты — только рукопожатие и один управляющий обмен. Сервер выдаст
// виртуальный адрес как обычному пиру, но пользоваться им никто не станет.
func Remote(ctx context.Context, cfg RemoteConfig, req Request) (Response, error) {
	dialCtx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()

	conn, err := quic.DialAddr(dialCtx, cfg.Server, transport.ClientTLS(cfg.SNI), transport.QUICConfig())
	if err != nil {
		return Response{}, fmt.Errorf("adminapi: подключение к %s: %w", cfg.Server, err)
	}
	defer conn.CloseWithError(quic.ApplicationErrorCode(proto.CodeNoError), "")

	stream, err := conn.OpenStreamSync(dialCtx)
	if err != nil {
		return Response{}, fmt.Errorf("adminapi: управляющий поток: %w", err)
	}
	defer stream.Close()

	deadline, _ := dialCtx.Deadline()
	_ = stream.SetDeadline(deadline)

	control, err := handshake(stream, cfg)
	if err != nil {
		return Response{}, err
	}

	payload, err := Encode(req)
	if err != nil {
		return Response{}, err
	}
	if err := control.Send(noise.FrameAdminRequest, payload); err != nil {
		return Response{}, fmt.Errorf("adminapi: отправка команды: %w", err)
	}

	for {
		kind, data, err := control.Receive()
		if err != nil {
			return Response{}, fmt.Errorf("adminapi: чтение ответа: %w", err)
		}
		if kind != noise.FrameAdminResponse {
			// По этому же каналу ходит ротация ключей; чужие кадры пропускаем.
			continue
		}

		var resp Response
		if err := Decode(data, &resp); err != nil {
			return Response{}, err
		}
		return resp, nil
	}
}

// handshake проводит рукопожатие Noise и возвращает управляющий канал.
func handshake(stream *quic.Stream, cfg RemoteConfig) (*proto.ControlChannel, error) {
	initiator := noise.NewInitiator(cfg.PrivateKey, cfg.ServerKey, proto.Prologue)

	request, err := proto.EncodeJSON(proto.HandshakeRequest{
		Version:   proto.Version,
		Name:      "lvpn-ctl",
		Timestamp: time.Now().Unix(),
	})
	if err != nil {
		return nil, err
	}

	msg1, err := initiator.WriteMessage1(request)
	if err != nil {
		return nil, fmt.Errorf("adminapi: формирование рукопожатия: %w", err)
	}
	if err := proto.WriteFrame(stream, msg1); err != nil {
		return nil, err
	}

	msg2, err := proto.ReadFrame(stream)
	if err != nil {
		return nil, fmt.Errorf("adminapi: сервер отклонил подключение: %w", err)
	}

	payload, epoch, err := initiator.ReadMessage2(msg2)
	if err != nil {
		return nil, fmt.Errorf("adminapi: %w (не тот ключ сервера?)", err)
	}

	var resp proto.HandshakeResponse
	if err := proto.DecodeJSON(payload, &resp); err != nil {
		return nil, err
	}
	if resp.Version != proto.Version {
		return nil, fmt.Errorf("adminapi: сервер версии %d, мы версии %d", resp.Version, proto.Version)
	}

	send, recv := epoch.ControlKeys(true)
	session, err := noise.NewSession(send, recv, 0)
	if err != nil {
		return nil, err
	}
	return proto.NewControlChannel(stream, session), nil
}
