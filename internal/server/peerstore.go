package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

// peerStore хранит пиров, добавленных на работающем сервере.
//
// Файл живёт отдельно от конфигурации намеренно: конфиг правит человек и
// держит в системе конфигурации, а это изменяемое состояние демона —
// ему место в /var/lib. Смешивать их значило бы, что программа переписывает
// файл, который в любой момент может поменять администратор.
type peerStore struct {
	path string
	mu   sync.Mutex
}

// storeFile — формат файла хранилища. Обёртка вокруг списка оставляет
// место для будущих полей, не ломая разбор.
type storeFile struct {
	Peers []PeerConfig `json:"peers"`
}

func newPeerStore(path string) *peerStore {
	return &peerStore{path: path}
}

// load читает хранилище. Отсутствующий файл — не ошибка: так выглядит
// первый запуск, когда динамических пиров ещё нет.
func (s *peerStore) load() ([]PeerConfig, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	data, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("server: чтение хранилища пиров %s: %w", s.path, err)
	}

	var file storeFile
	if err := json.Unmarshal(data, &file); err != nil {
		return nil, fmt.Errorf("server: разбор хранилища пиров %s: %w", s.path, err)
	}
	return file.Peers, nil
}

// save перезаписывает хранилище целиком.
//
// Запись идёт во временный файл рядом с целевым и завершается rename:
// на одной файловой системе он атомарен, поэтому оборванная на середине
// запись не оставит после себя обрезанный список пиров.
func (s *peerStore) save(peers []PeerConfig) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if peers == nil {
		peers = []PeerConfig{}
	}
	data, err := json.MarshalIndent(storeFile{Peers: peers}, "", "  ")
	if err != nil {
		return fmt.Errorf("server: кодирование хранилища пиров: %w", err)
	}
	data = append(data, '\n')

	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("server: создание каталога %s: %w", dir, err)
	}

	tmp, err := os.CreateTemp(dir, filepath.Base(s.path)+".*")
	if err != nil {
		return fmt.Errorf("server: временный файл хранилища: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // не сработает при успешном rename

	if err := writeAndSync(tmp, data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("server: закрытие временного файла: %w", err)
	}
	// Файл содержит только публичные ключи, но список пиров — не то,
	// что стоит отдавать на чтение всей системе.
	if err := os.Chmod(tmpName, 0o600); err != nil {
		return fmt.Errorf("server: права на хранилище: %w", err)
	}
	if err := os.Rename(tmpName, s.path); err != nil {
		return fmt.Errorf("server: замена хранилища пиров: %w", err)
	}
	return nil
}

func writeAndSync(f *os.File, data []byte) error {
	if _, err := f.Write(data); err != nil {
		return fmt.Errorf("server: запись хранилища пиров: %w", err)
	}
	// Без fsync rename может обогнать данные и оставить пустой файл
	// после внезапного выключения.
	if err := f.Sync(); err != nil {
		return fmt.Errorf("server: сброс хранилища на диск: %w", err)
	}
	return nil
}
