package user

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/Sanchir01/vpn/internal/awg"
	"github.com/Sanchir01/vpn/internal/pq"
)

// ErrPQDisabled — постквантовый обмен выключен (PQ_ENABLED=false).
var ErrPQDisabled = errors.New("post-quantum key exchange is disabled")

// PQEnrollInput — сообщение клиента в гибридном обмене X25519 + ML-KEM-768.
type PQEnrollInput struct {
	Cipher          string // chacha20-poly1305 (по умолчанию) или aes-256-gcm
	ClientX25519    []byte
	MLKEMCiphertext []byte
}

// PQEnrollResult — ответ сервера. PSK наружу не отдаётся: клиент выводит тот же ключ сам.
type PQEnrollResult struct {
	Cipher       pq.Cipher
	Confirmation []byte
}

// pqInfo привязывает выведенные ключи к пользователю: тот же обмен нельзя
// «переиграть» на другого пользователя.
func pqInfo(id uuid.UUID) []byte { return []byte("user:" + id.String()) }

// PQServerKey возвращает долговременный публичный ключ сервера для гибридного обмена.
func (s *Service) PQServerKey() (pq.PublicKey, error) {
	if s.d.PQ == nil {
		return pq.PublicKey{}, ErrPQDisabled
	}
	return s.d.PQ.Public(), nil
}

// PQEnroll выполняет серверную часть гибридного обмена и заменяет PresharedKey
// AWG-пира на полученный из него ключ. Ключ сохраняется в БД и сразу применяется
// в туннеле; повторный вызов выполняет перевыпуск (ротацию) PSK.
//
// После вызова .conf пользователя не содержит PresharedKey (его знают только обе стороны
// обмена), а действующая сессия клиента без нового ключа оборвётся при ближайшем рукопожатии.
func (s *Service) PQEnroll(ctx context.Context, id uuid.UUID, in PQEnrollInput) (PQEnrollResult, error) {
	if s.d.PQ == nil {
		return PQEnrollResult{}, ErrPQDisabled
	}
	cipher, err := pq.ParseCipher(in.Cipher)
	if err != nil {
		return PQEnrollResult{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	u, err := s.d.Repo.Get(ctx, id)
	if err != nil {
		return PQEnrollResult{}, err
	}
	if u.AWG == nil {
		return PQEnrollResult{}, fmt.Errorf("%w: awg", ErrNoProtocol)
	}

	keys, confirmation, err := s.d.PQ.Respond(pq.Request{
		Cipher:          cipher,
		ClientX25519:    in.ClientX25519,
		MLKEMCiphertext: in.MLKEMCiphertext,
	}, pqInfo(id))
	if err != nil {
		if errors.Is(err, pq.ErrInvalid) {
			return PQEnrollResult{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
		}
		return PQEnrollResult{}, err
	}

	psk := awg.Key(keys.PSK)
	at := time.Now().UTC()
	if err := s.d.Repo.SetPQ(ctx, id, psk, string(cipher), at); err != nil {
		return PQEnrollResult{}, err
	}
	u.AWG.PresharedKey, u.AWG.PQCipher, u.AWG.PQAt = psk, string(cipher), at
	if u.Enabled {
		if err := s.d.Tunnel.AddPeer(u.AWG.spec()); err != nil {
			return PQEnrollResult{}, err
		}
	}
	s.d.Log.Info("PSK пира обновлён из постквантового обмена", "user", id, "cipher", cipher)
	return PQEnrollResult{Cipher: cipher, Confirmation: confirmation}, nil
}
