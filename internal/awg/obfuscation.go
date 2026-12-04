package awg

import (
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

// Размеры handshake-сообщений WireGuard (device/noise-protocol.go в amneziawg-go).
const (
	messageInitiationSize = 148
	messageResponseSize   = 92
)

// Obfuscation — параметры маскировки AmneziaWG.
//
//   - Jc/Jmin/Jmax — сколько "мусорных" UDP-пакетов и какого размера слать перед handshake.
//     Нужны только отправителю (обычно клиенту), совпадать не обязаны.
//   - S1/S2 — случайный паддинг handshake init/response. ДОЛЖНЫ совпадать на сервере и клиенте.
//   - H1..H4 — подменённые "magic"-заголовки типов сообщений (в WireGuard это 1,2,3,4,
//     по ним DPI и ловит протокол). ДОЛЖНЫ совпадать на сервере и клиенте.
//
// S3/S4 и диапазоны в H* есть только в AWG 2.0; мы их не используем, чтобы конфиги
// работали и в клиентах AmneziaWG 1.x.
type Obfuscation struct {
	Jc   int    `json:"jc"`
	Jmin int    `json:"jmin"`
	Jmax int    `json:"jmax"`
	S1   int    `json:"s1"`
	S2   int    `json:"s2"`
	H1   uint32 `json:"h1"`
	H2   uint32 `json:"h2"`
	H3   uint32 `json:"h3"`
	H4   uint32 `json:"h4"`
}

// GenerateObfuscation подбирает случайные, но валидные параметры
// (диапазоны — как у генератора в приложении Amnezia).
func GenerateObfuscation() (Obfuscation, error) {
	var o Obfuscation
	var err error
	if o.Jc, err = randInt(4, 12); err != nil {
		return o, err
	}
	o.Jmin = 8
	o.Jmax = 80
	if o.S1, err = randInt(15, 150); err != nil {
		return o, err
	}
	for {
		if o.S2, err = randInt(15, 150); err != nil {
			return o, err
		}
		if messageInitiationSize+o.S1 != messageResponseSize+o.S2 {
			break
		}
	}

	seen := map[uint32]bool{}
	hs := []*uint32{&o.H1, &o.H2, &o.H3, &o.H4}
	for _, h := range hs {
		for {
			// >4, чтобы не совпасть со стандартными типами WireGuard.
			v, err := randInt(5, 1<<31-1)
			if err != nil {
				return o, err
			}
			if !seen[uint32(v)] {
				seen[uint32(v)] = true
				*h = uint32(v)
				break
			}
		}
	}
	return o, o.Validate()
}

// Validate проверяет ограничения, которые amneziawg-go отклонит при настройке.
func (o Obfuscation) Validate() error {
	var errs []string
	if o.Jc < 0 || o.Jc > 128 {
		errs = append(errs, "jc must be in [0,128]")
	}
	if o.Jmin < 0 || o.Jmax < 0 || o.Jmin > o.Jmax {
		errs = append(errs, "jmin must be <= jmax")
	}
	if o.Jmax >= 1280 {
		errs = append(errs, "jmax must be < 1280 to avoid fragmentation")
	}
	if o.S1 < 0 || o.S2 < 0 {
		errs = append(errs, "s1/s2 must be >= 0")
	}
	if messageInitiationSize+o.S1 == messageResponseSize+o.S2 {
		errs = append(errs, "s1+148 must not equal s2+92")
	}
	hs := []uint32{o.H1, o.H2, o.H3, o.H4}
	for i := range hs {
		for j := i + 1; j < len(hs); j++ {
			if hs[i] == hs[j] {
				errs = append(errs, "h1..h4 must be distinct")
			}
		}
	}
	if len(errs) > 0 {
		return errors.New("invalid obfuscation: " + strings.Join(errs, "; "))
	}
	return nil
}

// uapi возвращает строки для IpcSet устройства.
func (o Obfuscation) uapi() string {
	return fmt.Sprintf("jc=%d\njmin=%d\njmax=%d\ns1=%d\ns2=%d\nh1=%d\nh2=%d\nh3=%d\nh4=%d\n",
		o.Jc, o.Jmin, o.Jmax, o.S1, o.S2, o.H1, o.H2, o.H3, o.H4)
}

func randInt(minV, maxV int64) (int, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(maxV-minV+1))
	if err != nil {
		return 0, fmt.Errorf("random: %w", err)
	}
	return int(n.Int64() + minV), nil
}
