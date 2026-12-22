package awg

import (
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
)

// Параметры AWG 3, которые нужны только отправителю: совпадать на сервере и клиенте не обязаны,
// поэтому в личности сервера не хранятся и меняются без перевыдачи конфигов.
// Значения — как по умолчанию в AmneziaVPN: тайминги WireGuard размыты в диапазоны,
// чтобы по ним нельзя было узнать протокол.
const (
	contentPaddingAddition = "10-100" // случайный паддинг внутри зашифрованных пакетов данных
	rekeyAfterTime         = "100-120"
	rekeyTimeout           = "3-7"
	rejectAfterTime        = "150-180"
	keepaliveTimeout       = "5-15"
	maxHandshakeAttempts   = "15-20"
)

// headerProtectionNonceSize: при header protection первые 12 байт пакета (паддинг S) служат
// nonce, поэтому S1..S4 не меньше 12 (HeaderCipherNonceSize в amneziawg-go).
const headerProtectionNonceSize = 12

// HeaderRange — magic-заголовок: в каждый пакет пишется случайное значение из [Min, Max].
type HeaderRange struct {
	Min uint32 `json:"min"`
	Max uint32 `json:"max"`
}

// String — формат awg-quick и UAPI.
func (h HeaderRange) String() string { return fmt.Sprintf("%d-%d", h.Min, h.Max) }

// Obfuscation — параметры маскировки AmneziaWG 3.
//
//   - Jc/Jmin/Jmax — сколько "мусорных" UDP-пакетов и какого размера слать перед handshake.
//     Нужны только отправителю.
//   - S1..S4 — случайный префикс handshake init/response, cookie reply и пакетов данных.
//     ДОЛЖНЫ совпадать на сервере и клиенте. Мы держим их равными: со случайными хвостами
//     (RandomTrailers) размер пакета больше не говорит о его типе, и amneziawg-go узнаёт тип
//     только по заголовку на смещении S. При разных S он читал бы заголовок не там и путал типы.
//   - H1..H4 — непересекающиеся диапазоны "magic"-заголовков типов сообщений.
//     ДОЛЖНЫ совпадать на сервере и клиенте.
//   - HeaderProtectionKey — ключ шифрования заголовков (тип, индекс, счётчик), чтобы в них не
//     было предсказуемых байтов. ДОЛЖЕН совпадать на сервере и клиенте.
//   - I1 — пакет-"подпись" в формате тегов amneziawg-go, который отправитель шлёт перед мусором
//     и handshake. Нужен только отправителю, в личности сервера не хранится: его задаёт AWG_I1.
//
// RandomTrailers и DisableCookies всегда включены. Клиенты AmneziaWG 1.x и 2.x такие конфиги не понимают.
type Obfuscation struct {
	Jc                  int         `json:"jc"`
	Jmin                int         `json:"jmin"`
	Jmax                int         `json:"jmax"`
	S1                  int         `json:"s1"`
	S2                  int         `json:"s2"`
	S3                  int         `json:"s3"`
	S4                  int         `json:"s4"`
	H1                  HeaderRange `json:"h1"`
	H2                  HeaderRange `json:"h2"`
	H3                  HeaderRange `json:"h3"`
	H4                  HeaderRange `json:"h4"`
	HeaderProtectionKey Key         `json:"-"`
	I1                  string      `json:"i1,omitempty"`
}

// GenerateObfuscation подбирает случайные, но валидные параметры (без I1).
func GenerateObfuscation() (Obfuscation, error) {
	var o Obfuscation
	var err error
	if o.Jc, err = randInt(4, 12); err != nil {
		return o, err
	}
	o.Jmin = 8
	o.Jmax = 80
	// Не больше 20: S4 добавляется к каждому пакету данных, и при MTU 1420 пакет по IPv4 должен влезть в 1500.
	s, err := randInt(headerProtectionNonceSize, 20)
	if err != nil {
		return o, err
	}
	o.S1, o.S2, o.S3, o.S4 = s, s, s, s

	// Восемь разных чисел по возрастанию, разбитые на пары, дают четыре непересекающихся диапазона.
	vals := make([]uint32, 0, 8)
	for len(vals) < 8 {
		// >4, чтобы не совпасть со стандартными типами WireGuard.
		v, err := randInt(5, 1<<32-1)
		if err != nil {
			return o, err
		}
		if !slices.Contains(vals, uint32(v)) {
			vals = append(vals, uint32(v))
		}
	}
	slices.Sort(vals)
	o.H1, o.H2, o.H3, o.H4 = HeaderRange{vals[0], vals[1]}, HeaderRange{vals[2], vals[3]},
		HeaderRange{vals[4], vals[5]}, HeaderRange{vals[6], vals[7]}

	if o.HeaderProtectionKey, err = GeneratePresharedKey(); err != nil {
		return o, err
	}
	return o, o.Validate()
}

// Validate проверяет ограничения amneziawg-go и наши: равные S1..S4 и наличие ключа header protection.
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
	if o.S1 != o.S2 || o.S1 != o.S3 || o.S1 != o.S4 {
		errs = append(errs, "s1..s4 must be equal (random trailers)")
	}
	if o.S1 < headerProtectionNonceSize {
		errs = append(errs, "s1..s4 must be >= 12 (header protection)")
	}
	if o.HeaderProtectionKey == (Key{}) {
		errs = append(errs, "header protection key is required")
	}
	hs := []HeaderRange{o.H1, o.H2, o.H3, o.H4}
	for i, h := range hs {
		if h.Min <= 4 || h.Min > h.Max {
			errs = append(errs, "h1..h4 must be ranges with 4 < min <= max")
		}
		for _, other := range hs[i+1:] {
			if h.Min <= other.Max && other.Min <= h.Max {
				errs = append(errs, "h1..h4 must not overlap")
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
	var b strings.Builder
	fmt.Fprintf(&b, "jc=%d\njmin=%d\njmax=%d\ns1=%d\ns2=%d\ns3=%d\ns4=%d\nh1=%s\nh2=%s\nh3=%s\nh4=%s\n",
		o.Jc, o.Jmin, o.Jmax, o.S1, o.S2, o.S3, o.S4, o.H1, o.H2, o.H3, o.H4)
	if o.I1 != "" {
		fmt.Fprintf(&b, "i1=%s\n", o.I1)
	}
	fmt.Fprintf(&b, "header_protection_key=%s\nrandom_trailers=true\ndisable_cookies=true\n", o.HeaderProtectionKey.Hex())
	fmt.Fprintf(&b, "content_padding_addition=%s\nrekey_after_time=%s\nrekey_timeout=%s\n",
		contentPaddingAddition, rekeyAfterTime, rekeyTimeout)
	fmt.Fprintf(&b, "reject_after_time=%s\nkeepalive_timeout=%s\nmax_handshake_attempts=%s\n",
		rejectAfterTime, keepaliveTimeout, maxHandshakeAttempts)
	return b.String()
}

func randInt(minV, maxV int64) (int, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(maxV-minV+1))
	if err != nil {
		return 0, fmt.Errorf("random: %w", err)
	}
	return int(n.Int64() + minV), nil
}
