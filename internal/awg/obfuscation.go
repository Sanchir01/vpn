package awg

import (
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
)

// Размеры сообщений WireGuard (device/noise-protocol.go в amneziawg-go).
const (
	messageInitiationSize  = 148
	messageResponseSize    = 92
	messageCookieReplySize = 64
	// Пакет данных: заголовок 16 байт + тег 16 байт + открытый текст, выровненный по 16.
	messageTransportSize = 32
	paddingMultiple      = 16
)

// HeaderRange — magic-заголовок AWG 2.0: в каждый пакет пишется случайное значение из [Min, Max],
// поэтому у пакетов нет постоянных байтов, по которым DPI мог бы их узнать.
type HeaderRange struct {
	Min uint32 `json:"min"`
	Max uint32 `json:"max"`
}

// String — формат awg-quick и UAPI.
func (h HeaderRange) String() string { return fmt.Sprintf("%d-%d", h.Min, h.Max) }

// Obfuscation — параметры маскировки AmneziaWG 2.0.
//
//   - Jc/Jmin/Jmax — сколько "мусорных" UDP-пакетов и какого размера слать перед handshake.
//     Нужны только отправителю (обычно клиенту), совпадать не обязаны.
//   - S1..S4 — случайный префикс handshake init/response, cookie reply и каждого пакета данных.
//     ДОЛЖНЫ совпадать на сервере и клиенте.
//   - H1..H4 — непересекающиеся диапазоны "magic"-заголовков типов сообщений (в WireGuard это
//     1,2,3,4, по ним DPI и ловит протокол). ДОЛЖНЫ совпадать на сервере и клиенте.
//   - I1 — пакет-"подпись" в формате тегов amneziawg-go, который отправитель шлёт перед мусором
//     и handshake, чтобы начало потока походило на другой протокол. Нужен только отправителю,
//     поэтому в личности сервера не хранится: его задаёт AWG_I1.
//
// Клиенты AmneziaWG 1.x такие конфиги не понимают.
type Obfuscation struct {
	Jc   int         `json:"jc"`
	Jmin int         `json:"jmin"`
	Jmax int         `json:"jmax"`
	S1   int         `json:"s1"`
	S2   int         `json:"s2"`
	S3   int         `json:"s3"`
	S4   int         `json:"s4"`
	H1   HeaderRange `json:"h1"`
	H2   HeaderRange `json:"h2"`
	H3   HeaderRange `json:"h3"`
	H4   HeaderRange `json:"h4"`
	I1   string      `json:"i1,omitempty"`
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
	for {
		for _, s := range []*int{&o.S1, &o.S2, &o.S3} {
			if *s, err = randInt(15, 150); err != nil {
				return o, err
			}
		}
		// S4 добавляется к каждому пакету данных: не больше 20, чтобы при MTU 1420 пакет по IPv4 влез в 1500.
		if o.S4, err = randInt(8, 20); err != nil {
			return o, err
		}
		if o.sizesDistinct() {
			break
		}
	}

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
	return o, o.Validate()
}

// sizesDistinct: тип входящего пакета amneziawg-go узнаёт по размеру и заголовку из диапазона.
// Если размер handshake-сообщения совпадёт с размером другого сообщения или пакета данных
// (S4+32+16k), часть таких пакетов случайно попадёт в диапазон заголовка, их примут не за тот
// тип и отбросят.
func (o Obfuscation) sizesDistinct() bool {
	hs := []int{messageInitiationSize + o.S1, messageResponseSize + o.S2, messageCookieReplySize + o.S3}
	for i, size := range hs {
		if slices.Contains(hs[i+1:], size) {
			return false
		}
		if d := size - messageTransportSize - o.S4; d >= 0 && d%paddingMultiple == 0 {
			return false
		}
	}
	return true
}

// Validate проверяет ограничения, которые amneziawg-go отклонит при настройке, и размеры,
// при которых он путает типы пакетов.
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
	if o.S1 < 0 || o.S2 < 0 || o.S3 < 0 || o.S4 < 0 {
		errs = append(errs, "s1..s4 must be >= 0")
	}
	if !o.sizesDistinct() {
		errs = append(errs, "s1+148, s2+92, s3+64 must differ from each other and from s4+32+16k")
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
	s := fmt.Sprintf("jc=%d\njmin=%d\njmax=%d\ns1=%d\ns2=%d\ns3=%d\ns4=%d\nh1=%s\nh2=%s\nh3=%s\nh4=%s\n",
		o.Jc, o.Jmin, o.Jmax, o.S1, o.S2, o.S3, o.S4, o.H1, o.H2, o.H3, o.H4)
	if o.I1 != "" {
		s += "i1=" + o.I1 + "\n"
	}
	return s
}

func randInt(minV, maxV int64) (int, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(maxV-minV+1))
	if err != nil {
		return 0, fmt.Errorf("random: %w", err)
	}
	return int(n.Int64() + minV), nil
}
