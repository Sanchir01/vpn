
# Постквантовое гибридное шифрование (ветка `post-quantum`)

В AmneziaWG-часть VPN добавлен гибридный обмен ключами **X25519 + ML-KEM-768**. Он выводит
`PresharedKey` каждого AWG-пира через **HKDF-SHA-384**. Ключ защищён **ChaCha20-Poly1305**
или **AES-256-GCM** (шифр выбирает клиент).

## Зачем это нужно

Рукопожатие WireGuard/AmneziaWG использует Curve25519. Противник может записывать трафик
сегодня и расшифровать его, когда появится квантовый компьютер («harvest now, decrypt later»).
WireGuard подмешивает `PresharedKey` в Noise-рукопожатие. Если PSK получен из обмена с
ML-KEM-768, записанный трафик не расшифровать, даже сломав Curve25519.

Гибрид надёжен, пока стоек **хотя бы один** из компонентов:
- X25519 защищает, если ML-KEM окажется уязвим (он новый).
- ML-KEM защищает от квантового противника.

До этой ветки сервер выдавал случайный PSK и отправлял его в `.conf` по API. Теперь PSK
выводится из обмена и **по сети не передаётся**.

## Протокол (`internal/pq`)

```
клиент: eph ← X25519.Generate; ssX = X25519(eph, srvX); (ssPQ, ct) = ML-KEM-768.Encaps(srvKEM)
клиент → сервер:  eph.Public, ct, cipher
сервер: ssX = X25519(srvX, eph.Public); ssPQ = ML-KEM-768.Decaps(ct)
оба:    prk     = HKDF-Extract(SHA-384, salt = "vpn-pq/v1 hybrid X25519+ML-KEM-768", ikm = ssPQ ‖ ssX)
        psk     = HKDF-Expand(prk, "vpn-pq/v1 psk"     ‖ transcript, 32)
        confirm = HKDF-Expand(prk, "vpn-pq/v1 confirm" ‖ transcript, 32)
сервер → клиент:  AEAD_cipher(confirm, "vpn-pq/v1 server confirm", aad = transcript)
```

- `transcript` — SHA-384 от всех публичных значений обмена, шифра и контекста (`user:<uuid>`).
  Каждое поле идёт с префиксом длины. Подмена любого поля даёт другие ключи.
- Подтверждение сервера (AEAD) показывает клиенту, что у сервера тот же ключ. Клиент ставит
  PSK только после проверки. Повреждённый шифртекст ML-KEM ошибки не вызывает (implicit rejection),
  но подтверждение не сойдётся.
- Контекст привязывает ключи к пользователю: обмен одного пользователя нельзя переиграть на другого.
- Всё взято из стандартной библиотеки Go 1.26 (`crypto/mlkem`, `crypto/ecdh`, `crypto/hkdf`)
  и `x/crypto/chacha20poly1305`. Своей криптографии нет.
- Постоянный ключ сервера (приватный X25519 + seed ML-KEM) создаётся при первом запуске,
  лежит в таблице `server_pq_identity` и больше не меняется. Отпечаток ключа пишется в лог при старте.

## Что изменено

| Файл | Что |
|---|---|
| `internal/pq/` | Новый пакет: гибридный KEM, KDF, AEAD, тесты |
| `migrations/pg/00006_pq.sql` | Таблица `server_pq_identity`, колонки `peers.pq_cipher`, `peers.pq_at` |
| `internal/storage/pg/pq.go`, `users.go` | Хранение ключа сервера; `SetPQ`; чтение PQ-полей пира |
| `internal/feature/user/pq.go` | `PQServerKey`, `PQEnroll` (обмен, запись в БД и туннель) |
| `internal/feature/user/{model,service}.go` | Поля `PQCipher`/`PQAt`; `.conf` без PSK у PQ-пира |
| `internal/awg/clientconf.go` | `PSKFromPQ`: вместо PSK в `.conf` строка-подсказка |
| `internal/httpserver/server.go` | Два эндпоинта и поля `pq`, `pq_cipher`, `pq_at` в `awg` |
| `internal/config/config.go`, `cmd/main/main.go` | `PQ_ENABLED` (по умолчанию `true`) и подключение ключа |
| `cmd/pqclient/` | Клиентская утилита обмена |

Тесты есть для всех слоёв: `internal/pq`, `internal/feature/user/pq_test.go`,
`internal/httpserver/server_test.go` (`TestPQAPI`), `internal/storage/pg/pq_test.go`, `cmd/pqclient`.

## API

Оба эндпоинта требуют `Authorization: Bearer <HTTP_TOKEN>`.

- `GET /api/v1/pq/server-key` возвращает публичный ключ сервера
  (`x25519`, `mlkem768` в base64, `ciphers`, `fingerprint`).
- `POST /api/v1/users/{id}/pq` принимает
  `{"cipher": "aes-256-gcm", "client_x25519": "<b64>", "mlkem_ciphertext": "<b64>"}` и возвращает
  `{"cipher": "...", "confirmation": "<b64>"}`. Сервер сохраняет PSK и сразу применяет его в туннеле.
  Повторный вызов ротирует PSK.
- В `GET /api/v1/users/{id}` у `awg` появились `pq`, `pq_cipher`, `pq_at`.
- После обмена `GET /api/v1/users/{id}/awg` отдаёт `.conf` **без** `PresharedKey`
  (вместо него строка `# PresharedKey = ...`).
- При `PQ_ENABLED=false` оба эндпоинта отвечают 404.

## Как пользоваться

```bash
# 1. Создать пользователя
curl -H "Authorization: Bearer $HTTP_TOKEN" -X POST localhost:8080/api/v1/users \
     -d '{"name":"laptop","protocols":["awg"]}'

# 2. Отпечаток ключа сервера: в логе при старте
#    ("постквантовый ключ сервера", fingerprint=...) или в ответе /api/v1/pq/server-key.
#    Сверяйте его по доверенному каналу.

# 3. Обмен + готовый .conf с PSK из обмена
go run ./cmd/pqclient -api https://vpn.example.com -user <uuid> \
   -fingerprint <hex> -cipher chacha20-poly1305 -out laptop.conf
#    токен берётся из переменной HTTP_TOKEN; файл пишется с правами 0600
```

Утилита сама считает отпечаток из полученного ключа и отказывается работать при несовпадении.
Без `-fingerprint` она требует явного `-trust-on-first-use`.

## Проверки

```bash
go vet ./... && GOOS=linux go vet ./...
go test -race ./...
TEST_POSTGRES_DSN='postgres://postgres:postgres@localhost:5435/vpn_test?sslmode=disable' go test ./internal/storage/pg   # стирает схему public!
```

- Вывод ключей проверен независимым вектором: `TestDeriveKnownAnswer` сверяет результат с
  HKDF-SHA-384, посчитанным на Python (`hmac` + `hashlib`).
- Сквозной прогон: реальный сервер + Postgres + `pqclient`. PSK в БД сервера и в `.conf` клиента совпали.
  Отпечаток ключа сервера не изменился после перезапуска.

## Ограничения

- **Защищена конфиденциальность трафика**, но не аутентификация против квантового противника:
  рукопожатие AWG по-прежнему подписано Curve25519. Это защита от «записать сейчас, расшифровать потом»,
  а не полная постквантовая замена всего протокола.
- **Нет forward secrecy относительно долговременного ключа сервера.** Клиент шифрует к статическому
  ML-KEM-ключу сервера. Утечка `server_pq_identity` вместе с записью обмена раскроет PSK этого обмена.
  Ротация PSK (повторный `pqclient`) ограничивает ущерб. Секрет хранится в БД открытым текстом,
  как остальные ключи проекта.
- Аутентичность клиента в обмене обеспечивает Bearer-токен. Запускайте API только по HTTPS
  (в проекте это Caddy) и сверяйте отпечаток ключа сервера.
- После обмена или ротации действующая сессия клиента без нового PSK оборвётся при ближайшем
  рукопожатии. Загрузите новый `.conf` на клиенте.
- **VLESS/REALITY не затронут.** Постквантовое шифрование VLESS делается средствами самого Xray
  (`vlessenc` с ML-KEM-768) и в эту ветку не входит.
