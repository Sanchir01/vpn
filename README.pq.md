# Строгий VLESS + REALITY PQ-профиль (`fp=pq`)

Этот каталог содержит локальные форки `third_party/xray-core` и
`third_party/reality` для строгого TLS 1.3 профиля:

- группа `X25519MLKEM768` (`0x11ec`) — X25519 + ML-KEM-768;
- cipher suite `TLS_AES_256_GCM_SHA384` (`0x1302`), то есть HKDF-SHA-384;
- только `fp=pq` в выдаваемых `vless://`-ссылках.

REALITY-аутентификация при этом **остаётся классической** (X25519 +
HKDF-SHA-256 + AES-GCM). Это не post-quantum аутентификация. AWG не изменён.

## Сборка

Windows:

```powershell
task install-xray-pq-strict
# или:
go build -trimpath -ldflags "-s -w" -o .\bin\xray-pq-strict.exe github.com/xtls/xray-core/main
```

Linux/macOS:

```bash
task install-xray-pq-strict
# или:
go build -trimpath -ldflags "-s -w" -o ./bin/xray-pq-strict github.com/xtls/xray-core/main
```

Сборка использует `replace` из корневого `go.mod` и **не перезаписывает**
`bin/xray.exe` или прежний `bin/xray-pq.exe`. Старая цель `task install-xray`
оставлена только как deprecated-алиас на `install-xray-pq-strict`; из этого
модуля stock-бинарник не собирается, потому что `go.mod` глобально заменяет
`xray-core` на локальный форк.

Для локального запуска сервера укажите в `.env`:

```dotenv
XRAY_BIN=./bin/xray-pq-strict   # Windows: .exe подставляется Go по PATHEXT
XRAY_FINGERPRINT=pq
```

Другие значения `XRAY_FINGERPRINT` отклоняются: strict-сервер не принимает
не-PQ клиентов, и ссылка с `fp=chrome` заведомо не подключится.

## Миграция и внешний `XRAY_BIN`

Это намеренно ломающее изменение:

- старые конфиги с `XRAY_FINGERPRINT=chrome` (или другим не-`pq` значением)
  теперь не проходят валидацию конфига;
- уже выданные `vless://`-ссылки с `fp=chrome` не подключатся к strict-профилю;
  после переключения на `pq` ссылки нужно **перевыпустить**;
- `XRAY_BIN` можно переопределить только на strict-форк, собранный из этого
  репозитория (`./bin/xray-pq-strict` или `/app/xray-pq-strict` в Docker).
  Stock `bin/xray.exe`, release-бинарник или сторонний Xray не содержат
  серверную strict-политику и профиль `fp=pq`; использовать их нельзя;
- Docker-образ собирает `/out/xray-pq-strict` из локальных `replace`-форков;
  внешний/ручной Xray должен быть собран так же.

REALITY-аутентификация при этом остаётся классической, а не post-quantum.
Реальная camouflage-цель неизвестна и не проверялась: если она не выбирает
`0x1302` + `0x11ec`, strict-сервер закрывает соединение (fail-closed), что может
означать недоступность сервиса.

Docker-образ собирает `/out/xray-pq-strict` из этих же локальных replace-форков;
`docker-compose.yaml` задаёт `XRAY_BIN=/app/xray-pq-strict`.

## Целостность локальных форков

База: `github.com/xtls/xray-core v1.260327.0` и
`github.com/xtls/reality v0.0.0-20260322125925-9234c772ba8f` из Go module cache.
`go.mod`/`go.sum` обоих форков побайтово совпадают с cache (SHA-256:
xray-core `59B6BCC5…` / `73B6160A…`, reality `8EA9EA51…` / `DF505CD2…`).

Изменены/добавлены только:

| Файл | SHA-256 |
|---|---|
| `third_party/xray-core/transport/internet/tls/tls.go` | `E0084365CA7F8D60272CD5C494C20CCE2883BC81DA31A7573FD257866764B954` |
| `third_party/xray-core/transport/internet/reality/reality.go` | `C63E22757A4F88AF9E4D45D20B531D0297EE7D67E9F12984219476FF7C16A8B9` |
| `third_party/xray-core/transport/internet/reality/pq_fingerprint.go` | `A5731E59581047D8B502885B342F9758CEBE2F06CC109CFDDF6B535993247C98` |
| `third_party/xray-core/transport/internet/reality/pq_fingerprint_test.go` | `DF2591C60FF3AD3CA65B55149A00630DA2868836FA5D1F0E704313A1A534ECCF` |
| `third_party/reality/pq_policy.go` | `94A735EF85EF141E9DC541EAF63E00313385B30F9B6479A98078AE67706E8D67` |
| `third_party/reality/pq_policy_test.go` | `BFCD1BC2704E10240B47F5EABCCC8C8649E631DBA07E7B95D64DFFCE530DFF67` |
| `third_party/reality/handshake_server_tls13.go` | `99048176FB2B0FD93D9E383F210ABA2B3753B87DF5F309CC8B8DD5BD99421FF7` |
| `third_party/reality/tls.go` | `D9BE22D680BF56012274A35A39E5A94E69AC50BD2CBEFA6BDFA6093F7F084327` |

Проверка diff: сравнить хэши каждого файла форка с соответствующим файлом в
`$GOMODCACHE/github.com/xtls/...`; ожидаются отличия только в таблице выше.
Это проверка целостности копии, а не независимая supply-chain гарантия.

Провенанс сборки: отдельной метки в `xray version` нет. Используйте
`go version -m bin/xray-pq-strict.exe` — в выводе должны быть оба локальных
`replace` (`xtls/xray-core => ./third_party/xray-core` и
`xtls/reality => ./third_party/reality`).

## Тест

```powershell
task test-pq
# или, после сборки:
$env:PQ_REQUIRE_BINARY = "1"
go test -v -count=1 -run TestPQRealityLoopback ./internal/pqtest
```

`task test-pq` всегда пересобирает strict-бинарник и запускает только локальный
loopback-тест. Все сокеты — `127.0.0.1`; системный прокси, маршруты, DNS и
внешние цели не используются. Артефакты теста (эфемерные ключи и логи) лежат в
`%LOCALAPPDATA%\Temp\opencode\pq-loopback-test`.

`PQ_REQUIRE_BINARY=1` делает отсутствие `bin/xray-pq-strict(.exe)` ошибкой, а не
тихим skip.

## Ограничения

- `fp=pq` — **не браузерный** отпечаток: он заметно отличается от Chrome и
  ухудшает маскировку REALITY.
- Stock Chrome/другие браузерные клиенты strict-сервером отклоняются.
- Клиент должен быть собран из этого форка; обычный `bin/xray.exe` не подойдёт.
- REALITY миррорит ServerHello выбранной target-цели. Цель должна поддерживать
  и выбирать `0x1302` + `0x11ec`; иначе соединение закрывается (fail-closed).
  Проверка реальной внешней target-цели и production-развёртывания не выполнялась.
- REALITY-аутентификация остаётся классической; AWG не изменён.
- Не запускайте `go test ./...` без необходимости: Postgres-тесты **пропускаются**,
  если `TEST_POSTGRES_DSN` не задан. Не задавайте этот DSN на реальной БД:
  `internal/storage/pg` выполняет `DROP SCHEMA public CASCADE` и удалит данные.
  Для интеграционных тестов используйте только одноразовую БД.
  Docker/Task в этой среде не проверялись.
