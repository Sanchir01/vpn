# VPN: VLESS + REALITY с гибридным пост-квантовым TLS (`fp=pq`)

Go-сервер управления VPN: пользователи и конфигурация хранятся в PostgreSQL, наружу
выдаются конфиги AmneziaWG и ссылки VLESS + REALITY + XTLS-Vision. Xray запускается
отдельным процессом и управляется через gRPC API.

В этой ветке добавлен **экспериментальный строгий PQ-профиль** для VLESS/REALITY:
клиентский отпечаток `fp=pq`, гибридный обмен ключами `X25519MLKEM768` (`0x11ec`,
X25519 + ML-KEM-768) и единственный cipher suite `TLS_AES_256_GCM_SHA384`
(`0x1302`, то есть TLS 1.3 key schedule на HKDF-SHA-384).

## Статус и границы

- Это **локальная исследовательская реализация**, а не production-релиз.
- Проверялся только локальный loopback-сценарий «тот же бинарник — клиент и сервер»
  на `127.0.0.1`. Реальный удалённый сервер, внешняя REALITY-цель, downgrade/fallback,
  интероперабельность с другими клиентами и production-развёртывание **не проверялись**.
- **Docker-развёртывание не тестировалось.** Dockerfile и compose обновлены, но факт
  успешной сборки/запуска контейнера в этом окружении не подтверждён.
- **Полной пост-квантовой аутентификации здесь нет.** REALITY-аутентификация остаётся
  классической (X25519 + HKDF-SHA-256 + AES-GCM). PQ-часть относится к TLS 1.3
  key exchange и выбору cipher suite.
- Независимый security-аудит не проводился. Не считается подтверждённой
  production-готовностью или гарантией стойкости.

Подробности реализации, хэши файлов форков и точные команды: [README.pq.md](README.pq.md).

## Что изменено

- `third_party/xray-core` — локальный форк Xray с профилем `fp=pq` и строгой
  проверкой ClientHello/ServerHello.
- `third_party/reality` — локальный форк REALITY с fail-closed политикой:
  принимаются только TLS 1.3, `0x1302` и `0x11ec`.
- Корневой `go.mod` содержит `replace` на оба форка, поэтому сборка Xray идёт
  только из `third_party`, а не из stock-модуля.
- `XRAY_FINGERPRINT=pq` — значение по умолчанию; другие значения отклоняются
  валидацией конфигурации.
- Добавлены локальный loopback-тест `internal/pqtest` и тесты конфигурации/ссылок.
- AWG-путь **не изменён**: пост-квантового гибридного рукопожатия в AmneziaWG нет.

## Требования

- **Go 1.26+** (`go.mod`: `go 1.26.0`; Docker build stage: `golang:1.26-alpine`).
- PostgreSQL для полноценного запуска сервера.
- [Task](https://taskfile.dev) — опционально, для команд из `Taskfile.yaml`.
- Linux для реального TUN/iptables-пути AWG; на Windows/macOS можно запускать
  API и Xray с `AWG_ENABLED=false`.
- Для strict-профиля нужен Xray, собранный из этого репозитория. Stock/release
  `xray` не содержит серверной политики и профиля `fp=pq`.

## Сборка

```powershell
# Windows: собрать strict Xray в ./bin/xray-pq-strict.exe
task install-xray-pq-strict

# Эквивалент без Task:
go build -trimpath -ldflags "-s -w" -o .\bin\xray-pq-strict.exe github.com/xtls/xray-core/main

# Собрать сервер
go build ./...
```

```bash
# Linux/macOS
task install-xray-pq-strict
# или:
go build -trimpath -ldflags "-s -w" -o ./bin/xray-pq-strict github.com/xtls/xray-core/main

go build ./...
```

`bin/` исключён из git: бинарники нужно собирать локально. Цель
`task install-xray` оставлена как deprecated-алиас на `install-xray-pq-strict`.

## Локальный запуск

1. Создайте `.env` из `.env.example` и задайте как минимум `HTTP_TOKEN` и
   `AWG_ENDPOINT`. Для запуска без TUN установите `AWG_ENABLED=false`.
2. Укажите strict-бинарник и профиль:

   ```dotenv
   XRAY_ENABLED=true
   XRAY_BIN=./bin/xray-pq-strict
   XRAY_FINGERPRINT=pq
   ```

3. Подготовьте PostgreSQL (локально или через `task db-up`; Docker в этом
   окружении не проверялся).
4. Запустите сервер:

   ```powershell
   task run
   # или:
   go run ./cmd/main
   ```

При старте применяются встроенные миграции. Не направляйте тестовый
`TEST_POSTGRES_DSN` на реальную БД: интеграционные тесты `internal/storage/pg`
выполняют `DROP SCHEMA public CASCADE`.

## Тест

```powershell
# Собирает strict Xray и запускает только локальный loopback-тест
task test-pq

# Эквивалент:
$env:PQ_REQUIRE_BINARY = "1"
go test -v -count=1 -run TestPQRealityLoopback ./internal/pqtest
```

Loopback-тест использует только `127.0.0.1`: локальный TLS-target, TCP-relay,
HTTP-origin, клиент и сервер. Внешние цели, системный прокси, маршруты и DNS не
задействованы. Эфемерные ключи и логи пишутся вне репозитория, в
`%LOCALAPPDATA%\Temp\opencode\pq-loopback-test`.

Общие тесты:

```powershell
go test ./...
```

Postgres-тесты без `TEST_POSTGRES_DSN` пропускаются. Повторная проверка Linux-only
кода с Windows: `GOOS=linux go vet ./...`.

## Миграция и перевыпуск ссылок

Изменение намеренно ломающее:

- старые конфиги с `XRAY_FINGERPRINT=chrome` (или другим не-`pq` значением)
  больше не проходят валидацию;
- ранее выданные `vless://`-ссылки с `fp=chrome` **не подключатся** к strict-серверу;
  после переключения ссылки нужно **перевыпустить**;
- `XRAY_BIN` должен указывать на strict-сборку из этого репозитория
  (`./bin/xray-pq-strict` или `/app/xray-pq-strict` в Docker-образе);
- для Docker-образа Xray собирается из локальных `third_party`-форков;
  внешний/ручной бинарник должен быть собран так же.

## Ограничения и компромиссы

- **Строгая REALITY-цель.** REALITY зеркалит ServerHello выбранной target-цели.
  Цель обязана поддерживать и выбирать одновременно `0x1302` и `0x11ec`.
  Если это не так, strict-сервер закрывает соединение (fail-closed), и сервис
  может стать недоступен. Реальная внешняя цель не проверялась.
- **Не браузерный отпечаток.** `fp=pq` сделан из Chrome 133, но оставляет только
  TLS 1.3, один cipher suite и одну группу. Такой ClientHello заметно отличается
  от браузерного и **ухудшает маскировку** REALITY. Stock Chrome и другие
  браузерные клиенты strict-сервером отклоняются.
- **Классическая аутентификация REALITY.** X25519 + HKDF-SHA-256 + AES-GCM,
  не post-quantum. Это ограничение не устранено.
- **AWG без изменений.** Гибридного PQ-рукопожатия в AmneziaWG нет.
- **Проверен только локальный loopback.** Нет подтверждения работы с удалённым
  сервером, реальной target-целью, Docker production и сторонними клиентами.

## Структура

- `cmd/main` — точка входа сервера.
- `internal/awg` — userspace AmneziaWG и генерация клиентских конфигов.
- `internal/xray` — конфиг Xray, управление пользователями по gRPC, выдача ссылок.
- `internal/pqtest` — локальный loopback-тест strict PQ-профиля.
- `internal/httpserver`, `internal/feature/user`, `internal/storage/pg` — HTTP API,
  доменная логика и PostgreSQL.
- `third_party/xray-core`, `third_party/reality` — обязательные локальные форки.
- `migrations/pg` — встроенные миграции.

## Документация

- [README.pq.md](README.pq.md) — строгий `fp=pq`, сборка/тест, целостность форков,
  миграция и ограничения.
- [CLAUDE.md](CLAUDE.md) — архитектура и команды разработки.
