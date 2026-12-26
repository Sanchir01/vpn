# VLESS + REALITY / AmneziaWG сервер: ветка `feature/anti-dpi`

Ветка `feature/anti-dpi` (база `origin/main`, коммит `522b4d3` и ниже) содержит
изменения, направленные на снижение частоты блокировок IP адресов сервера
средствами противодействия угрозам (ТСПУ) в 2026 году.

Подробный разбор каждой правки и патч для десктопного клиента: [`ANTI-DPI.md`](ANTI-DPI.md).

## Проблема

IP адреса отлетали по таймауту (~7 адресов за неделю). Таймаут без RST характерен
для «заморозки» ТСПУ: соединение молча деградирует после ~15–20 КБ / ~25 пакетов
от сервера (либо не отвечает на SYN по репутационному списку), а не рвётся явно.

Основные причины в исходной конфигурации:

1. **AmneziaWG и VLESS+REALITY на одном IP.** UDP-подпись AmneziaWG помечает
   адрес, после чего блокировка убивает и REALITY на `443/tcp`.
2. **Дефолтные отправительские параметры AmneziaWG** (`10-100`, `100-120`,
   `3-7`, `150-180`, `5-15`, `15-20`, `Jmin=8`, `Jmax=80`, `I1` QUIC Initial,
   `PersistentKeepalive=25-35`): одинаковые на всех серверах значения служат
   отпечатком для DPI.
3. **Шаблонный профиль REALITY** (`www.microsoft.com:443` + `chrome` +
   `type=tcp` из дата-центровой подсети): в 2026 фильтр смотрит на совокупность
   «подозрительная подсеть + отпечаток клиента + залп соединений».
4. **Дополнительные точки зондирования на том же IP:** Caddy с портами 80/8443
   и собственным TLS-отпечатком, автоматический `tcpPing` в клиенте.

## Что сделано

| Файл | Изменение | Причина |
|---|---|---|
| `internal/awg/obfuscation.go` | Константы отправительских таймингов и паддинга заменены полями `Obfuscation`; добавлены `RandomizeSender()`, `randomRangePair()`, `validRange()`; рандомизируются `Jc`, `Jmin`, `Jmax` и 6 диапазонов | Устранение распознаваемых дефолтов AmneziaVPN. Отправительские параметры не хранятся в БД и не обязаны совпадать на сервере и клиенте |
| `internal/awg/clientconf.go` | Вывод рандомных отправительских диапазонов в `.conf`, хелпер `awgQuickKey()` | Сервер выдаёт клиенту свой набор параметров вместо шаблона |
| `cmd/main/main.go` | При старте вызывается `awgID.Obfuscation.RandomizeSender()`; `XHTTPPort` передаётся в конфиг Xray и ссылки | Общие параметры из `server_identity` (ключи, `S1..S4`, `H1..H4`, `HeaderProtectionKey`) не меняются, выданные конфиги остаются рабочими |
| `internal/config/config.go` | Удалён `env-default` для `AWG_I1`; `AWG_CLIENT_KEEPALIVE` по умолчанию `18-43`; добавлен `XRAY_XHTTP_PORT` с валидацией | Убирает дефолт QUIC Initial и включает второй транспорт без ломания `443/tcp` |
| `internal/xray/config.go` | `XHTTPInboundTag`, `XHTTPPathFor(publicKey)`, `ServerConfig.XHTTPPort`, второй inbound `network: "xhttp"`, `LinkParams.XHTTPPort` и XHTTP-вариант ссылок (без `flow`) | XHTTP маскирует сессию под обычный HTTP-запрос. Путь детерминирован из публичного ключа REALITY: уникален на сервере, не `/` и не `/ray`, стабилен при перезапуске |
| `docker-compose.yaml` | `AWG_ENABLED` по умолчанию `false`, UDP-порт AWG закомментирован, сервис `caddy` вынесен в профиль `admin` | Разведение AWG и VLESS по разным IP; порты 80/8443 и TLS-отпечаток Caddy больше не светятся по умолчанию |
| `.env.example` | Убрана рекомендация `AWG_LISTEN_PORT=443`, убран дефолт `AWG_I1`, добавлены `XRAY_XHTTP_PORT`, предупреждения про шаблон `microsoft.com + chrome` и DNS-01 | Конфигурация под уникальный профиль каждого сервера |
| `internal/awg/obfuscation_test.go`, `internal/xray/config_test.go` | Регрессионные тесты | Проверка отсутствия дефолтов, сохранения общей личности и согласованности XHTTP-пути в конфиге и ссылках |
| `ANTI-DPI.md` | Таблица изменений, клиентский патч, чек-лист проверки | Документация по эксплуатации |

## Развёртывание

```bash
# на VPS, в каталоге с docker-compose.yaml и .env
git fetch origin
git checkout feature/anti-dpi
git pull --ff-only origin feature/anti-dpi
```

Отредактировать `.env` (файл не отслеживается git и при checkout не меняется):

```dotenv
AWG_ENABLED=false
AWG_CLIENT_KEEPALIVE=18-43
XRAY_FINGERPRINT=firefox        # уникальное значение на каждом сервере
XRAY_REALITY_TARGET=...:443     # реальный TLS 1.3 + HTTP/2 сайт
XRAY_REALITY_SERVER_NAMES=...
XRAY_XHTTP_PORT=2083            # опционально
```

Важно:

- Если в прежнем `.env` была строка `AWG_I1=<b 0xc00000000108>...`, её нужно
  **удалить вручную** — явное значение из `.env` переопределяет код.
- Если в прежнем `.env` было `AWG_ENABLED=true`, compose подставит `true` из `.env`,
  а не дефолт из `docker-compose.yaml`. Выключение задаётся в `.env`.
- Volume `pgdata` сохранять: в нём лежат `server_identity` и `xray_identity`.

Для включения XHTTP добавить `docker-compose.override.yml` (не трогая git-файл):

```yaml
services:
  vpn:
    ports:
      - '2083:2083/tcp'
```

Затем:

```bash
ufw allow 2083/tcp
docker compose up -d --build
curl -s http://127.0.0.1:8080/healthz
docker compose exec vpn sh -c 'grep -n "xhttp" xray/config.json'
```

После смены `fp` или включения XHTTP перевыпустить ссылки:

```bash
curl -H "Authorization: Bearer $HTTP_TOKEN" \
  http://127.0.0.1:8080/api/v1/users/<user-uuid>/vless
```

Клиент (Miracle VPN 0.1.2 / AegisVPN-GUI) уже поддерживает `type=xhttp`.
Дополнительные правки клиента (`tcpPing`, паузы между SNI, приоритет VLESS в
`autoConnect`) описаны в `ANTI-DPI.md`.

Откат:

```bash
git checkout main
cp .env.bak .env
docker compose up -d --build
```

## Совместимость и ограничения

- Ветки `origin/post-quantum` и `origin/feature/pq-hybrid-reality` используют
  строгий профиль `fp=pq` (небраузерный ClientHello с одним шифром `0x1302` и
  одной группой `0x11ec`). Он заметнее `chrome` для DPI и не подходит для задачи
  снижения блокировок IP; данные ветки не объединялись.
- Собранный клиент Miracle VPN 0.1.2 распознаёт AWG 1.x/2.x `.conf`; конфиги
  AWG 3 из `origin/main` требуют нового клиента. По этой причине AWG на сервере
  по умолчанию отключён.
- На каждом VPS требуется свой `.env` (отпечаток, цель REALITY, порты, keepalive,
  при необходимости `AWG_I1`), желательно в разных ASN. Одинаковый профиль на
  нескольких серверах позволяет фильтру связать их в один набор.

## Статус проверок

- `git diff --check` — без замечаний.
- Статическая проверка изменённых Go-файлов (баланс скобок, BOM, неиспользуемые
  импорты) — пройдена.
- Сохранён и дополнен исходный интеграционный тест `internal/awg/obfuscation_test.go`
  (`TestServerAndClientTalk`), добавлены тесты в `internal/awg/obfuscation_test.go`
  и `internal/xray/config_test.go`.
- `go build ./...` и `go test ./...` **не запускались**: в среде разработки
  отсутствует тулчейн Go 1.26 и кэш модулей. Требуется проверка перед продакшеном
  на машине с Go 1.26+ или в Docker (`docker compose build`).
