# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

A Go server (`github.com/Sanchir01/vpn`) that serves two VPN protocols to the same users:
- **AmneziaWG**, in userspace via `amneziawg-go` (no kernel module), with client `.conf` files for AmneziaVPN/AmneziaWG apps;
- **VLESS + REALITY + XTLS-Vision** via a separate **Xray** process managed over its gRPC API, with `vless://` links.

Users live in PostgreSQL and are managed through a bearer-token HTTP API. Code comments and error messages are in Russian. Keep that style.

## Commands

Tooling is driven by [Task](https://taskfile.dev) (`Taskfile.yaml`). Tools are installed into `./bin` by `task install-deps`.

- Build: `go build ./...` (or `task build`, which writes `./bin/main`)
- Run with `.env`: `task run` (builds Xray first via `task install-xray`)
- Xray binary: `task install-xray` builds `./bin/xray(.exe)` from source at the `xray-core` version pinned in `go.mod`, so the gRPC API always matches. Do not download release binaries instead.
- Postgres integration tests: `TEST_POSTGRES_DSN=postgres://postgres:postgres@localhost:5435/vpn_test?sslmode=disable go test ./internal/storage/pg`. **They wipe the `public` schema**, so never point them at a real database. Without the variable they are skipped.
- Docker (Linux host, prod): `docker compose up -d --build` (`docker-compose.yaml`, project `myvpn-prod`, separate from the dev Postgres in `docker-compose.dev.yaml`). The container gets `NET_ADMIN` + `/dev/net/tun`; Xray is built in the image from the go.mod version. API is bound to `127.0.0.1:8080` on the host.
- Hot reload: `air`, which reads `.air.toml` and builds into `./tmp/main(.exe)`
- All tests: `go test ./...`
- Single test: `go test ./internal/ipam -run TestName -v`
- Format: `task format` (gofumpt)
- Cross-check the Linux-only code from Windows: `GOOS=linux go vet ./...`

The Taskfile and `.mockery.yml` were copied from another project, so several entries are stale:
- `lints` points to `.golangci.yaml`, which does not exist.
- `hooks` points to `.githooks`, which does not exist.
- `air` and `generate-swagger` call `scripts/generate-swagger.sh`, which does not exist.
- `auth` builds `cmd/auth`, which does not exist.
- `DB_CONN_DEV` uses the DB name `saver`, but the config default is `vpn`.
- `.mockery.yml` lists packages from an unrelated `gitlab.grandline.com/...` module.

Fix these before relying on them.

## Architecture

The data flows in this order: config → Postgres (identities + users) → AWG engine + OS network setup, and the Xray config + process → `user.Service` → HTTP API.

- **`internal/config`**: uses `cleanenv`. It loads YAML from the path argument or `CONFIG_PATH`, and env vars override the YAML. With no file, it builds the config from env only. `HTTP_TOKEN` and `AWG_ENDPOINT` (the public `host:port` written into client configs) are required. `XRAY_*` settings default to Xray disabled; `XRAY_ENDPOINT` falls back to the `AWG_ENDPOINT` host plus `XRAY_PORT`.
- **`internal/storage/pg`**: `Connect` opens a pgx pool and **applies the embedded goose migrations on startup** (`migrations/embed.go` embeds `migrations/pg/*.sql`). Migrations are never run by hand in production. Add new ones as `migrations/pg/0000N_*.sql` with `-- +goose Up/Down`.
  - `IdentityRepo.GetOrCreate` keeps a single-row `server_identity` (the server private key and obfuscation params) using `INSERT ... ON CONFLICT DO UPDATE ... WHERE header_protection_key IS NULL` followed by a read-back. **This identity must never change**: if it does, every client config already issued stops working. The one exception is the AWG 3 upgrade: a row from before migration `00005` (`header_protection_key IS NULL`) gets new obfuscation once at startup, keeping the private key.
  - `XrayIdentityRepo.GetOrCreate` does the same for `xray_identity` (REALITY private key + shortId). **It must never change either**: the public key and shortId are baked into every issued `vless://` link.
  - `UserRepo`: a `users` row plus an optional `peers` row (AWG) and an optional `vless_clients` row, written in one transaction and deleted by cascade. It maps a unique violation on `peers_address_key` to `user.ErrAddressTaken`. H1–H4 range bounds are `uint32`, stored as `BIGINT` (`hN`, `hN_max`).
- **`internal/awg`**: wraps the userspace device.
  - `Tunnel` is the interface the rest of the code should depend on.
  - `Engine` is the real TUN plus `device.Device`, configured through UAPI strings (`IpcSet`/`IpcGet`, keys in hex).
  - `NoopTunnel` is a stand-in for API-only development.
  - `Obfuscation` is AmneziaWG 3 (`github.com/amnezia-vpn/amneziawg-go/v3`), so 1.x/2.x clients cannot use the configs. S1–S4, the H1–H4 ranges, `HeaderProtectionKey` and `RandomTrailers` must match on server and client. S1–S4 are kept equal and at least 12: with random trailers, packet size no longer tells the type, amneziawg-go reads the header at offset S, and header protection uses the first 12 bytes as its nonce. Jc/Jmin/Jmax, I1, `ContentPaddingAddition`, `DisableCookies` and the timing ranges are sender-side only. I1 comes from `AWG_I1`; the rest are constants in `obfuscation.go` (AmneziaVPN defaults). None of these are stored in the DB. `RandomTrailers` and `DisableCookies` are always on.
  - `ClientConfig.Render` produces the awg-quick format.
- **`internal/netsetup`**: OS networking around the TUN: address, link up, `ip_forward`, iptables MASQUERADE/FORWARD/TCPMSS rules.
  - It works on Linux only (`netsetup_linux.go`, which needs root or CAP_NET_ADMIN plus the `ip` and `iptables` binaries).
  - On other OSes, `Configure` returns an error.
  - Rules are checked with `-C` before inserting, so reruns after a crash are idempotent. The returned `Teardown` removes only the rules this run added.
- **`internal/ipam`**: IPv4 pool. The server takes the first host (`.1`). `Next(used)` returns the lowest free `/32`, skipping the network, server and broadcast addresses.
- **`internal/xray`**:
  - `ServerConfig.JSON` generates the Xray config: a VLESS+REALITY inbound with an empty client list, the gRPC API on localhost only (`Validate` rejects anything else), stats, and a routing rule that blocks clients from private/loopback networks (otherwise they could reach the API and Postgres).
  - `Client` implements `Proxy` over gRPC. Add and remove are idempotent. When Xray is down, errors wrap `ErrUnavailable`.
  - `Process` runs `XRAY_BIN` as a child process and restarts it with backoff. With `XRAY_BIN` empty, Xray is expected to run externally (systemd/docker) and read `XRAY_CONFIG_PATH`.
  - **Users added through the API live only in Xray's memory.** `Watch` polls uptime and calls `user.Service.SyncVLESS` after every (re)start.
  - The `xray_test.go` tests start a real Xray core in-process from the generated config.
- **`internal/feature/user`**: the domain model (`User` with optional `AWG` and `VLESS`) and `Service`, which keeps the DB, the tunnel and Xray consistent. Its mutex serializes IP allocation and runtime changes against resyncs. The Xray email for a user is the user ID. An unavailable Xray does not fail requests, because `Watch` reloads users later.
  - `TrackActivity` (started in `main`, once a minute) writes `users.last_seen_at`: AWG from the peer's last handshake, VLESS from traffic growth since the previous poll, because Xray does not report connection times. `TouchLastSeen` only moves the time forward. The admin page shows it as "был в сети N минут назад".
- **`internal/pq`** (ветка post-quantum): гибридный обмен X25519 + ML-KEM-768 → HKDF-SHA-384 → `PresharedKey` AWG-пира, подтверждение сервера по AEAD (ChaCha20-Poly1305 или AES-256-GCM). Долговременный ключ сервера хранится в `server_pq_identity`, как и остальные личности **не должен меняться** (клиенты сверяют отпечаток). `user.Service.PQEnroll` пишет PSK в БД и туннель; `.conf` PQ-пира без PSK, его выводит `cmd/pqclient`. Подробности и ограничения: `README-PQ.md`. Отключается `PQ_ENABLED=false`.
- **`internal/httpserver`**: `/healthz` and the admin page `/` (embedded `admin.html`, no secrets; it calls the API with a token the admin enters) are open; `/api/v1/users...` requires `Authorization: Bearer <HTTP_TOKEN>`. Endpoints: create/list/get/`PATCH {enabled}`/delete, `/awg` (`.conf`), `/vless` (`{"link", "links"}`: one link per REALITY SNI in `XRAY_REALITY_SERVER_NAMES`; all SNIs must be served by the single `XRAY_REALITY_TARGET`), `/stats`, and `?format=qr` for a PNG QR code.

### Personal client (AegisVPN)

The owner has a personal desktop client for this server, AegisVPN-GUI, in a separate repo at `E:\projects\front\AegisVPN-GUI` (Electron). It consumes the `.conf` files and `vless://` links that this API issues. When a protocol "doesn't work", check whether the fault is on the client side before changing the server.

### Dev mode on Windows/macOS

Set `AWG_ENABLED=false` to run without a tunnel. This uses `awg.NoopTunnel` and skips `netsetup`, so the API and DB layers work without root on any OS. Xray works on Windows for real, so the VLESS path can be tested locally (`XRAY_ENABLED=true`, `XRAY_BIN=./bin/xray.exe`). Postgres defaults to `localhost:5435`.
