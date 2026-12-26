# Проект по умолчанию

Рабочая папка по кастомизации Windows: тема **BlackWall** (msstyles + HUD-виджеты),
skin7 для WindowBlinds, тема Steam/Millennium, обои Wallpaper Engine, sysmon и
ZapretControl. Скрипты здесь — в основном одноразовые пробы и инструменты,
которыми это всё собиралось.

## Что где лежит

| Папка | Что внутри |
| --- | --- |
| `docs/` | вся документация: `README-clock.md`, `README-frame.md`, `README-taskbar.md`, `README-start.md`, `README-uxtheme.md`, `README-steam.md`, `README-sounds.md`, `README-wallpaper-labels.md`, `NEON-README.md` + справочные txt и превью `docs/assets/` |
| `shots/` | скриншоты, разложены по датам (`shots/2026-11-25/`, `shots/2026-11-26/`, …) |
| `logs/` | отладочные дампы и логи (`dump-*.txt`, `dbg-explorer*.txt`, `elevated-log.txt`) |
| `backups/` | старые бэкапы реестра/панели, релизные zip-архивы ZapretControl, манифест состояния до уборки |
| `BlackWall-theme/` | исходники темы (msstyles, ресурсы, превью) |
| `msstyles-dump/` | распакованные ресурсы msstyles для правки |
| `NEON-kit/` | набор неоновых ассетов |
| `millennium/` | файлы темы Steam/Millennium |
| `we-backups/` | бэкапы проектов Wallpaper Engine |
| `sysmon/` | данные/конфиг sysmon |
| `ZapretControl/` | установленная версия ZapretControl |
| `ZapretControl-1.0-GitHub/`, `-1.1-GitHub/` | распакованные исходники релизов |
| `.opencode/` | плагин win-ui-studio (макеты интерфейса) — не трогать |

## Виджеты BlackWall

Каждый виджет — это `*.pyw` + пара `*_start.vbs` / `*_stop.vbs`. Запуск/остановка
двойным кликом по vbs (запускается через `pythonw.exe`, без окна консоли,
повторный запуск не создаёт дублей).

| Виджет | Файлы |
| --- | --- |
| Часы | `blackwall_clock.pyw`, `clock_start.vbs` / `clock_stop.vbs` |
| Живая рамка окна | `blackwall_frame.pyw` (и эксперимент `blackwall_frame_v1.pyw`), `frame_*.vbs` |
| Панель задач HUD | `blackwall_taskbar.pyw`, `taskbar_*.vbs` |
| Центрирование панели | `blackwall_taskbar_center.pyw`, `taskbar_center_*.vbs` |
| Меню Пуск HUD | `blackwall_start.pyw`, `start_*.vbs` |
| Стекло «Друзья» | `blackwall_friends.pyw`, `friends_*.vbs` |

Автозапуск: `make_startup.py` создаёт ярлыки-обёртки в
`shell:startup`, которые вызывают эти vbs по абсолютному пути. Если переносить
vbs в другую папку — автозагрузку надо перегенерировать (`python make_startup.py`).

Описание реализации — в `docs/README-*.md` по каждому виджету.

## Темы

- `BlackWall.skin7` — skin для WindowBlinds, собирается `make_skin.py`.
- `msstyles_*.py`, `skin_dump.py`, `switch_skin.py`, `set_syscolors.py`,
  `apply_syscolors.py` — разбор/сборка/применение msstyles и системных цветов.
- `recolor.wine.css`, `polish.wine.css`, `webkit.wine.css` — CSS-слои темы Steam;
  `polish.before-graphite.css` — бэкап до правки.
- `uia*.ps1` — правка цветов через UI Automation.

## Wallpaper Engine

`we_*.py` — работа с `project.json` обоев (свойства, локализация, метки),
`make_steam_art.py` / `build_steam_theme.py` / `steam_*.py` — арт и токены темы
Steam. Бэкапы проектов — в `we-backups/`.

## Инструменты

- скриншоты и сравнение: `shot.py`, `win_shot.py`, `win_capture.py`, `capture_*.py`,
  `crop.py`, `contact_sheet.py`, `*_sheet.py`, `compare_*.py`;
- замеры/пробы: `bench_*.py`, `*_probe.py`, `diag.py`, `glass_*.py`, `test_*.py`;
- восстановление файлов: `mft_recover.py`, `usn_*.py`, `carve_photos.py`,
  `hash_*.py`, `lcn_dump.py`, `pe_*.py`, `pdb_lookup.py`, `sym_resolve.py`,
  `finalize*.py`, `tidy_recovered.py`;
- `trash.py` — отправка в корзину (ничего не удаляет навсегда);
- `sysmon.py` — монитор процессов (только ctypes).

## Уборка 2026-11-30

Разложены по папкам доки, логи, бэкапы; скриншоты сгруппированы по датам;
удалён только `__pycache__`. Скрипты и их пути не менялись, автозапуск не тронут.

- Откат: `backups/manifest-before-tidy.txt` (полный список файлов и размеров до уборки),
  `backups/tidy-log.txt` (что куда переехало).
- Ссылки на скриншоты в `docs/README-uxtheme.md` и `docs/README-clock.md` обновлены
  под новые пути.
