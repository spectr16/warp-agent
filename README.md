# WARP Agent for OpenWrt (LuCI + CLI)

Лёгкий менеджер интерфейсов **Cloudflare WARP** (WireGuard / AmneziaWG) и контроллер нод (`colo`) для OpenWrt 25.12+. Извлечён из [B1ays/detour](https://github.com/B1ays/detour) (MIT) без подсистем маршрутизации (`nftables`, PBR, `dnsmasq-full`, прокси-движков и сбора статистики).

## Возможности

* Автоматическая регистрация бесплатного аккаунта Cloudflare WARP и создание интерфейса OpenWrt (`proto=wireguard` или `amneziawg`) с `defaultroute=0` и `delegate=0`.
* Поддержка маскировки **AmneziaWG** (`awg_i1`: `quic`, `dns`, `stun`) и опциональной авто-ротации профиля `I1` после двух `outage` подряд.
* Выбор зоны фаервола при создании (`lan` по умолчанию, любая существующая зона, создание отдельной зоны `warp` или без назначения) и опциональный IPv6 (`/128` + `::/0`).
* Регистрация через указанный активный интерфейс (`via`) или системный прокси (`ALL_PROXY`), если провайдер режет `api.cloudflareclient.com`.
* Подключение уже существующих WireGuard/AmneziaWG-интерфейсов (**Add** / **Detach**) — например, WARP+ или Zero Trust — без изменения ключей и без удаления интерфейса при отключении.
* Мониторинг целевой ноды Cloudflare (`colo`, например `ARN`, `HEL`, `WAW`) и исключений (`DME` по умолчанию).
* Пул проверенных эндпоинтов с быстрым переключением без перезагрузки сети и параллельный фоновый сканер в изолированной таблице маршрутизации (`table 31999`), не прерывающий основной туннель.
* Защита демона: таймаут на зависшие проверки (`budget + 60s`), зачистка оставшихся `wgs*`-интерфейсов при старте, детектор зависания туннеля (растущий `TX` при нулевом `RX`), ротация подробного лога в RAM (256 KiB).
* Веб-интерфейс в LuCI (**Services → WARP Agent**) с автообновлением статуса каждые 10 секунд и просмотром логов.

---

## Зависимости на OpenWrt

Обязательные пакеты:
* `ucode`, `ucode-mod-ubus`, `ucode-mod-uloop`, `ucode-mod-uci`, `ucode-mod-fs`
* `curl`, `ca-bundle`, `openssl-util`, `ip-full`
* `wireguard-tools`, `kmod-wireguard` (или `amneziawg-tools`, `kmod-amneziawg` для маскировки)
* Для LuCI: `luci-base`, `luci-proto-wireguard`

---

## Установка и сборка

### Вариант 1. Установка одной командой с GitHub Releases (OpenWrt 25.12+)

```sh
wget -qO- https://github.com/<owner>/<repo>/releases/latest/download/install.sh | sh
```

Без веб-интерфейса LuCI (только CLI + демон):

```sh
wget -qO- https://github.com/<owner>/<repo>/releases/latest/download/install.sh | NO_LUCI=1 sh
```

### Вариант 2. Локальная сборка `.apk`

На Linux-машине с `apk-tools 3` (`apk3`) или Docker:

```sh
sh build-apk.sh
```

Собранные пакеты появятся в `out/`:
* `warp-agent-1.1.1-r1.apk`
* `luci-app-warp-agent-1.1.1-r1.apk`

Установка на роутере:

```sh
apk add --allow-untrusted warp-agent-1.1.1-r1.apk luci-app-warp-agent-1.1.1-r1.apk
```

После первой установки или обновления перелогиньтесь в LuCI (или выполните `/etc/init.d/rpcd restart`), чтобы подхватились права ACL.

---

## GitHub Actions (CI и автосборка релизов)

* **`.github/workflows/ci.yml`** — запускается на каждый `push` в `main`/`master` и на Pull Request: проверяет синтаксис shell-скриптов, JSON и LuCI JS, собирает тестовые `.apk` в `alpine:edge` и сохраняет их как артефакт.
* **`.github/workflows/release.yml`** — запускается при пуше тега `v*` (например, `git tag v1.2.0 && git push origin v1.2.0`) или вручную через **Actions → Release → Run workflow**:
  * подставляет версию из тега в `packages/*/control` и `core.uc`;
  * собирает `.apk` и публикует их в **GitHub Releases**;
  * *(опционально)* если в секретах репозитория задать `APK_SIGNING_KEY` (приватный ECDSA P-256 ключ в PEM), дополнительно генерирует подписанный индекс `packages.adb` и публичный ключ `warp-agent.pem`.

---

## Использование в LuCI

Откройте **Services → WARP Agent**.

### Создание нового интерфейса (New WARP interface)
* **Interface name** — имя интерфейса в OpenWrt (`a-z`, `0-9`, `_`, до 12 символов, например `warp0`).
* **Firewall zone** — зона фаервола (`lan` по умолчанию, любая существующая зона, `warp (create new zone)` с `masq=1` или `None`).
* **Register via (optional)** — интерфейс, через который отправить запрос регистрации в `api.cloudflareclient.com` (если провайдер блокирует прямой доступ по SNI).
* **Target points (optional)** — целевые ноды Cloudflare (3-буквенные IATA-коды через пробел, например `ARN` или `ARN HEL`).
* **Enable IPv6** — добавить IPv6-адрес `/128` и `::/0` в `allowed_ips`.
* **AmneziaWG masking** и **Imitation packet (I1)** — включение маскировки и выбор профиля первого пакета (`QUIC`, `DNS`, `STUN`).

### Подключение существующего интерфейса (Add existing WireGuard / AmneziaWG interface)
Если на роутере уже настроен WireGuard/AmneziaWG-интерфейс (включая WARP+ / Zero Trust), выберите его в нижней секции, при необходимости укажите целевые точки (`ARN`) и нажмите **Add interface**.

### Управление туннелями
* **Address pool** — список проверенных эндпоинтов с пингом и потерями, ручное переключение (**Use**), удаление из пула (**×**), запуск сканирования (**Scan now**) и результаты последнего скана.
* **Check now** — внеплановая проверка текущей ноды и переключение при необходимости.
* **Settings** — включение/выключение мониторинга, переключение `WireGuard ↔ AmneziaWG` и профиля `I1`, **Auto-rotate I1 on outage**, фильтры нод/стран, размер пула, интервалы проверки и список UDP-портов.
* **Detach** *(для добавленных через Add)* — убрать интерфейс из мониторинга, не удаляя его из `/etc/config/network`.
* **Delete** — отменить регистрацию в Cloudflare API (если была) и полностью удалить интерфейс из сети и фаервола.
* **Logs** — просмотр системного лога и переключатель подробного `verbose`-лога сканирования.

---

## Использование из консоли (CLI)

Основная утилита — `/usr/sbin/warp-agent`. Все команды возвращают JSON.

### Регистрация и управление интерфейсами

```sh
# Создать AmneziaWG WARP с фиксацией на ARN и зоной lan
warp-agent register warp0 awg=1 mask=quic zone=lan colo=ARN

# Создать обычный WireGuard с IPv6 и регистрацией через другой VPN-интерфейс (wg0)
warp-agent register warp1 zone=warp ipv6=1 via=wg0 colo="ARN HEL"

# Регистрация через локальный SOCKS5 / HTTP-прокси
ALL_PROXY=socks5h://127.0.0.1:1080 warp-agent register warp0 awg=1 mask=quic zone=lan colo=ARN

# Взять под контроль уже существующий интерфейс WireGuard/AmneziaWG
warp-agent add mywarp colo=ARN

# Снять интерфейс с мониторинга, оставив его в OpenWrt
warp-agent detach mywarp

# Полностью удалить WARP-интерфейс и отменить регистрацию в Cloudflare
warp-agent unregister warp0
```

### Смена протокола и маскировки `I1`

```sh
warp-agent proto warp0 awg quic   # переключить на AmneziaWG с QUIC
warp-agent proto warp0 awg dns    # перегенерировать I1 под DNS
warp-agent proto warp0 awg stun   # перегенерировать I1 под STUN
warp-agent proto warp0 wg         # вернуть обычный WireGuard
```

### Проверка нод, сканирование и управление пулом

```sh
warp-agent status                                # статус всех туннелей
warp-agent pool warp0                            # пул и настройки warp0
warp-agent pick warp0                            # проверить ноду и переключить при необходимости
warp-agent pick warp0 --scan                     # полное сканирование и обновление пула
warp-agent pick warp0 --force                    # принудительно сменить эндпоинт
warp-agent pick warp0 use=162.159.192.1:2408     # вручную переключиться на эндпоинт
warp-agent pick warp0 drop=162.159.192.1:2408    # удалить эндпоинт из пула
```

### Управление демоном через `ubus` и `init.d`

```sh
/etc/init.d/warp-agent status
/etc/init.d/warp-agent restart

ubus call warp-agent status
ubus call warp-agent pool '{"name":"warp0"}'
ubus call warp-agent check '{"name":"warp0"}'
ubus call warp-agent scan '{"name":"warp0"}'
ubus call warp-agent logs
ubus call warp-agent log_level '{"verbose":true}'
ubus call warp-agent reload
```

---

## Конфигурация UCI (`/etc/config/warp-agent`)

```text
config main 'main'
	option enabled '1'
	option lan_dev 'br-lan'
	option log_level 'normal'        # normal | verbose

config tunnel 'warp0'
	option enabled '1'
	option iface 'warp0'
	option label 'WARP warp0'
	list warp_colo 'ARN'             # только эти ноды (пусто = любые неисключённые)
	list warp_exclude_colo 'DME'     # исключённые ноды (по умолчанию DME; 'none' = без исключений)
	list warp_country 'SE'           # только эти страны (2-буквенный код)
	list warp_exclude_country 'RU'   # исключённые страны
	option warp_pool '6'             # размер пула (1–20)
	option warp_pool_min '3'         # порог пополнения пула (0–20)
	option warp_check '900'          # интервал проверки ноды в секундах (0 = выкл)
	option warp_scan_every '21600'   # интервал пересканирования пула в секундах
	option warp_budget '150'         # лимит времени одного скана в секундах (20–900)
	option warp_auto_i1 '1'          # авто-ротация I1 (quic -> dns -> stun) после 2 outage
	# list warp_ports '891'          # кастомный список UDP-портов для сканера
```

После ручного редактирования:

```sh
uci commit warp-agent
ubus call warp-agent reload
```

---

## Логи и диагностика

* **Системный лог:** `logread -f -e warp-agent`
* **Подробный лог сканирования (ротация на 256 KiB):**
  ```sh
  uci set warp-agent.main.log_level='verbose' && uci commit warp-agent
  tail -f /tmp/warp-agent/warp-agent.log
  ```
* **Файлы состояния:**
  * `/etc/warp-agent/warp/<name>.json` — регистрация Cloudflare.
  * `/etc/warp-agent/warp/<name>.pool` — пул эндпоинтов на флеш.
  * `/tmp/warp-agent/warp-<name>.colo` — текущая нода и страна.
  * `/tmp/warp-agent/warp-pick-<name>.json` — JSON последней проверки/скана.
* **Проверка интерфейса:**
  ```sh
  awg show warp0
  curl -s --interface warp0 https://1.1.1.1/cdn-cgi/trace | grep -E '^(warp|colo)='
  ```

---

## Удаление

```sh
apk del luci-app-warp-agent warp-agent
```

Конфиг `/etc/config/warp-agent` и регистрации в `/etc/warp-agent/` при удалении сохраняются.

## Лицензия

MIT (основано на коде `B1ays/detour`).
