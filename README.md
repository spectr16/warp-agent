# WARP Agent for OpenWrt

Менеджер интерфейсов **Cloudflare WARP** (WireGuard / AmneziaWG) и контроллер нод (`colo`) для OpenWrt 25.12+ с веб-интерфейсом LuCI. Извлечён из [B1ays/detour](https://github.com/B1ays/detour) (MIT) без PBR, `nftables` и прокси-движков.

## Возможности

* Регистрация WARP и создание интерфейса OpenWrt (`WireGuard` / `AmneziaWG`, `defaultroute=0`, опциональный IPv6 и выбор зоны фаервола).
* Регистрация через выбранный активный интерфейс (`Register via`) для обхода блокировки `api.cloudflareclient.com`.
* Подключение уже настроенных WireGuard/AmneziaWG-интерфейсов (**Existing** / **Detach**) без изменения ключей.
* Мониторинг нод Cloudflare (`colo`, например `ARN`, `HEL`), пул проверенных эндпоинтов и фоновый сканер без разрыва рабочего туннеля.
* Авто-ротация профиля маскировки `I1` (`QUIC → DNS → STUN`) после двух `outage` подряд.

## Зависимости

* `ucode`, `ucode-mod-ubus`, `ucode-mod-uloop`, `ucode-mod-uci`, `ucode-mod-fs`
* `curl`, `ca-bundle`, `openssl-util`, `ip-full`
* `wireguard-tools`, `kmod-wireguard` (или `amneziawg-tools`, `kmod-amneziawg`)
* `luci-base`, `luci-proto-wireguard`

## Установка (OpenWrt 25.12+)

```sh
wget -qO- https://github.com/spectr16/warp-agent/releases/latest/download/install.sh | sh
```

Если скрипт не сработал по каким то причинам, установите вручную. Для этого скачайте .apk с релизов на роутер и установите командой

```sh
apk add --allow-untrusted warp-agent-1.2.0-r1.apk luci-app-warp-agent-1.2.0-r1.apk
```

После первой установки обновите перелогиньтесь.

## Использование

Откройте **Services → WARP Agent**:

* Нажмите **`+`**, чтобы создать новый интерфейс WARP или подключить уже существующий (вкладка **Existing**, если на роутере есть свободные WG/AWG-интерфейсы).
* На карточке интерфейса доступны:
  * **Pool** — пул эндпоинтов, ручное переключение (**Use**) и запуск сканирования (**Scan now**).
  * **Check** — внеплановая проверка текущей ноды.
  * **Settings** — протокол, `I1`, фильтры нод/стран и параметры пула.
  * **Detach** / **Delete** — снятие с мониторинга или полное удаление интерфейса с отменой регистрации в Cloudflare.
* **Logs** в шапке страницы — системный лог и переключатель подробного лога сканирования.

## Локальная сборка и релизы

```sh
sh build-apk.sh
```

Пакеты собираются в `out/` (через `apk-tools 3` или Docker `alpine:edge`). При пуше тега `v*` GitHub Actions автоматически собирает `.apk` и публикует релиз вместе с `install.sh`.

## Удаление

```sh
apk del luci-app-warp-agent warp-agent
```

Конфиг `/etc/config/warp-agent` и сохранённые регистрации в `/etc/warp-agent/` при удалении не стираются.

## Лицензия

MIT (основано на `B1ays/detour`).
