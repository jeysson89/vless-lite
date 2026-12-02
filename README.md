# Free World lite — минимальный VLESS/VMess/Shadowsocks-клиент для OpenWrt (всё во flash, без флешки)

Собственный клиент на Go для роутеров с малым хранилищем.
Собран для **Cudy TR1200** (OpenWrt 25.12.6, ramips/mt76x8, MT7628AN, 16 МБ flash).

Бинарник: **8.7 МиБ**; пакет `.apk`/`.ipk` — ~3.2 МБ, после установки во flash
остаётся ~4.6 МБ.

## Возможности (v1.9.1)

### Туннели и интерфейс

- Несколько туннелей в UCI (`config tunnel`): VLESS (Reality/Vision, TLS, WS, gRPC, XHTTP), VMess и Shadowsocks (AEAD-2017 и SIP022).
- Выбор активного туннеля вручную без перезапуска прокси; включение автовыбора самого быстрого
  (проверки пачками по 3 туннеля, чтобы не грузить CPU; настраиваемый интервал — по умолчанию 3 минуты).
- Нативная страница LuCI с вкладками **Статус / Туннели / Маршрутизация / Мониторинг / Лог**; iframe не используется. Standalone-страницы нет: `:8080` отдаёт только API и `app.js`, корень редиректит в LuCI.
- Вкладка «Статус» показывает версию приложения, активный туннель и режим, число туннелей (рабочих/всего) и авто-выбор, адрес сервера с задержкой, SOCKS/REDIRECT, политику DNS и загруженные списки с числом доменов.
- Старый `/etc/vless.link` поддерживается как fallback, если UCI-секций туннелей ещё нет.

| Транспорт | Статус |
|---|---|
| `tcp` + `security=none` | ✅ |
| `tcp` + `security=tls` (SNI/ALPN) | ✅ |
| `ws` (WebSocket) | ✅ |
| `ws` + `tls` | ✅ |
| `tcp` + `security=reality` (`type=raw`/`tcp`) | ✅ |
| `flow=xtls-rprx-vision` (Reality/TLS + TCP) | ✅ |
| `grpc` + `security=tls` (`serviceName`, gun) | ✅ |
| `grpc` + `security=none` (h2c, plaintext HTTP/2) | ✅ |
| `grpc` + `security=reality` | ✅ |
| `type=xhttp` (stream-one, full-duplex POST) | ✅ |
| Shadowsocks `ss://` (AEAD-2017, SIP002) | ✅ |
| Shadowsocks 2022 `2022-blake3-*` (SIP022) | ✅ |
| VMess `vmess://` (AEAD, `aes-128-gcm`/`chacha20-poly1305`) | ✅ |

Shadowsocks: `aes-128-gcm`, `aes-192-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305`.
ChaCha20-Poly1305 (RFC 8439) реализован вручную (в stdlib его нет) и проверен по
тестовому вектору RFC. Формат ссылок: SIP002 (`ss://base64(method:password)@host:port`)
и legacy (`ss://base64(method:password@host:port)`).

Shadowsocks 2022: `2022-blake3-aes-128-gcm`, `2022-blake3-aes-256-gcm`,
`2022-blake3-chacha20-poly1305`; PSK — base64 нужной длины, BLAKE3 проверен по
официальным тест-векторам. Реализован TCP-поток SIP022 (соль, заголовки с таймстемпом,
защита от повторов на стороне сервера). Не поддержаны: `chacha12`/`chacha8`,
мультипользовательские EIH-заголовки и UDP-режим. Плагины (`?plugin=`) не поддержаны.

gRPC: HTTP/2-поток с gRPC-кадрами на `/<serviceName>/Tun`. Поддержаны `security=tls`
(ALPN h2, через `net/http`), `security=reality` (HTTP/2 поверх REALITY-сессии) и
`security=none` (plaintext h2c — собственный минимальный HTTP/2-клиент в `h2c.go`).
Тело сообщения — protobuf `Hunk{data=1}`, как у Xray (`0x0a <varint len> <data>`), а не
«сырой» payload; двухбайтовый ответный заголовок VLESS снимается единым `vlessConn` для
всех транспортов. При пустом `serviceName` путь равен `//Tun` — Xray строит его как
`"/"+name+"/Tun"`; `authority` учитывается.

XHTTP (`type=xhttp`) реализован в режиме stream-one: один полнодуплексный POST
(`Content-Type: application/grpc`), тело запроса — сырой поток, ответ читается из
`resp.Body`. Xray выбирает HTTP/2 для TLS и REALITY и HTTP/1.1 без TLS — клиент
повторяет это (`net/http` для TLS, `dialH2C` поверх REALITY, HTTP/1.1 для
`security=none`). Режимы packet-up/stream-down и отдельный stream-down GET не
поддержаны; `mode=packet-up` в ссылке отклоняется.

VMess (`vmess://`) — современный AEAD-хендшейк (AuthID + AES-128-GCM заголовок),
`aid`/`alterId` из ссылки принимается, но игнорируется: legacy MD5/CmdKey-режим не
реализован. Поддержаны `scy=auto` (→ `aes-128-gcm`), `aes-128-gcm` и
`chacha20-poly1305`; `scy=none`/`zero` отклоняется, потому что Xray удалил
`SecurityType_NONE` из своего enum и современный сервер отвечает
`unknown security type`. Транспорты — `tcp`, `ws`, `grpc`, `xhttp`/`h2` и
`security=none|tls|reality`. Ссылка — стандартный base64-JSON (`add`, `port`, `id`,
`aid`, `scy`, `net`, `tls`, `host`, `path`, `sni`, `alpn`, `pbk`, `sid`, `ps`);
если `scy` нет, а в старом поле `security` записан метод шифрования (`auto`,
`aes-128-gcm`, `chacha20-poly1305`), оно понимается как `scy`, а не как режим TLS.

Reality реализован **без uTLS**: собственный минимальный TLS 1.3-клиент (`tls13.go`),
гибридный обмен `X25519MLKEM768` (0x11ec) + `X25519`, авторизация через `session_id`
(AES-256-GCM, ключ из ECDH с `pbk`), проверка эфемерного сертификата по
`HMAC-SHA512(authKey, ed25519 pub)` — системные корневые сертификаты не нужны.
Учтён padding записей REALITY (нули после content-type). `fp`/`spx` принимаются, но не используются.

- Inbound: SOCKS5 (любой адрес), transparent TCP (nft REDIRECT + SO_ORIGINAL_DST).
- **Веб-интерфейс на русском** (`net/http`, встроен в бинарник, по умолчанию `:8080`).
- **Раздельное туннелирование по спискам** forkop-lists: совпавшие домены идут через туннель, остальное — напрямую.
- **Три DNS-режима**: DoH для всех запросов, DoH только для доменов из списков или системный DNS OpenWrt без локального прокси.
- Протокол VLESS реализован с нуля; списки парсятся стандартными `encoding/json` + `regexp`.

## Как работает раздельный режим (mode=split)

Без пакетов-перехватчиков dnsmasq (он собран `no-nftset no-ipset`) — архитектура «DNS-маркировка»:

1. Клиент слушает собственный DNS на `127.0.0.1:5353`; dnsmasq форвардит туда все запросы
   (`uci add_list dhcp.@dnsmasq[0].server='127.0.0.1#5353'` + `noresolv=1`, иначе dnsmasq
   параллельно спрашивает провайдерский резолвер и подмешивает его ответы).
2. Имя совпало со списком (или со своим списком) → A-IP из DNS-ответа добавляются
   в nft-сет `inet vless proxyset` (`flags interval; auto-merge`) и идут через туннель.
3. Как именно резолвятся имена, задаёт режим DNS (`dns_mode`):
   - `doh-all` — **все** запросы идут через DoH; A-ответы списочных
     доменов маркируются для прокси. Отката на UDP нет: при сбое DoH клиент получает
     SERVFAIL, чтобы запрос не ушёл провайдеру.
   - `doh-listed` (по умолчанию) — через DoH резолвятся только домены из списков и «Своих сайтов»
     (их A-ответы маркируются); остальные имена идут напрямую по UDP к `dns_upstream`.
   - `router` — локальный DNS-прокси и DoH выключены, используется штатный DNS OpenWrt.
     Этот режим несовместим с маршрутизацией по спискам: при сохранении `mode`
     переключается на `off` (глобальный режим остаётся доступен).
4. nft редиректит только TCP к IP из `proxyset` на прозрачный порт `:12345` → туннель.
   CIDR из включённых списков (telegram, cloudflare и т.п.) прелоадятся в `proxyset` сразу.
5. IPv6 из списков не проксируется (списки — v4); это поведение фиксированное.
   При `drop6=1` (по умолчанию) клиент отвечает на **любые** AAAA-запросы пустым
   NOERROR, чтобы телефоны не пробовали недоступный IPv6 и сразу шли по A.

Это работает без дополнительных пакетов и без изменения клиентских устройств.

### Проверка интернета на устройствах

Android, iOS и Windows проверяют Wi-Fi запросом к своему серверу (`www.google.com`,
`connectivitycheck.gstatic.com`, `captive.apple.com` и т.п.). В сетях с фильтрацией
такой запрос напрямую обрывается, и телефон показывает «Подключено, нет интернета»,
хотя приложения через туннель (Telegram) работают. Поэтому эти адреса встроены в
маршрутизацию: они всегда резолвятся через DoH и их IP попадают в `proxyset`, так что
проверка проходит через туннель.

### Устойчивость списков и DNS

- IP, полученные из DNS для доменных списков, запоминаются в `proxyset` и в
  `/tmp/vless-proxyset-dyn`. Перезагрузка списков (`kill -HUP`, смена списков,
  сохранение «своих сайтов») больше не теряет их: иначе dnsmasq отдавал бы домены из
  кэша, и они не попали бы в set повторно.
- После пересборки списков в split-режиме dnsmasq получает `SIGHUP`, чтобы клиенты
  переразрешили домены через прокси-резолвер.
- `vless-fw` перезапускает dnsmasq отложенно и проверяет, что он поднялся (до 5
  попыток, результат в логе: `vless-fw: dnsmasq up` / `FAILED`), чтобы одиночный
  сбой не оставлял LAN без DNS.
- Проверяется не только UCI, но и конфигурация реально запущенного dnsmasq
  (`server=127.0.0.1#5353` и `no-resolv`). После обновления пакета или неудачного
  рестарта демон мог остаться со старым конфигом и пускать LAN напрямую к DNS
  провайдера — тогда списочные домены перестают проксироваться.

## Сборка

```sh
# Windows
GOOS=linux GOARCH=mipsle GOMIPS=softfloat CGO_ENABLED=0 \
go build -trimpath -ldflags "-s -w" -o vlessclient_mipsle .
```

## Пакеты OpenWrt

Готовые пакеты лежат в `dist/` и в [последнем релизе](https://github.com/jeysson89/vless-lite/releases/latest):

| Платформа | Файл | Установка |
|---|---|---|
| OpenWrt 24.10 (opkg) | [`vless-lite_1.9.1-r1_mipsel_24kc.ipk`](dist/vless-lite_1.9.1-r1_mipsel_24kc.ipk) | `opkg install vless-lite_*.ipk` |
| OpenWrt 25 (apk) | [`vless-lite-1.9.1-r1.apk`](dist/vless-lite-1.9.1-r1.apk) | `apk add --allow-untrusted vless-lite-*.apk` |

Установка одной командой (сама определяет apk/opkg и качает пакет с одного из
зеркал, если `github.com` недоступен):

```sh
wget -O - https://raw.githubusercontent.com/jeysson89/vless-lite/main/install.sh | sh
```

Параметры установщика: `--version 1.9.1-r1`, `--file /tmp/pkg.apk` (локальный
файл), `--uninstall` (удаляет пакет, конфиг `/etc/config/vless` сохраняется).

Пакет содержит демон, `vless-fw`, init-скрипт, пункт меню, ucode-шаблон и
`/usr/share/vless/vless.config` (шаблон конфига). Существующий `/etc/config/vless`
при установке и обновлении не перезаписывается. На чистой установке он создаётся
из шаблона с `enabled=1` и `mode=off`: демон сразу поднимает API/UI (страница LuCI
работает даже без туннелей), а маршрутизацию пользователь включает сам. Пакеты не
подписаны ключом OpenWrt, поэтому для apk нужен `--allow-untrusted`; opkg
устанавливает локальный `.ipk` без дополнительных флагов.

Сборка:

```sh
# .apk — нужен apk.static из apk-tools >= 3.0 и unshare (на Windows через WSL)
wsl -e bash packaging/build-apk.sh

# .ipk — чистый Python, Linux-утилиты не нужны
python packaging/build-ipk.py
```

Оба скрипта берут `vlessclient_mipsle` из корня проекта, поэтому сначала соберите
бинарник. Внутри пакета файлы принадлежат `root:root`; для apk это обеспечивает
user-namespace (`unshare -r`), потому что `apk.static` статический и `fakeroot`
его не перехватывает.

## Запуск (вручную, для тестов)

```
vlessclient -link 'vless://uuid@host:port?security=tls&sni=...' \
            -socks 127.0.0.1:1080 \
            -redirect :12345 \
            -mode split \
            -web :8080 \
            -test example.com:80
```

Флаги режима split:
- `-dns-mode doh-all | doh-listed | router` — политика DNS (см. ниже);
- `-dns 127.0.0.1:5353` — адрес локального DNS-прокси;
- `-doh https://8.8.8.8/dns-query,https://1.1.1.1/dns-query` — DNS-over-HTTPS
  (RFC 8484, список через запятую; пусто = DoH недоступен);
- `-upstream 1.1.1.1:53` — UDP-резолвер для несовпавших имён в режиме `doh-listed`;
- `-tunnel 1.1.1.1:53` — оставлен для совместимости (в новых режимах не используется);
- `-lists-dir /etc/vless/lists` — каталог JSON списков;
- `-lists-conf /etc/vless/lists.conf` — включённые списки (по одному на строку, SIGHUP = перезагрузить);
- `-custom-domains /etc/vless/custom-domains` — свои домены (по одному в строке);
- `-custom-ips /etc/vless/custom-ips` — свои IP/CIDR (IPv4, по одному в строке);
- `-listbase https://cdn.jsdelivr.net/gh/ushan0v/forkop-lists@release` — базовый URL загрузки.

Политики DNS:
- `doh-all` — DoH для всех запросов, включая домены из списков. Ответы для списочных
  имён маркируются в `proxyset` и идут через туннель. UDP-fallback отсутствует: сбой DoH
  возвращает SERVFAIL.
- `doh-listed` — DoH только для доменов из списков и «Своих сайтов»; остальные имена
  резолвятся напрямую по UDP к `-upstream`.
- `router` — локальный DNS-прокси не запускается, DoH не используется, DNS остаётся
  штатному OpenWrt. Маршрутизация по спискам при этом отключается (`mode=off`).

DoH по умолчанию — `doh-listed`: через DoH идут только домены из списков и «Своих сайтов»,
остальное — напрямую по UDP (быстрее и заметно меньше нагрузка на CPU роутера). Чтобы закрыть
провайдеру все DNS-запросы, выберите `doh-all` в настройках.
Список DoH-серверов задаётся в UCI:

```sh
uci set vless.main.doh='https://dns.google/dns-query'
uci commit vless
```

## Установка на роутер

Рекомендуемый способ — установщик или пакет из раздела «Пакеты OpenWrt»: они ставят
демон, `vless-fw`, init-скрипт и страницу LuCI и не трогают существующий конфиг.

```sh
# на роутере
wget -O - https://raw.githubusercontent.com/jeysson89/vless-lite/main/install.sh | sh
```

Ручная установка (без пакета):

```sh
scp vlessclient_mipsle root@192.168.1.1:/usr/bin/vlessclient

uci set vless.main.enabled='1'
uci set vless.main.mode='split'          # off | global | split
uci set vless.main.dns_mode='doh-listed' # doh-all | doh-listed | router
uci set vless.main.probe_interval='180'  # интервал автопроверки, секунды
uci set vless.main.mon_graph='0'         # график трафика в мониторинге (1/0)
uci set vless.main.mon_flows='0'         # отслеживание соединений (1/0)
uci set vless.main.web=':8080'
uci set vless.main.webpass=''            # пароль веб-интерфейса (пусто=без пароля)
uci commit vless
/etc/init.d/vless enable
/etc/init.d/vless start
```

### Туннели в UCI

Источник истины для v1.9 — секции `config tunnel`. Ссылка `vless://`, `vmess://` или `ss://` хранится
целиком, имя и включение — отдельными опциями. `active` указывает выбранный туннель,
`auto=1` включает автовыбор самого быстрого.

```sh
uci add vless tunnel
uci set vless.@tunnel[-1].name='Германия'
uci set vless.@tunnel[-1].link='vless://uuid@host:port?security=reality&...#🇩🇪 Германия'
uci set vless.@tunnel[-1].enabled='1'

uci set vless.main.active='@tunnel[-1]'  # или имя секции
uci set vless.main.auto='0'              # 1 — автовыбор (интервал задаёт probe_interval)
uci commit vless
/etc/init.d/vless restart
```

Имя можно не указывать: при добавлении из веб-интерфейса оно берётся из фрагмента ссылки
(`#Германия` в подписке), а если фрагмента нет — подставляется адрес сервера. Кнопка
«АВТО» в интерфейсе одна: показывает текущее состояние (`ВКЛ` подсвечена зелёным) и
переключает автовыбор.

Можно управлять туннелями из веб-интерфейса: добавить, выбрать активный, удалить,
включить/выключить и запустить проверку всех. Демон запускается с `-uci vless`;
`/etc/vless.link` остаётся fallback-ом для старых установок.

Проверка через SOCKS: по умолчанию порт слушает только localhost, поэтому с роутера
`curl --socks5-hostname 127.0.0.1:1080 https://ifconfig.me/ip`. Для доступа из LAN:
`uci set vless.main.socks='0.0.0.0:1080'`.
Страница управления: http://192.168.1.1/cgi-bin/luci/admin/services/Free-World (корень `:8080`
редиректит туда же).

## Нативная страница LuCI (Services → Free World)

Пункт меню открывает полноценную страницу LuCI на ucode-шаблоне, с вкладками статуса,
туннелей, маршрутизации и журнала. Общий JavaScript интерфейса отдаётся самим демоном
на `http://<роутер>:8080/app.js`; API доступен на `:8080/api/*` с CORS для вызовов со страницы LuCI.
Отдельной HTML-страницы нет — `:8080` это только бэкенд для LuCI.
Пакет ставит меню, шаблон, контроллер и init-скрипт сам и сбрасывает кэш LuCI, поэтому
страница появляется сразу после установки. При ручной установке скопируйте их из
`openwrt/` (шаблон — `openwrt/usr/share/ucode/luci/template/vless/index.ut`, меню —
`openwrt/usr/share/luci/menu.d/vless.json`, init-скрипт — `openwrt/etc/init.d/vless`),
удалите `/tmp/luci-indexcache*` и выполните `/etc/init.d/vless restart`.

При HTTPS-адресе LuCI браузер блокирует HTTP API как mixed content; откройте LuCI по HTTP
(либо проксируйте `:8080` через HTTPS-фронтенд).

> При sysupgrade сохраните файлы из `/usr/share/ucode/luci/template/vless/`,
> `/usr/share/luci/menu.d/` и `/etc/init.d/vless`.

## Режимы

| mode | Поведение |
|---|---|
| `off` | клиент работает (SOCKS/веб), LAN не трогается |
| `global` | весь TCP LAN/роутера → туннель (как v1.0) |
| `split` | только списки → туннель, остальное напрямую |

`/usr/bin/vless-fw` в режиме `global` также блокирует UDP/443 (QUIC). В `split` этого не нужно:
не-списковый трафик идёт напрямую.

Смена режима перезапускает демон. Перезапуск dnsmasq (нужен только для `split`)
отложен и не блокирует запуск, поэтому API и страница LuCI возвращаются за
несколько секунд, а страница сама ждёт ответа и перезагружается вместо
«Failed to fetch».

## Списки forkop-lists

- Источник: https://github.com/ushan0v/forkop-lists (релизы публикуют `.json` + `.srs` на список).
- Берем простой JSON, никакого парсинга `.srs` не нужно.
- Загрузка прямо из веб-интерфейса: кнопка «Обновить из GitHub» с полосой прогресса
  (`/api/update` + `/api/update/status`); скачивание идёт в фоне, UI опрашивает статус.
- Включение списка без файла автоматически качает его с GitHub.
- `/etc/vless/lists.conf` — включённые списки; редактирование через веб или вручную + `kill -HUP` клиента.

## Свои сайты и IP

На вкладке «Маршрутизация» есть два поля: домены и IP/CIDR. Они всегда идут через туннель,
даже если их нет в готовых списках, и работают независимо от выбранных списков.

```
# /etc/vless/custom-domains
example.com          # домен и все поддомены
*.example.net        # то же самое
*keyword*            # подстрока в имени

# /etc/vless/custom-ips
203.0.113.7
10.0.0.0/8
```

Правила сохраняются сразу и применяются в фоне за пару секунд (разобранные списки
кэшируются, поэтому сохранение не ждёт повторного разбора 76 тыс. правил); перезапуск
не нужен. IPv6 не поддерживается — списки и `proxyset` только IPv4.

## Устройства

На вкладке «Маршрутизация» есть карточка «Устройства» с двумя списками MAC-адресов:
«всегда напрямую» (в обход туннеля) и «всегда через туннель». Второй список работает как
белый: его устройства проксируются, даже если адреса нет ни в одном списке. При конфликте
побеждает «напрямую».

- Списки лежат в `/etc/vless/devices-direct` и `/etc/vless/devices-proxy`.
- MAC можно вписать вручную или выбрать устройство из DHCP-аренд/ARP-таблицы — в таблице
  «Обнаруженные устройства» у каждой строки есть выбор «по спискам / напрямую / через туннель».
- Сохранение сразу перестраивает nftables (`/api/devices` → `vless-fw up`), туннель и DNS
  не перезапускаются.
- Работает в режимах `global` и `split`; в `off` правила сохраняются до включения.

## Мониторинг

Вкладка «Мониторинг» показывает трафик, который реально прошёл через туннель:

- график скачивания/отдачи за последние ~5 минут и текущие скорости;
- таблицу по LAN-устройствам (IP, MAC, имена из DHCP) с суммарным объёмом;
- таблицу соединений с фильтром по устройству/домену/IP/порту и переключателем
  «только активные».

На вкладке есть два переключателя, которые сохраняются в UCI и применяются сразу:
«график трафика» (`mon_graph`) и «отслеживание соединений» (`mon_flows`). По умолчанию
оба выключены (`0`) — так демон не тратит CPU и RAM на счётчики графика и кэш имён.
Включите их, если нужен график или список соединений: при отключённых соединениях
демон не хранит список потоков и имена DNS — остаются только суммарные счётчики и устройства.

Данные считаются в памяти демона по байтам проксируемых соединений (`/api/monitor`),
имена берутся из DHCP и ответов DNS; при перезапуске демона счётчики обнуляются.

Проверено на роутере: `telegram.json` (916 Б), `github.json` (2.5 КБ), `manifest.json` (15 КБ).

## Прозрачный прокси (global)

```sh
uci set vless.main.mode='global'
uci commit vless
/etc/init.d/vless restart
```

## Известные ограничения

- Без GPU/крипто-ускорения на MT7628: ~10–20 Мбит/с с TLS, до ~30 Мбит/с без TLS.
- Режим split маркирует по IPv4; IPv6 никогда не проксируется (списки только IPv4).
- XHTTP: только stream-one (полнодуплексный POST); `packet-up`, `stream-down` и отдельный
  stream-down GET не поддержаны. Для `security=none` используется HTTP/1.1, для TLS и
  REALITY — HTTP/2, как в Xray.
- VMess: только AEAD-хендшейк; `alterId`/legacy MD5-режим не реализован, `scy=none`
  отклоняется (Xray удалил этот тип). `net=h2` реализован как HTTP/2-поток (h2c без TLS,
  как у Xray).
- Shadowsocks: AEAD-2017 и AEAD-2022 (кроме `chacha12`/`chacha8`); плагины, EIH и UDP не поддержаны.
- Reality: поддерживается TCP/raw (включая `flow=xtls-rprx-vision`), gRPC и XHTTP; `ws`
  с REALITY не поддержан. Отпечаток браузера (`fp`) не подделывается — ClientHello свой,
  но проходит проверки REALITY.

## Тесты

- End-to-end через собственный тестовый сервер: `tcp/none`, `tcp/tls`, `ws/none`, `ws/tls`,
  `grpc/tls` и `grpc/none` (h2c); отдельно проверены protobuf-обёртка Hunk, путь `//Tun`
  и снятие ответного заголовка VLESS.
- gRPC/h2c проверен на живом узле (`security=none`, пустой `serviceName`): через
  туннель получен `HTTP/1.1 200 OK` от `example.com`.
- gRPC/reality проверен на живом узле (`serviceName=grpc`): с роутера через туннель
  `https://example.com` отвечает 200.
- VMess AEAD проверен unit-тестом с мини-сервером (`aes-128-gcm` и
  `chacha20-poly1305`), XHTTP — echo-тестами поверх HTTP/1.1 и HTTP/2 (TLS).
- VMess и XHTTP проверены end-to-end против реального Xray 26.11.9: VMess
  tcp/ws/xhttp, XHTTP (VLESS и VMess) без TLS, с TLS (HTTP/2) и с REALITY.
- Для проб серверы всех туннелей исключены из nft-редиректа в цепочке `out`
  (`vless-fw`): проба идёт напрямую, а не через текущий активный туннель.
- Reality + Vision проверен на живых узлах подписки: 8 из 10 Reality-узлов (включая IP-формы
  и `type=raw`), загрузка 2 МБ через SOCKS5 за ~5.6 с; один узел отдаёт fallback-серт
  (неверный `pbk`/`sid` на стороне сервера).
- Shadowsocks: `go test` — вектор RFC 8439 для ChaCha20-Poly1305, round-trip всех шифров,
  разбор ссылок и end-to-end через независимую реализацию SS-сервера в тесте; для SS2022 —
  BLAKE3 по официальным векторам и end-to-end для всех трёх методов (включая поток 150 КБ).
- Раздельный режим проверен на роутере: `t.me` (в списке) резолвится через туннель и его IP
  добавился в `proxyset`; `example.com` (не в списке) — напрямую; подключение с ПК к GitHub-IP
  (в списке) прошло через туннель до самого GitHub.

## Лицензия

MIT — см. [LICENSE](LICENSE).
