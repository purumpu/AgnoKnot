# Стенд

Топологія як код для containerlab: робоча топологія (`agnoknot.clab.yml`, модель `inventory/`)
і топологія масштабу (`agnoknot-scale.clab.yml`, модель `inventory-scale/`).
Стенд ізольований від інтернету й від сервісів хоста (`nftables.nft`).

## Образи

| Вузли | Образ | Версія ОС |
|---|---|---|
| core1, core2 (IOL L3) | `vrnetlab/cisco_iol:26.02.01` | IOS XE 26.02.1 |
| sw1, sw2 (IOL L2) | `vrnetlab/cisco_iol:L2-26.02.01` | IOS XE 26.02.1 |
| dist1, br1 (CHR) | `mikrotik/chr:7.24.5` | RouterOS 7.24.5 |
| srv1, vpn1, wan1, frr01…frr50 | `agnoknot/frr-ssh:10.4.1` (з `quay.io/frrouting/frr:10.4.1`) | FRR 10.4.1 |
| lan1 (заглушка LAN філії) | `agnoknot/frr-ssh:10.4.1`, FRR не запускається | — |
| vault | `hashicorp/vault:latest` | — |
| agnoknot (система) | `agnoknot/system:0.1.0` (з `python:3.13-slim`) | — |

Образи IOL і CHR мають бути вже завантажені. Назви образів задаються змінними на початку
Makefile і в групах топології та перевизначаються змінними середовища.

## Мережа керування

| Топологія | IPv4 | IPv6 | Міст |
|---|---|---|---|
| робоча | 10.255.0.0/24 | fd00:255::/64 | br-agnoknot |
| масштабу | 10.255.1.0/24 | fd00:255:1::/64 | br-agnoknot-sc |

Vault — https://10.255.0.5:8200 (TLS, сертифікат лабораторного CA), контейнер системи — 10.255.0.10. Інтерфейси керування
(IOS Ethernet0/0, RouterOS ether1 у VRF mgmt, FRR eth0) не генеруються й не порівнюються.
netem на обох WAN-лінках wan1 (eth1, eth2): `NETEM_DELAY`, `NETEM_JITTER`, `NETEM_LOSS`.

## Вузол-заглушка lan1

LAN філії за br1 ether3 (лінк `br1:eth2` — `lan1:eth1`), лише в робочій топології. Це не керований
пристрій і не частина моделі: адреса 10.0.50.10/24 і маршрут за замовчуванням через br1
(10.0.50.1) задаються під час розгортання; керування — 10.255.0.51. `lab-check` перевіряє для
lan1 лише ізоляцію (інтернет, зовнішні імена, сервіси хоста), без SSH.

## Облікові дані

Лише в `~/.agnoknot-lab` (каталог 700, файли 600), поза репозиторієм:
`lab.env` (початковий вхід образів IOL і CHR), `netops_password`, `netops_key[.pub]`,
`vault-init.json` (ключ розпечатування й кореневий токен), `vault-data/`, `approle/<роль>/`,
`tls/` (самопідписаний CA стенда `ca.key`, `ca.crt` і сертифікат Vault `vault.key`, `vault.crt` для
10.255.0.5 і 10.255.1.5; `make vault-data` передає ключ і сертифікат Vault користувачеві контейнера Vault).
Vault приймає лише TLS. Клієнти звертаються за https і перевіряють сертифікат цим CA: контейнер системи
отримує `ca.crt` у `VAULT_CACERT`, `vault_init.py` бере його з `tls/`. Адресу без https система відхиляє
ще до входу, а `lab-check` перевіряє сертифікат Vault.
`lab-up` створює на IOL і CHR користувача netops, FRR отримує його під час запуску з
`netops_password` і `netops_key.pub`; облікові дані netops записуються у Vault
(`secret/lab/devices`). Далі система працює лише під netops.

Кореневий токен потрібен лише адміністраторові: `vault_init.py` вмикає kv v2 і AppRole,
застосовує політики з `vault/policies/` і створює ролі `engineer`, `scheduler`, `auditor`
(токен живе не довше 15 хв). `role_id` і `secret_id` кожної ролі — в `approle/<роль>/`
(файли 600); контейнер системи монтує цей каталог лише для читання. Політика `auditor`
не дає читати облікові дані пристроїв. Окремого облікового запису лише для читання на пристроях
немає: engineer і scheduler входять тим самим netops, а розмежування операцій виконує CLI.

## Порядок запуску

```sh
make lab-secrets          # один раз, без sudo: ключ, пароль netops, початковий вхід образів
sudo make lab-build       # поки є інтернет: образи FRR і системи
sudo make lab-up          # vault-data, ізоляція, розгортання, далі lab-provision
sudo make lab-provision   # лише кроки після deploy на запущеній топології: netem, Vault, netops
sudo make lab-check       # ізоляція і SSH на всіх вузлах, ізоляція lan1 -> lab/logs/check-*.log
sudo make lab-down

sudo make lab-scale-up    # не запускається, якщо працює робоча топологія: Vault обох стендів має одне сховище
sudo make lab-scale-down
sudo make lab-unisolate   # прибрати таблицю nftables
```

Журнали підготовки (`provision-*.log`), перевірок (`check-*.log`) і збору конфігурацій
(`collect-*.log`, `running/<пристрій>.cfg`, `sudo make lab-collect`) — у `lab/logs/`.
Команди з пристроями виконуються в контейнері системи з обліковими даними з Vault; роль задає
`ROLE` (за замовчуванням `engineer`). Вивід команди лише для читання, з маскуванням секретів:

```sh
sudo make lab-show ARGS="--device core1 --command 'show file systems'"   # -> lab/logs/show-*.log
```

Сама система читає модель з репозиторію, змонтованого в контейнер лише для читання, щоб знати
її коміт. Код `agnoknot` (і для скриптів `lab/scripts`) береться з того самого репозиторію
(`PYTHONPATH=/work/repo/src`), а не з пакета в образі: після зміни коду не потрібні ні `lab-build`,
ні перезапуск стенда. `sudo make lab-build` — лише коли змінюються залежності в `pyproject.toml`
або Dockerfile. Топологія масштабу репозиторій не монтує й використовує пакет з образу. Журнал операцій —
`lab/logs/journal.jsonl`, звіти аудиту — `lab/logs/reports/`, вивід кожного запуску — `lab/logs/<ціль>-*.log`.
Код виходу `agnoknot` зберігається.

```sh
sudo make lab-deploy ARGS="--dry-run"                          # команди, без змін
sudo make lab-deploy ARGS="--wave-size 3 --threshold 0.34"     # розгортання хвилями
sudo make lab-rollback ARGS="--device br1"                     # службовий відкат
sudo make lab-drift ROLE=scheduler                             # аудит дрейфу
sudo make lab-report ROLE=auditor ARGS="list"                  # збережені звіти
sudo make lab-journal ROLE=auditor ARGS="verify"               # цілісність журналу
sudo make test-lab                                             # повне розгортання, далі дрейф 0 на всіх пристроях
```

`test-lab` запускає в контейнері системи тести з позначкою `lab` (`tests/test_stand.py`); звичайний
`pytest` їх пропускає.

## Після перезавантаження хоста

Стенд не працює: таблиця nftables не відновлюється, а вузли мають `restart-policy: "no"` і самі
не стартують. `lab-check` у цьому стані одразу завершується з FAIL. Підняти стенд можна лише
через `make lab-up`, яка спершу завантажує nftables; зупинені контейнери попереднього запуску
перед цим прибирає `lab-down`:

```sh
sudo make lab-down
sudo make lab-up
```
Топологія масштабу генерується: `python lab/gen_scale.py`.
