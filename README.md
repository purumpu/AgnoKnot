# AgnoKnot

Система управління конфігураціями гетерогенної мережі (Cisco IOS, MikroTik RouterOS 7, Linux + FRR).
Модель мережі зберігається в YAML (`inventory/`) як джерело істини; перед розгортанням зміна
перевіряється на топологічну коректність: досяжність вузлів, захищеність кілець STP,
відсутність петель маршрутизації та узгодженість адресації. З моделі генеруються конфігурації
для кожної платформи й порівнюються з поточними.

## Встановлення

```sh
python3 -m venv .venv
.venv/bin/pip install -e '.[dev]'
```

## Запуск

Усі команди працюють з файлами; модель за замовчуванням — `inventory/` (опція `-m`).

```sh
agnoknot validate                          # схема, ідентифікатори, адресація
agnoknot verify                            # зміна між HEAD і робочою копією inventory/
agnoknot verify --base main~1 --json       # те саме відносно іншого коміту, звіт у JSON
agnoknot verify --change change.yaml       # зміна Δ з файлу
agnoknot verify --full                     # C3 для всіх префіксів, а не лише зачеплених зміною
agnoknot render -o build/                  # цільові конфігурації <device>.cfg
agnoknot diff running/ -d core1            # поточні конфігурації з running/ проти цільових
```

`verify` і `diff` повертають код 1, якщо зміну відхилено або конфігурації відрізняються.
Після зміни шаблонів еталони оновлюються командою `agnoknot render -o tests/golden`
і переглядаються перед комітом.

## Тести

```sh
.venv/bin/pytest --cov=agnoknot
```

## Стенд

Топології containerlab, образи та порядок запуску — у [lab/README.md](lab/README.md).
