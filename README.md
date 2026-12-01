# Security Architecture Optimizer

Подбор SIEM по источникам событий, требованиям и бюджету организации.

[![SIEM ETL](https://github.com/pashtetutka/security-architecture-optimizer/actions/workflows/all-vendor-etl.yml/badge.svg?branch=main)](https://github.com/pashtetutka/security-architecture-optimizer/actions/workflows/all-vendor-etl.yml)
[![Python 3.10](https://img.shields.io/badge/Python-3.10-3776AB?logo=python&logoColor=white)](#запуск-на-windows)
[![Лицензия MIT](https://img.shields.io/badge/License-MIT-64748B)](LICENSE)

[![Открыть приложение в Streamlit](https://static.streamlit.io/badges/streamlit_badge_black_white.svg)](https://siem-mvp-demo-gheku38e6fanynqwflpew3.streamlit.app/)

Доступ к онлайн-демо по приглашению.


[![Опросник вымышленной сети магазинов в приложении](docs/assets/siem-demo.png)](docs/decision_support.md)

Откройте пример **«Региональная сеть магазинов»**, измените бюджет или минимальное
покрытие источников и посмотрите, как изменился список кандидатов. В справочнике
можно проверить, на какой документ вендора опирается зачёт конкретного источника.

| Сбор данных | Сопоставление | Рейтинг |
| --- | --- | --- |
| Документация вендоров → каталог SIEM | Опросник → покрытие источников и требования | Взвешенная сумма, TOPSIS и VIKOR |


## Запуск на Windows

Установите Python 3.10 и выполните команды в PowerShell из корня проекта.

```powershell
py -3.10 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -c constraints.txt -e ".[ui]"
powershell -NoProfile -ExecutionPolicy Bypass -File tools/run_etl.ps1 -Python .\.venv\Scripts\python.exe
.\.venv\Scripts\python.exe -m streamlit run app.py --server.port 8502
```

Откройте [localhost:8502](http://localhost:8502). В разделе **«Анализ организации»**
выберите готовый пример, а в **«Справочнике ETL»** откройте данные по нужной SIEM.
Каталог и HTML-отчёт сохраняются в `results/runs/`. Сбор со статусом `3`
означает, что часть документов недоступна, а каталог построен по полученным данным.

## Документация

| Задача | Страница |
| --- | --- |
| Собрать каталог, выбрать отдельного вендора, прочитать отчёт | [Сбор данных](docs/etl.md) |
| Заполнить анкету и понять итоговое место | [Работа с приложением](docs/decision_support.md) |
| Проверить происхождение записи | [Документы и доказательства](docs/source_collection.md) |
| Разобрать формулы и бюджетные допущения | [Методы сравнения](docs/siem_selection_architecture.md) · [Стоимость](docs/siem_pricing.md) |
| Изменить код и выполнить проверки | [Разработка](docs/development.md) |

[Проверки GitHub Actions](https://github.com/pashtetutka/security-architecture-optimizer/actions/workflows/all-vendor-etl.yml) · [План развития](docs/roadmap.md) · [Лицензия](LICENSE)
