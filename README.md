# Security Architecture Optimizer

Подбор SIEM по инфраструктуре, бюджету и требованиям организации.

[Демо по приглашению](https://siem-mvp-demo-gheku38e6fanynqwflpew3.streamlit.app/) · [Руководство пользователя](docs/decision_support.md) · [Архитектура](docs/architecture.md)

Приложение отвечает на практический вопрос: какая SIEM подойдёт для данного
набора источников событий и что нужно проверить перед выбором? Например, можно
открыть анкету региональной сети магазинов, изменить бюджет и посмотреть,
как изменились состав кандидатов и их места.

Документы вендоров проходят через ETL. Из них собирается каталог источников,
способов подключения и системных требований. Для каждого зачтённого источника
можно открыть основание. Рейтинг объединяет взвешенную сумму, TOPSIS и VIKOR.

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
