# Сбор каталога SIEM

Для полного прогона используйте `tools/run_etl.ps1` из [инструкции запуска](../README.md).
Скрипт скачает документы, соберёт каталог v2 и выведет путь к отчёту.
Новая выгрузка получает собственную папку. Для явного пути есть параметр `-OutputDir`.

## Прогон одного продукта

Пример для Kaspersky KUMA. Команды выполняются в окружении с установленным
пакетом. Для другого продукта возьмите ID в [реестре](../data/etl/vendors.json).

```powershell
python -m siem.etl crawl --only p12 --output results/kuma/vendors.json --snapshot-dir results/kuma/raw
python tools/build_v2_bundle.py --manifest results/kuma/vendors.json --output-dir results/kuma/catalog
python -m siem.etl check --etl results/kuma/vendors.json --output-dir results/kuma/report
```

Сохраняйте снимки в папке манифеста или в её подкаталоге, чтобы пути в
манифесте оставались относительными. Для повторной обработки снимков
передайте прежний манифест и новый путь `--output-dir`.

## Что открывать после запуска

| Путь внутри прогона | Содержимое |
| --- | --- |
| `report/report.html` | Результаты сбора, пропуски и диагностика |
| `catalog/` | Манифест, нормализованный JSON и включённые в пакет снимки |
| `vendors.json` | URL, статусы, время получения, хеши и первичное извлечение |
| `raw/` | Скачанные документы |

Приложение открывает последний каталог из `results/runs/`. Если нужен
конкретный прогон, задайте `SIEM_CATALOG_BUNDLE` с путём к его папке `catalog`.

`crawl --dry-run` выводит адреса без скачивания. Для доверенного CA конкретного
хоста используйте `--host-ca HOST=PEM`. Флаг `--exclude-restricted-documents`
исключает документы с явным ограничением на распространение. Этот флаг
используется в ручных и плановых прогонах GitHub Actions.
