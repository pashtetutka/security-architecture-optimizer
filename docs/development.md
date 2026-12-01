# Разработка

Точка входа интерфейса — [app.py](../app.py). Основной код находится в
[`src/siem`](../src/siem). Выберите слой по задаче:

| Задача | Путь |
| --- | --- |
| Исправить загрузку или разбор документа | [etl](../src/siem/etl) |
| Проверить идентификаторы, версии или схему | [domain](../src/siem/domain) |
| Изменить сопоставление, расчёт или отображение | [decision](../src/siem/decision) |
| Посмотреть входные анкеты и параметры | [data/examples](../data/examples), [data/scenarios](../data/scenarios) |

Установите пакет по инструкции в [README](../README.md). Из корня проекта
можно выполнить те же базовые проверки, что и в Windows CI:

```text
python -m compileall -q src tools app.py
python -m siem.etl crawl --dry-run
python tools/build_v2_bundle.py --help
python -m pip wheel --no-deps --wheel-dir results/wheel .
```

При изменении парсера сравните записи, фрагменты доказательств и диагностические
статусы на сохранённом документе. При изменении оценки сравните результаты
одной анкеты до и после правки. Плановый и ручной запуск GitHub Actions
дополнительно выполняют сетевой сбор.

## Запуск в Dev Container

[Конфигурация](../.devcontainer/devcontainer.json) устанавливает проект с
зависимостями интерфейса по `constraints.txt`. Подключите папку каталога и
укажите её в `SIEM_CATALOG_BUNDLE`. Затем запустите приложение:

```bash
python -m streamlit run app.py --server.address 0.0.0.0 --server.port 8501
```

Порт 8501 настроен для предварительного просмотра. Снимки, каталоги прогонов
и локальные книги остаются вне Git.
