"""Combine workbook rows with current scenario and ETL evidence."""
from collections import Counter, defaultdict

from .metric_values import interpret_metric


METRIC_LABELS = {
    'published_correlation_rules_count': 'Опубликованное число правил корреляции',
    'published_detection_rules_count': 'Опубликованное число правил выявления',
    'published_event_sources_count': 'Опубликованное число источников событий',
    'published_processing_eps': 'Заявленная производительность, EPS',
    'published_attack_techniques_count': 'Заявленное число техник MITRE ATT&CK',
}


def comparison_rows(workbook, bundle, projection, ranking):
    rows = []
    vendor_names = {v['siem_id']: v['siem_name'] for v in projection['vendors']}
    for key, metric in workbook.get('matrix', {}).items():
        for vendor, name in vendor_names.items():
            cell = metric['values'].get(vendor)
            interpreted = interpret_metric(key, metric['label'], cell['raw'] if cell else None)
            rows.append({'ID': key, 'Раздел': metric['group'], 'Показатель': metric['label'],
                         'SIEM': name, 'Значение': cell['raw'] if cell else None,
                         'Тип': interpreted['type'], 'Статус значения': interpreted['state'],
                         'Типизированное значение': interpreted.get('value'),
                         'Единица': interpreted.get('unit'), 'Условие числа': interpreted.get('qualifier'),
                         'Причина': interpreted.get('reason'),
                         'Происхождение': 'Сравнительная книга', 'Дата актуальности': None,
                         'Основание': cell['locator'] if cell else None})
    claims, requirements, profiles = (defaultdict(list) for _ in range(3))
    evidence = {e['evidence_id']: e['document_ref'] for e in bundle['evidence']}
    documents = {d['document_id']: d for d in bundle['documents']}
    for key, index in [('claims', claims), ('requirements', requirements), ('profiles', profiles)]:
        for record in bundle[key]:
            index[record['siem_product_ref']].append(record)
    by_rank = {v['id']: v for v in ranking['vendors']}
    for vendor in projection['vendors']:
        ref = vendor['siem_product_ref']
        current = by_rank[vendor['siem_id']]
        matches = vendor['source_matches']
        counts = Counter(c['capability'] for c in claims[ref] if c['assertion'] == 'supported')
        cited_documents = {evidence[e] for r in claims[ref] + profiles[ref] + requirements[ref]
                           for e in r['evidence_refs']}
        measurements = {
            'covered_required': ('Зачтённые обязательные источники', vendor['required_counted']),
            'required_total': ('Обязательные строки опросника', vendor['required_total']),
            'coverage_percent': ('Покрытие по опроснику, %', round(100 * current['criteria']['coverage']['value'], 1)
                                 if current['criteria']['coverage']['value'] is not None else None),
            'unmatched': ('Обязательные строки без зачёта', len(current['unmatched'])),
            'version': ('Строки с проверкой версии', current['version_checks']),
            'partial': ('Строки с частичной поддержкой', sum(m['partial_support'] for m in matches)),
            'scope': ('Строки с проверкой области поддержки', sum(m['collection_scope_review_required'] for m in matches)),
            'collect': ('Утверждения о сборе в каталоге', counts['collect']),
            'normalize': ('Утверждения о нормализации в каталоге', counts['normalize']),
            'respond': ('Утверждения о реагировании в каталоге', counts['respond']),
            'profiles': ('Аппаратные профили в каталоге', len(profiles[ref])),
            'eps_profiles': ('Профили с указанным EPS', sum(p['workload']['eps']['value'] is not None for p in profiles[ref])),
            'requirements': ('Условия развёртывания в каталоге', len(requirements[ref])),
            'documents': ('Документы в доказательствах', len(cited_documents)),
            'eps': ('Нагрузка опросника, EPS', ranking['target_eps']),
            'estimate': ('Расчётная или введённая цена, млн ₽', current['estimate_mrub']),
            'budget_price': ('Цена для проверки бюджета, млн ₽', current['budget_price_mrub']),
            'budget_margin': ('Запас бюджета, млн ₽', current['budget_margin_mrub']),
            'known_weight': ('Доля веса критериев со сведениями, %', round(100 * current['known_weight'], 1)),
        }
        for field, (label, value) in measurements.items():
            unit = ('%' if field in {'known_weight','coverage_percent'} else 'млн ₽' if field in {
                'estimate','budget_price','budget_margin'} else 'EPS' if field == 'eps' else 'шт.')
            basis = ranking['input_digest']
            if field in {'estimate', 'budget_price', 'budget_margin'}:
                basis = ('КП пользователя' if current['price_basis'] == 'entered_quote' else
                         ' · '.join(sorted({a['locator'] for a in current['model_price']['anchors'].values()})))
            elif field in {'collect','normalize','respond','profiles','eps_profiles','requirements','documents'}:
                basis = ranking['catalog_digest']
            rows.append({'ID': field, 'Раздел': 'Опросник и текущий каталог', 'Показатель': label,
                         'SIEM': vendor['siem_name'], 'Значение': value,
                         'Тип': 'quantity', 'Типизированное значение': value, 'Единица': unit,
                         'Статус значения': 'known' if value is not None else 'unknown',
                         'Происхождение': 'Расчёт по опроснику и каталогу',
                         'Основание': basis or None})
        for metric in current['etl_metrics']:
            if metric['type'] != 'quantity':
                continue
            key = metric['key']
            cited = [documents[evidence[e]] for e in metric['evidence_refs']]
            urls = sorted({d['resolved_url'] for d in cited})
            rows.append({'ID': key, 'Раздел': 'Опубликованные метрики ETL',
                         'Показатель': METRIC_LABELS.get(key, key), 'SIEM': vendor['siem_name'],
                         'Тип': 'quantity', 'Типизированное значение': metric['value'].get('value'),
                         'Статус значения': 'known' if metric['value'].get('value') is not None else 'unknown',
                         'Единица': metric['value'].get('unit'), 'Происхождение': 'Документ поставщика',
                         'Дата получения': ' · '.join(sorted({d['acquired_at'] for d in cited if d.get('acquired_at')})),
                         'Значение': metric['value']['raw'], 'Основание': ' · '.join(urls)})
    return rows
