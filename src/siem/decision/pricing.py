"""License sizing and indicative prices, calibrated on historical offers."""
from math import ceil, isfinite


POLICY = 'vendor-license-price/2.1'
LOAD_SHARES = (0.25, 0.45, 0.65)
_COMPARISON = 'https://www.anti-malware.ru/compare/SIEM-2026-Part2'
_COMPARISON_1 = 'https://www.anti-malware.ru/compare/SIEM-2026'
LICENSING = {
    'p01': ('eps', 'https://rusiem.com/ru/products/licensing', 'Коммерческая лицензия: EPS, привязка к серверу'),
    'p02': ('network_nodes', _COMPARISON, 'Сетевые узлы: серверы и сетевое оборудование; сравнительные данные'),
    'p03': ('eps', _COMPARISON, 'EPS отдельно для журналов и корреляции; минимальный ориентир 3000 EPS'),
    'p04': ('average_eps', 'https://www.ngrsoftlab.ru/alertix', 'Средненедельный чистый EPS, модули и тип установки'),
    'p05': ('sources', 'https://www.itb.spb.ru/products/Security_Capsule_SIEM/',
            'Источники данных, состав модулей и отдельный модуль ГосСОПКА'),
    'p06': ('asset_tier', 'https://www.ptsecurity.com/upload/corporate/ru-ru/products/mpsiem/PT-MaxPatrol-SIEM-Product-Brief-rus.pdf',
            'Активы. Применена сетка пакетов 1000, 2000, 5000, 10000, 20000, 50000, 100000'),
    'p07': ('eps', 'https://savrus.ru/', 'Количество событий в секунду'),
    'p08': ('unknown', None, 'Лицензионная единица и состав тарифа не подтверждены'),
    'p09': ('vcpu', 'https://docs.usergate.com/licenzirovanie-681/',
            'Тип аппаратной платформы или лимит ядер ВМ для UserGate SIEM 7.3.0+'),
    'p10': ('hybrid', _COMPARISON_1, 'Активы и EPS; опубликованная сравнительная оценка для Ankey SIEM NG'),
    'p11': ('eps', 'https://rt-solar.ru/upload/docs/Solar_SIEM_Website_v1.pdf',
            'EPS от 250 до 499999 и уровень поддержки'),
    'p12': ('average_eps', 'https://kb.kuma-community.ru/books/kuma-how-to/page/model-licenzirovaniia-kuma-licensing',
            'Средний чистый EPS за 24 часа, минимальный ориентир 500 EPS'),
    'p13': ('collector_tier', 'https://docs.etecs.ru/komrad/docs/about/license/',
            'Base-SMART / BASE / All-in-One / Enterprise: EPS, коллекторы, территориальная схема'),
}
MIN_EPS = {'p03': 3000, 'p04': 500, 'p11': 250, 'p12': 500}
ASSET_TIERS = (1000, 2000, 5000, 10000, 20000, 50000, 100000)
KOMRAD_TIERS = (200, 1000, 3000, 5000)
# Approximate reference inventory for the workbook's engineering case.
REFERENCE_UNITS = {'assets': 124, 'network_nodes': 20, 'sources': 132}


def inventory_units(scenario):
    groups = {}
    for index, source in enumerate(scenario['event_sources']):
        key = source.get('asset_group_id') or f'row:{index}'
        group = groups.setdefault(key, {'number': 0, 'classes': set(), 'unknown': False})
        group['classes'].add(source['asset_class'])
        if source['quantity'] is None:
            group['unknown'] = True
        else:
            group['number'] = max(group['number'], source['quantity'])
    return {
        name: (None if any(g['unknown'] for g in groups.values() if g['classes'] & classes) else
               sum(g['number'] for g in groups.values() if g['classes'] & classes))
        for name, classes in {
            'assets': {'host', 'server', 'network', 'industrial'},
            'network_nodes': {'server', 'network', 'industrial'},
            'sources': {'host', 'server', 'network', 'industrial', 'service'},
        }.items()
    }


def _positive(anchor):
    try:
        value = float(anchor['raw'])
    except (KeyError, TypeError, ValueError):
        return None
    return value if isfinite(value) and value > 0 else None


def _tier(value, tiers, minimum=0):
    if value is None:
        return None
    return next((tier for tier in tiers if tier >= max(value, minimum)), None)


def estimate_price(vendor_id, anchors, eps, average_eps, units, baseline, scenario, requirements):
    kind, url, scope = LICENSING.get(vendor_id, ('unknown', None, 'Метрика неизвестна'))
    quote = _positive(anchors.get('quote'))
    tariff = _positive(anchors.get('tariff_eps'))
    minimum = _positive(anchors.get('minimum'))
    input_units = eps
    reference = tariff
    secondary = None
    if kind in ('eps', 'average_eps'):
        input_units = average_eps if kind == 'average_eps' else eps
        floor_eps = MIN_EPS.get(vendor_id, 0)
        input_units = max(input_units, floor_eps) if input_units is not None else None
        reference = max(reference, floor_eps) if reference is not None else None
        if vendor_id == 'p11' and input_units is not None and input_units > 499999:
            input_units = None
    elif kind in ('sources', 'network_nodes'):
        input_units, reference = units[kind], baseline.get(kind)
        if kind == 'network_nodes':
            input_units = max(20, input_units) if input_units is not None else None
            reference = max(20, reference) if reference is not None else None
    elif kind == 'asset_tier':
        input_units = _tier(units['assets'], ASSET_TIERS)
        reference = _tier(baseline.get('assets'), ASSET_TIERS)
    elif kind == 'hybrid':
        current_assets, reference_assets = units['assets'], baseline.get('assets')
        if current_assets and reference_assets:
            secondary = current_assets / reference_assets
        else:
            input_units = None
    elif kind == 'collector_tier':
        distributed = scenario['deployment'].get('distributed_installation')
        input_units = _tier(eps, KOMRAD_TIERS, 5000 if distributed is True else 3000)
        reference = _tier(tariff, KOMRAD_TIERS)
        scope += (' · выбрана территориально-распределённая установка Enterprise' if distributed else
                  ' · инженерная оценка центральной установки с SQL и файловым сбором')
        if distributed is None:
            scope += ' · размещение компонентов требуется уточнить'
    elif kind == 'vcpu':
        input_units, reference = requirements.get('licensed_vcpu'), requirements.get('reference_vcpu')
    else:
        input_units, reference = None, None
    if not quote or not input_units or not reference:
        reason = ('Метрика лицензирования пока не подтверждена' if kind == 'unknown' else
                  'Нужны ядра текущей ВМ и ядра поставки из исходного КП' if kind == 'vcpu' and (not input_units or not reference) else
                  'Нет исходной рублёвой цены в SIEManal.xlsx' if not quote else
                  'Нет данных о лицензируемом объёме или он вне опубликованных пакетов' if not input_units else
                  'Неизвестен лицензируемый объём исходного КП')
        return {'policy': POLICY, 'kind': kind, 'source': url, 'scope': scope,
                'input_units': input_units, 'reference_units': reference, 'amount_mrub': None,
                'reference_quote_mrub': quote, 'anchors': anchors, 'unavailable_reason': reason}
    factor = max(input_units / reference, secondary or 0)
    price_floor = min(minimum, quote) if minimum is not None else 0
    values = [round(max(price_floor, quote * (1 - share + share * factor)), 4) for share in LOAD_SHARES]
    unpriced_modules = requirements.get('gossopka_required') and vendor_id in ('p05', 'p11', 'p12')
    return {
        'policy': POLICY, 'kind': kind, 'source': url, 'scope': scope, 'amount_mrub': values[1],
        'lower_mrub': min(values), 'upper_mrub': max(values), 'load_factor': round(factor, 4),
        'extrapolated': not 0.25 <= factor <= 4,
        'unpriced_modules': bool(unpriced_modules),
        'input_units': input_units, 'reference_units': reference, 'reference_quote_mrub': quote,
        'reference_minimum_mrub': minimum, 'anchors': anchors,
    }
