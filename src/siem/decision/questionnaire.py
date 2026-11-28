"""Portable questionnaires and edits to the inventory used by the existing projection."""
import json
from copy import deepcopy
from math import isfinite

from siem.domain.identity import load_default_dictionary, normalize_identity, resolve_name, resolve_source_request
from siem.etl.source_classes import classify_source_claim
from .preferences import PROFILES, VERSION, GROUPS
from .scenarios import SCHEMA_VERSION, parse_scenario, validate_scenario


def blank_scenario():
    return {'schema_version': SCHEMA_VERSION, 'scenario_id': 'custom', 'name': 'Новая организация',
            'synthetic': False, 'assumptions': ['Данные введены пользователем.'],
            'organization_size': {'class': 'unknown'}, 'deployment': {}, 'capacity': {},
            'source_defaults': {}, 'selection_constraints': {}, 'event_sources': []}


def _identity_key(name, dictionary):
    match = resolve_name(name, None, dictionary)
    return match.entity_ref or match.normalized_key


# Questionnaire roles for products whose logging purpose is identified.
# Keys refer to the shared alias dictionary used by the ETL projection.
SOURCE_ROLES = {
    'workstation': ('Рабочая станция', 'host'),
    'server': ('Серверная ОС', 'server'),
    'firewall': ('Межсетевой экран', 'network'),
    'database': ('База данных', 'server'),
    'directory': ('Служба каталогов / контроллер домена', 'server'),
    'switch': ('Коммутатор', 'network'),
    'router': ('Маршрутизатор', 'network'),
    'wifi_controller': ('Контроллер Wi-Fi', 'network'),
    'vpn': ('VPN', 'network'),
    'intrusion_detection': ('Система обнаружения вторжений (IDS / СОВ)', 'network'),
    'endpoint_security': ('Антивирус / EDR', 'service'),
    'host_security': ('Защита хоста', 'host'),
    'dlp': ('Предотвращение утечек (DLP)', 'service'),
    'mail': ('Почтовый сервер', 'server'),
    'mail_security': ('Почтовая защита', 'service'),
    'dns': ('DNS-сервер', 'server'),
    'dhcp': ('DHCP-сервер', 'server'),
    'file_server': ('Файловый сервер / NAS', 'server'),
    'backup': ('Резервное копирование', 'service'),
    'hypervisor': ('Гипервизор', 'server'),
    'virtualization': ('Платформа виртуализации', 'server'),
    'physical_security': ('Контроль доступа (СКУД)', 'service'),
    'business_application': ('Бизнес-приложение', 'service'),
    'document_workflow': ('Документооборот', 'service'),
    'web': ('Веб-сервер', 'server'),
    'waf': ('Экран веб-приложений (WAF)', 'network'),
    'load_balancer': ('Балансировщик', 'network'),
    'cloud_audit': ('Журнал облачной платформы', 'service'),
    'orchestrator': ('Оркестратор контейнеров', 'server'),
    'scada': ('Система АСУ ТП / SCADA', 'industrial'),
    'monitoring': ('Мониторинг инфраструктуры', 'service'),
    'pos': ('Кассовый терминал', 'host'),
    'ot_gateway': ('Промышленный шлюз', 'industrial'),
    'other': ('Другой источник', 'service'),
}


PRODUCT_ROLES = {
    'product:security-code-continent-4': ('firewall', 'intrusion_detection', 'vpn'),
    'product:cyberprotect-cyber-backup': ('backup',),
    'product:legacy-039': ('backup',),
    'product:catalog-0682': ('mail',),
    'product:legacy-036': ('physical_security',),
    'product:catalog-0958': ('dlp',),
    'product:catalog-0838': ('database',),
    'product:legacy-029': ('database',),
    'product:legacy-023': ('dns',),
    'product:legacy-022': ('dhcp',),
    'product:legacy-015': ('mail_security',),
    'product:legacy-040': ('hypervisor', 'virtualization'),
}


def source_roles(name, dictionary, version=None):
    return PRODUCT_ROLES.get(resolve_source_request(name, version, dictionary).identity.entity_ref, ())


def suggested_source_roles(name, dictionary):
    """Offer roles from the ETL classifier. A class inferred from a name is only a hint."""
    identity = dictionary.entities.get(_identity_key(name, dictionary), {})
    category, _ = classify_source_claim({'source_name': identity.get('display_name') or name})
    return {
        'network_security': ('firewall', 'intrusion_detection', 'vpn'),
        'network_infrastructure': ('switch', 'router', 'wifi_controller'),
        'operating_system': ('workstation', 'server'),
        'identity': ('directory',),
        'dhcp': ('dhcp',), 'dns': ('dns',),
        'endpoint_security': ('endpoint_security', 'host_security'),
        'email': ('mail', 'mail_security'),
        'data_security': ('dlp',), 'backup': ('backup',),
        'virtualization': ('hypervisor', 'virtualization'),
        'database': ('database',),
        'business_application': ('business_application', 'document_workflow'),
        'web': ('web', 'waf', 'load_balancer'),
        'physical_security': ('physical_security',),
    }.get(category, ())


def _read_scenario(data):
    scenario = parse_scenario(data)
    if not isinstance(scenario.get('name'), str) or not scenario['name'].strip():
        raise ValueError('Введите название организации')
    validate_streams(scenario, load_default_dictionary())
    return scenario


def load_questionnaire(data):
    doc = json.loads(data.decode('utf-8-sig'))
    if not isinstance(doc, dict):
        raise ValueError('Ожидается объект JSON')
    if doc.get('schema_version') != 'questionnaire/1.0':
        return _read_scenario(data), {}
    settings = doc.get('settings', {})
    if not isinstance(settings, dict):
        raise ValueError('Повреждены параметры оценки')
    req = settings.get('requirements', {})
    if not isinstance(req, dict) or req.get('kii', 'unknown') not in ('unknown', 'yes', 'no'):
        raise ValueError('Некорректные требования организации')
    if req.get('deployment_preference', 'any') not in ('any', 'on_premise', 'saas'):
        raise ValueError('Некорректный способ размещения')
    def number(value, limit=None):
        return type(value) in (int, float) and isfinite(value) and value >= 0 and (limit is None or value <= limit)
    for key in ('budget_mrub', 'target_eps', 'retention_days', 'event_bytes', 'licensed_vcpu', 'reference_vcpu'):
        v = req.get(key)
        if v is not None and (not number(v) or v <= 0 or (key != 'budget_mrub' and type(v) != int)):
            raise ValueError(f'Проверьте числовое значение {key}')
    floor = req.get('minimum_coverage_percent', 50)
    if type(floor) != int or not number(floor, 100):
        raise ValueError('Порог покрытия должен быть от 0 до 100')
    if any(type(req.get(k, False)) != bool for k in ('gossopka_required', 'on_premise_required', 'ha_required', 'multitenancy_required')):
        raise ValueError('Некорректное логическое значение')
    if req.get('missing_policy', 'legacy') not in ('legacy', 'common/1.0'):
        raise ValueError('Неизвестная политика пропусков')
    quotes = req.get('quotes_mrub', {})
    if not isinstance(quotes, dict) or any(k not in {f'p{i:02}' for i in range(1,14)} or not number(v) or v <= 0 for k,v in quotes.items()):
        raise ValueError('Некорректное коммерческое предложение')
    profile = req.get('weight_profile', {})
    if not isinstance(profile, dict) or profile and (profile.get('id') not in PROFILES or profile.get('version') != VERSION):
        raise ValueError('Неизвестный профиль предпочтений')
    for weights in (settings.get('weights') or {}, profile.get('groups', {}), profile.get('criteria', {})):
        if not isinstance(weights, dict) or any(type(v) != int or not number(v, 100) for v in weights.values()):
            raise ValueError('Вес должен быть целым от 0 до 100')
    if set(profile.get('groups', {})) - GROUPS.keys():
        raise ValueError('Неизвестная группа критериев')
    for k,v in (settings.get('weights') or {}).items():
        if k.startswith('xlsx_') and v > 25:
            raise ValueError('Дополнительный вес исходной методики должен быть от 0 до 25')
    return _read_scenario(json.dumps(doc.get('scenario')).encode()), settings


FIELDS = ('raw_name', 'manufacturer_model', 'source_type', 'kind', 'asset_class', 'quantity',
          'version', 'requirement', 'asset_group_id', 'log_stream', 'eps_status', 'eps_per_unit_avg', 'eps_per_unit_peak', 'eps_basis')


def update_inventory(original, name, size, employees, sites, edited, dictionary):
    result = deepcopy(original)
    if not name.strip():
        raise ValueError('Укажите название организации')
    result['name'] = name.strip()
    result['organization_size'].update({'class': size, 'employees': employees, 'sites': sites})
    result['deployment']['sites'] = sites
    result['event_sources'] = []
    for index, record in enumerate(edited, 1):
        record = dict(record)
        name = (record.get('raw_name') or '').strip()
        if not name:
            raise ValueError(f'Строка {index}. Введите название продукта.')
        record['raw_name'] = name
        record['version'] = (record.get('version') or '').strip() or None
        ref = record.get('_row')
        row = deepcopy(original['event_sources'][int(ref)]) if ref is not None else {
            'eps_status': 'unknown', 'eps_basis': 'Ставка EPS не измерена.'}
        current = resolve_source_request(name, record['version'], dictionary).identity
        previous = resolve_source_request(row['raw_name'], row.get('version'), dictionary).identity if ref is not None else None
        renamed = previous is not None and (previous.entity_ref or previous.normalized_key) != (current.entity_ref or current.normalized_key)
        allowed = PRODUCT_ROLES.get(current.entity_ref, ())
        kind = record.get('kind') or (allowed[0] if len(allowed) == 1 else None)
        if not kind or (allowed and kind not in allowed):
            options = ' Допустимые типы — ' + ', '.join(SOURCE_ROLES[k][0] for k in allowed) + '.' if allowed else ''
            raise ValueError(f'Строка {index}. Выберите тип источника для «{name}».' + options)
        if (ref is None or kind != row.get('kind')) and kind in SOURCE_ROLES:
            record['source_type'], record['asset_class'] = SOURCE_ROLES[kind]
        record['kind'] = kind
        record['requirement'] = record.get('requirement') or 'required'
        if renamed and row.get('products'):
            raise ValueError(f'Строка {index} включает несколько продуктов. Для замены состава удалите строку и добавьте нужный продукт.')
        if renamed:
            for key in ('product_family', 'scope_review_required', 'eps_per_unit_avg', 'eps_per_unit_peak', 'inventory_note'):
                row.pop(key, None)
            row.update(eps_status='unknown', eps_basis='Для нового продукта ставка EPS не измерена.')
        for k in FIELDS:
            if k in ('asset_group_id', 'log_stream') and k not in row and record.get(k) is None:
                continue
            if renamed and k.startswith('eps_') and record.get(k) == original['event_sources'][int(ref)].get(k):
                continue
            if record.get(k) is not None or not k.startswith('eps_'):
                row[k] = record.get(k)
            elif k in ('eps_per_unit_avg','eps_per_unit_peak'):
                row.pop(k, None)
        if renamed and row['manufacturer_model'] == original['event_sources'][int(ref)]['manufacturer_model']:
            row['manufacturer_model'] = row['raw_name']
        if row.get('eps_status') == 'unknown':
            for k in ('eps_per_unit_avg', 'eps_per_unit_peak'):
                if record.get(k) is not None and not renamed:
                    raise ValueError(f'Строка {index}. Укажите статус измерения или очистите численные ставки EPS.')
                row.pop(k, None)
        row['manufacturer_model'] = row['manufacturer_model'] or row['raw_name']
        if row['quantity'] is not None:
            if not float(row['quantity']).is_integer():
                raise ValueError(f'Строка {index}. Требуется целое количество')
            row['quantity'] = int(row['quantity'])
        result['event_sources'].append(row)
    validate_scenario(result)
    validate_streams(result, dictionary)
    return result


def validate_streams(scenario, dictionary):
    seen = {}
    for index, row in enumerate(scenario['event_sources'], 1):
        roles = source_roles(row['raw_name'], dictionary, row.get('version'))
        if roles and row['kind'] not in roles:
            raise ValueError(f"Источник №{index}: тип журнала для «{row['raw_name']}» не соответствует продукту. Добавьте его через выбор типа в форме.")
        products = row.get('products') or [{'name': row['raw_name'], 'version': row.get('version')}]
        requests = [resolve_source_request(p['name'], p.get('version'), dictionary) for p in products]
        parts = sorted((r.identity.entity_ref or r.identity.normalized_key, normalize_identity(r.version or '')) for r in requests)
        scope = (tuple(parts), row.get('products_match','all'), normalize_identity(row['kind']),
                 normalize_identity(row.get('asset_group_id') or ''), normalize_identity(row.get('log_stream') or ''))
        if scope in seen:
            raise ValueError(f'Строки {seen[scope]} и {index} описывают один продукт и поток. Уточните группу оборудования или объедините количество.')
        seen[scope] = index
